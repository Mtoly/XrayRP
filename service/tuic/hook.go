package tuic

import (
	"context"
	"errors"
	"io"
	"net"
	"sync"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-tun"
	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	log "github.com/sirupsen/logrus"
	"golang.org/x/time/rate"

	commonlimiter "github.com/Mtoly/XrayRP/common/limiter"
)

type connCounter struct {
	net.Conn
	host      string
	svc       *TuicService
	user      string
	uid       int
	blocked   bool
	ctx       context.Context
	rate      *userRate
	device    *deviceConnections
	lease     globalLease
	closeOnce sync.Once
	closeErr  error
}

func (c *connCounter) limiter() *rate.Limiter {
	if c.rate == nil {
		return nil
	}
	return c.rate.load()
}

func (c *connCounter) revocationUID() int { return c.uid }

func (c *connCounter) Read(p []byte) (int, error) {
	if c.blocked {
		return 0, io.EOF
	}
	n, readErr := c.Conn.Read(p)
	if n > 0 {
		if c.svc != nil {
			c.svc.recordTraffic(c.uid, uint64(n), 0, c.host)
		}
		if limiter := c.limiter(); limiter != nil {
			if limitErr := commonlimiter.WaitN(admissionContext(c.ctx), limiter, uint64(n)); limitErr != nil {
				return 0, errors.Join(limitErr, readErr, c.Close())
			}
		}
	}
	return n, readErr
}

func (c *connCounter) Write(p []byte) (int, error) {
	if c.blocked {
		return 0, io.EOF
	}
	if limiter := c.limiter(); limiter != nil && len(p) > 0 {
		if err := commonlimiter.WaitN(admissionContext(c.ctx), limiter, uint64(len(p))); err != nil {
			return 0, errors.Join(err, c.Close())
		}
	}
	n, writeErr := c.Conn.Write(p)
	if n > 0 {
		if c.svc != nil {
			c.svc.recordTraffic(c.uid, 0, uint64(n), c.host)
		}
	}
	return n, writeErr
}

func (c *connCounter) Close() error {
	c.closeOnce.Do(func() {
		if c.svc != nil {
			c.svc.unregisterLiveConn(c)
		}
		c.closeErr = c.Conn.Close()
		if c.svc != nil {
			c.svc.releaseConnection(c.user, c.host, c.device)
		}
		if leaseErr := closeGlobalLease(c.lease); leaseErr != nil && c.svc != nil && c.svc.logger != nil {
			c.svc.logger.WithField("uid", c.user).Warn("failed to stop global device lease renewal")
		}
	})
	return c.closeErr
}

type packetConnCounter struct {
	N.PacketConn
	svc       *TuicService
	user      string
	uid       int
	host      string
	blocked   bool
	ctx       context.Context
	rate      *userRate
	device    *deviceConnections
	lease     globalLease
	closeOnce sync.Once
	closeErr  error
}

func (c *packetConnCounter) limiter() *rate.Limiter {
	if c.rate == nil {
		return nil
	}
	return c.rate.load()
}

func (c *packetConnCounter) revocationUID() int { return c.uid }

func (c *packetConnCounter) ReadPacket(buffer *buf.Buffer) (M.Socksaddr, error) {
	if c.blocked {
		return M.Socksaddr{}, io.EOF
	}
	destination, readErr := c.PacketConn.ReadPacket(buffer)
	size := buffer.Len()
	if size > 0 && c.svc != nil {
		c.svc.recordTraffic(c.uid, uint64(size), 0, c.host)
	}
	limiter := c.limiter()
	if size == 0 || limiter == nil {
		return destination, readErr
	}
	if limitErr := commonlimiter.WaitN(admissionContext(c.ctx), limiter, uint64(size)); limitErr != nil {
		buffer.Reset()
		return M.Socksaddr{}, errors.Join(limitErr, readErr, c.Close())
	}
	return destination, readErr
}

func (c *packetConnCounter) WritePacket(buffer *buf.Buffer, destination M.Socksaddr) error {
	if c.blocked {
		return io.EOF
	}
	if limiter := c.limiter(); limiter != nil && buffer.Len() > 0 {
		if err := commonlimiter.WaitN(admissionContext(c.ctx), limiter, uint64(buffer.Len())); err != nil {
			return errors.Join(err, c.Close())
		}
	}
	size := buffer.Len()
	if err := c.PacketConn.WritePacket(buffer, destination); err != nil {
		return err
	}
	if size > 0 && c.svc != nil {
		c.svc.recordTraffic(c.uid, 0, uint64(size), c.host)
	}
	return nil
}

func (c *packetConnCounter) Close() error {
	c.closeOnce.Do(func() {
		if c.svc != nil {
			c.svc.unregisterLiveConn(c)
		}
		c.closeErr = c.PacketConn.Close()
		if c.svc != nil {
			c.svc.releaseConnection(c.user, c.host, c.device)
		}
		if leaseErr := closeGlobalLease(c.lease); leaseErr != nil && c.svc != nil && c.svc.logger != nil {
			c.svc.logger.WithField("uid", c.user).Warn("failed to stop global device lease renewal")
		}
	})
	return c.closeErr
}

type tuicTracker struct {
	svc *TuicService
}

var _ adapter.ConnectionTracker = (*tuicTracker)(nil)

func (t *tuicTracker) ModeList() []string { return nil }

// RoutedFlow intentionally returns nil: prior versions only enforced
// connection and packet-connection paths, so flow routing remains unchanged.
func (t *tuicTracker) RoutedFlow(context.Context, adapter.InboundContext, adapter.Rule, adapter.Outbound) tun.FlowTracker {
	return nil
}

func (t *tuicTracker) RoutedConnection(ctx context.Context, conn net.Conn, m adapter.InboundContext, _ adapter.Rule, _ adapter.Outbound) net.Conn {
	if t.svc == nil {
		return conn
	}
	if m.User == "" {
		return conn
	}

	remote := ""
	if m.Source.Addr.IsValid() {
		remote = m.Source.Addr.String()
	}

	var (
		userRec userRecord
		ok      bool
	)
	t.svc.mu.RLock()
	userRec, ok = t.svc.users[m.User]
	t.svc.mu.RUnlock()

	dest := m.Domain
	if dest == "" {
		dest = m.Destination.String()
	}

	fields := log.Fields{
		"remote": remote,
	}
	if dest != "" {
		fields["dest"] = dest
	}
	if ok {
		fields["uid"] = userRec.UID
	}

	// Access log: only expose UID, not email.
	nodeTag := t.svc.appliedTag()
	if ok {
		t.svc.logger.Infof("from %s accepted tcp:%s [%s] uid: %d",
			remote, dest, nodeTag, userRec.UID)
	} else {
		t.svc.logger.Infof("from %s accepted tcp:%s [%s]",
			remote, dest, nodeTag)
	}

	blocked := false

	// Audit check: if a rule hits, mark this connection as blocked and close it.
	if ok && dest != "" && t.svc.rules != nil {
		srcIP := remote
		if h, _, err := net.SplitHostPort(srcIP); err == nil {
			srcIP = h
		}
		if t.svc.rules.DetectUID(nodeTag, dest, userRec.UID, srcIP) {
			t.svc.logger.WithFields(fields).Warn("TUIC audit rule hit, closing connection")
			blocked = true
		}
	}

	// Device limit check (only if not already blocked by audit).
	var (
		device *deviceConnections
		lease  globalLease
	)
	if !blocked {
		var admitted bool
		device, lease, admitted = t.svc.allowConnection(ctx, m.User, remote)
		blocked = !admitted
	}

	// Attach the UID's shared limiter slot so rotation and node limit changes
	// reach this stream without a per-read user lookup.
	var rateSlot *userRate
	if ok {
		t.svc.mu.RLock()
		rateSlot = t.svc.rateSlots[userRec.UID]
		t.svc.mu.RUnlock()
	}

	if blocked {
		_ = conn.Close()
		return &connCounter{Conn: conn, svc: t.svc, user: m.User, uid: userRec.UID, blocked: true, ctx: ctx, rate: rateSlot}
	}

	counter := &connCounter{Conn: conn, svc: t.svc, user: m.User, uid: userRec.UID, host: admissionHost(remote), device: device, lease: lease, ctx: ctx, rate: rateSlot}
	if !t.svc.registerLiveConn(counter, m.User, userRec.UID) {
		_ = counter.Close()
		return &connCounter{Conn: conn, svc: t.svc, user: m.User, uid: userRec.UID, blocked: true, ctx: ctx, rate: rateSlot}
	}
	return counter
}

func (t *tuicTracker) RoutedPacketConnection(ctx context.Context, conn N.PacketConn, m adapter.InboundContext, _ adapter.Rule, _ adapter.Outbound) N.PacketConn {
	if t.svc == nil {
		return conn
	}
	if m.User == "" {
		return conn
	}

	remote := ""
	if m.Source.Addr.IsValid() {
		remote = m.Source.Addr.String()
	}

	host := remote
	if host != "" {
		if h, _, err := net.SplitHostPort(host); err == nil {
			host = h
		}
	}

	var (
		userRec userRecord
		ok      bool
	)
	t.svc.mu.RLock()
	userRec, ok = t.svc.users[m.User]
	t.svc.mu.RUnlock()

	dest := m.Domain
	if dest == "" {
		dest = m.Destination.String()
	}

	fields := log.Fields{
		"remote": remote,
	}
	if dest != "" {
		fields["dest"] = dest
	}
	if ok {
		fields["uid"] = userRec.UID
	}

	nodeTag := t.svc.appliedTag()
	if ok {
		t.svc.logger.Infof("from %s accepted udp:%s [%s] uid: %d",
			remote, dest, nodeTag, userRec.UID)
	} else {
		t.svc.logger.Infof("from %s accepted udp:%s [%s]",
			remote, dest, nodeTag)
	}

	blocked := false

	// Audit check for UDP: if a rule hits, block this logical session.
	if ok && dest != "" && t.svc.rules != nil {
		srcIP := host
		if t.svc.rules.DetectUID(nodeTag, dest, userRec.UID, srcIP) {
			t.svc.logger.WithFields(fields).Warn("TUIC audit rule hit on UDP, closing connection")
			blocked = true
		}
	}

	// Device limit check (only if not already blocked by audit).
	var (
		device *deviceConnections
		lease  globalLease
	)
	if !blocked {
		var admitted bool
		device, lease, admitted = t.svc.allowConnection(ctx, m.User, remote)
		blocked = !admitted
	}

	var rateSlot *userRate
	if ok {
		t.svc.mu.RLock()
		rateSlot = t.svc.rateSlots[userRec.UID]
		t.svc.mu.RUnlock()
	}

	if blocked {
		_ = conn.Close()
		return &packetConnCounter{PacketConn: conn, svc: t.svc, user: m.User, uid: userRec.UID, host: host, blocked: true, ctx: ctx, rate: rateSlot}
	}

	counter := &packetConnCounter{PacketConn: conn, svc: t.svc, user: m.User, uid: userRec.UID, host: admissionHost(remote), device: device, lease: lease, ctx: ctx, rate: rateSlot}
	if !t.svc.registerLiveConn(counter, m.User, userRec.UID) {
		_ = counter.Close()
		return &packetConnCounter{PacketConn: conn, svc: t.svc, user: m.User, uid: userRec.UID, host: host, blocked: true, ctx: ctx, rate: rateSlot}
	}
	return counter
}

func admissionContext(ctx context.Context) context.Context {
	if ctx == nil {
		return context.Background()
	}
	return ctx
}
