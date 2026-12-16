package tuic

import (
	"context"
	"testing"

	"github.com/sagernet/sing-box/adapter"
	M "github.com/sagernet/sing/common/metadata"

	"github.com/Mtoly/XrayRP/api"
)

type admissionProbe struct {
	blocked bool
	close   func() error
}

func probeDeviceConnection(svc *TuicService, credential, host string, packet bool) admissionProbe {
	metadata := adapter.InboundContext{User: credential, Source: M.ParseSocksaddr(host + ":1234")}
	tracker := &tuicTracker{svc: svc}
	if packet {
		conn := tracker.RoutedPacketConnection(context.Background(), &limiterTestPacketConn{}, metadata, nil, nil).(*packetConnCounter)
		return admissionProbe{blocked: conn.blocked, close: conn.Close}
	}
	conn := tracker.RoutedConnection(context.Background(), &limiterTestConn{remoteAddr: limiterTestAddr(host + ":1234")}, metadata, nil, nil).(*connCounter)
	return admissionProbe{blocked: conn.blocked, close: conn.Close}
}

func TestDeviceQuotaSharedAcrossCredentialRotation(t *testing.T) {
	users := []api.UserInfo{
		{UID: 101, UUID: "uuid-old", Email: "a@example.test", DeviceLimit: 1},
		{UID: 102, UUID: "uuid-b", Email: "b@example.test"},
	}
	svc, client, _ := newRevocationTestService(t, users)
	oldStream := probeDeviceConnection(svc, "uuid-old", "192.0.2.1", false)
	if oldStream.blocked {
		t.Fatal("initial stream was blocked")
	}
	defer oldStream.close()

	if err := applyTestUserList(t, svc, client, []api.UserInfo{
		{UID: 101, UUID: "uuid-new", Email: "a@example.test", DeviceLimit: 1},
		{UID: 102, UUID: "uuid-b", Email: "b@example.test"},
	}); err != nil {
		t.Fatalf("apply rotation list error = %v", err)
	}

	secondDevice := probeDeviceConnection(svc, "uuid-new", "192.0.2.2", false)
	if !secondDevice.blocked {
		t.Fatal("rotation granted the same UID a second local device slot")
	}
	shared := probeDeviceConnection(svc, "uuid-new", "192.0.2.1", true)
	if shared.blocked {
		t.Fatal("rotated credential could not share its UID's existing device slot")
	}

	_ = shared.close()
	stillHeld := probeDeviceConnection(svc, "uuid-new", "192.0.2.2", false)
	if !stillHeld.blocked {
		t.Fatal("closing one of two shared connections released the device early")
	}
	_ = oldStream.close()
	next := probeDeviceConnection(svc, "uuid-new", "192.0.2.2", false)
	if next.blocked {
		t.Fatal("last shared connection close did not release the device")
	}
	_ = next.close()
}

func TestDeviceQuotaRotationReportsOnlineDevicesOnce(t *testing.T) {
	users := []api.UserInfo{
		{UID: 101, UUID: "uuid-old", Email: "old@example.test"},
		{UID: 102, UUID: "uuid-b", Email: "b@example.test"},
	}
	svc, client, _ := newRevocationTestService(t, users)
	oldStream := probeDeviceConnection(svc, "uuid-old", "192.0.2.1", false)
	if oldStream.blocked {
		t.Fatal("initial stream was blocked")
	}
	defer oldStream.close()
	oldPacket := probeDeviceConnection(svc, "uuid-old", "192.0.2.1", true)
	if oldPacket.blocked {
		t.Fatal("initial association was blocked")
	}
	defer oldPacket.close()

	if err := applyTestUserList(t, svc, client, []api.UserInfo{
		{UID: 101, UUID: "uuid-new", Email: "new@example.test"},
		{UID: 102, UUID: "uuid-b", Email: "b@example.test"},
	}); err != nil {
		t.Fatalf("apply rotation list error = %v", err)
	}
	fresh := probeDeviceConnection(svc, "uuid-new", "192.0.2.2", false)
	if fresh.blocked {
		t.Fatal("new credential was blocked without a device limit")
	}
	defer fresh.close()

	_, online, _ := svc.collectUsage()
	counts := make(map[string]int)
	for _, entry := range online {
		if entry.UID == 101 {
			counts[entry.IP]++
		}
	}
	if counts["192.0.2.1"] != 1 {
		t.Fatalf("rotated-out device reported %d times, want once: %v", counts["192.0.2.1"], counts)
	}
	if counts["192.0.2.2"] != 1 {
		t.Fatalf("current device reported %d times, want once: %v", counts["192.0.2.2"], counts)
	}
}
