package hysteria2

import (
	"context"
	"time"

	"github.com/apernet/hysteria/core/v2/server"
	log "github.com/sirupsen/logrus"
	"golang.org/x/time/rate"

	"github.com/Mtoly/XrayRP/api"
	commonlimiter "github.com/Mtoly/XrayRP/common/limiter"
	"github.com/Mtoly/XrayRP/common/serverstatus"
	"github.com/Mtoly/XrayRP/service"
	"github.com/Mtoly/XrayRP/service/internal/trafficstats"
)

// hyTrafficLogger implements server.TrafficLogger and records user traffic
// into the service's in-memory counters.
type hyTrafficLogger struct {
	svc *Hysteria2Service
	ctx context.Context
}

func (t *hyTrafficLogger) LogTraffic(id string, tx, rx uint64) bool {
	if id == "" {
		return true
	}

	var limiter *rate.Limiter

	t.svc.mu.Lock()

	// If this connection has been marked as violating an audit rule, signal
	// the core to disconnect it by returning false.
	if t.svc.blockedIDs != nil {
		if blocked := t.svc.blockedIDs[id]; blocked {
			delete(t.svc.blockedIDs, id)
			user, _, known := t.svc.userForIDLocked(id)
			t.svc.mu.Unlock()
			if t.svc.logger != nil {
				logger := t.svc.logger
				if known {
					logger = logger.WithField("uid", user.UID)
				}
				logger.Warn("Hysteria2 closing connection due to audit rule")
			}
			return false
		}
	}

	// Revocation is keyed by UID, not by credential: a session stays admitted
	// while its UID is present in the committed user list, even if the panel
	// rotated the credential that opened it. This check runs before the user
	// lookup because a removed user is already gone from the credential map.
	if t.svc.committedUIDs != nil {
		if session, exists := t.svc.sessions[id]; exists && session != nil {
			if _, admitted := t.svc.committedUIDs[session.uid]; !admitted {
				uid := session.uid
				t.svc.mu.Unlock()
				if t.svc.logger != nil {
					t.svc.logger.WithField("uid", uid).Warn("Hysteria2 closing connection: user removed from committed user list")
				}
				return false
			}
		}
	}

	user, credential, ok := t.svc.userForIDLocked(id)
	if !ok {
		// A session whose credential left the user table (same-UID rotation)
		// keeps metering and limiting under the current record for its UID.
		if session := t.svc.sessions[id]; session != nil {
			if current, exists := t.svc.uidCredentials[session.uid]; exists {
				if record, known := t.svc.users[current]; known {
					user, credential, ok = record, current, true
				}
			}
		}
	}
	if !ok {
		t.svc.mu.Unlock()
		return true
	}
	counter, ok := t.svc.traffic[user.UID]
	if !ok || counter == nil {
		counter = &userTraffic{}
		t.svc.traffic[user.UID] = counter
	}
	counter.Upload = trafficstats.Add(counter.Upload, tx)
	counter.Download = trafficstats.Add(counter.Download, rx)

	if t.svc.rateLimiters != nil {
		limiter = t.svc.rateLimiters[credential]
	}

	t.svc.mu.Unlock()

	if limiter != nil {
		waitContext := t.ctx
		if waitContext == nil {
			waitContext = context.Background()
		}
		waitTraffic := t.svc.waitTraffic
		if waitTraffic == nil {
			waitTraffic = commonlimiter.WaitN
		}
		waitErr := waitTraffic(waitContext, limiter, tx)
		if waitErr == nil {
			waitErr = waitTraffic(waitContext, limiter, rx)
		}
		if waitErr != nil {
			t.svc.rateLimitFailures.Add(1)
			if t.svc.logger != nil {
				t.svc.logger.WithError(waitErr).WithField("uid", user.UID).Warn("Hysteria2 rate limiter admission failed")
			}
			return false
		}
	}

	return true
}

func (t *hyTrafficLogger) LogOnlineState(id string, online bool) {
	// Online state is tracked via Authenticator and event logger using the onlineIPs map.
	// The core calls online=false before Disconnect, so stop renewal for that
	// session here while keeping its identity resolvable for the disconnect log.
	if !online {
		t.svc.retireSessionLease(id)
	}
}

func (h *Hysteria2Service) cleanupStaleUserIPsLocked(id string, now time.Time) {
	activeMap, ok := h.ipLastActive[id]
	if !ok {
		return
	}

	cutoff := now.Add(-onlineIPTTL)
	for ip, lastSeen := range activeMap {
		if lastSeen.Before(cutoff) {
			delete(activeMap, ip)
			if ipSet, ok := h.onlineIPs[id]; ok {
				delete(ipSet, ip)
				if len(ipSet) == 0 {
					delete(h.onlineIPs, id)
				}
			}
		}
	}

	if len(activeMap) == 0 {
		delete(h.ipLastActive, id)
	}
}

func (h *Hysteria2Service) cleanupStaleOnlineIPsLocked(now time.Time) {
	for id := range h.ipLastActive {
		h.cleanupStaleUserIPsLocked(id, now)
	}
}

// TraceStream registers a live HTTP/3 stream so revocation can close it. A
// stream opened on a session whose UID already left the committed user list is
// closed immediately instead of being registered.
func (t *hyTrafficLogger) TraceStream(stream server.HyStream, stats *server.StreamStats) {
	if stream == nil || stats == nil {
		return
	}

	t.svc.mu.Lock()
	if t.svc.committedUIDs != nil {
		if session, exists := t.svc.sessions[stats.AuthID]; exists && session != nil {
			if _, admitted := t.svc.committedUIDs[session.uid]; !admitted {
				uid := session.uid
				sessionID := stats.AuthID
				t.svc.mu.Unlock()
				_ = stream.Close()
				if t.svc.logger != nil {
					t.svc.logger.WithFields(log.Fields{"uid": uid, "session": sessionID}).Warn("Hysteria2 closing stream: user removed from committed user list")
				}
				return
			}
		}
	}
	if t.svc.tracedStreams == nil {
		t.svc.tracedStreams = make(map[server.HyStream]string)
	}
	t.svc.tracedStreams[stream] = stats.AuthID
	t.svc.mu.Unlock()
}

// UntraceStream drops a closed stream from the registry.
func (t *hyTrafficLogger) UntraceStream(stream server.HyStream) {
	t.svc.mu.Lock()
	delete(t.svc.tracedStreams, stream)
	t.svc.mu.Unlock()
}

// buildUIDCredentials indexes each admitted UID to the credential key that
// carries its current traffic counter and limiter. reconcileUsers inserts one
// record under both the UUID and Passwd keys; LimiterKey selects the primary
// key so rotated sessions meter against the record new sessions authenticate
// with. Duplicate-UID rows resolve deterministically to the smallest key.
func buildUIDCredentials(users map[string]userRecord) map[int]string {
	index := make(map[int]string, len(users))
	for credential, user := range users {
		if credential == "" {
			continue
		}
		key := user.LimiterKey
		if key == "" {
			key = credential
		}
		if current, ok := index[user.UID]; !ok || key < current {
			index[user.UID] = key
		}
	}
	return index
}

// applyCommittedUserRevocation records the UID set of a user list that was
// successfully committed to the runtime and closes every traced stream whose
// session UID is no longer admitted. It must run only after the list has been
// committed; failed fetches and rollbacks never reach this point.
//
// The admitted set is derived from the committed list, so restoring a UID
// clears its revocation on the next commit and idle sessions that survived
// (no stream to close, no traffic callback yet) resume forwarding.
func (h *Hysteria2Service) applyCommittedUserRevocation(users *[]api.UserInfo) {
	if h == nil || users == nil {
		return
	}

	admitted := make(map[int]struct{}, len(*users))
	for _, user := range *users {
		admitted[user.UID] = struct{}{}
	}

	type revokedSession struct {
		sessionID string
		uid       int
		streams   int
	}
	var revoked []revokedSession
	var closeStreams []server.HyStream

	h.mu.Lock()
	h.committedUIDs = admitted
	for sessionID, session := range h.sessions {
		if session == nil {
			continue
		}
		if _, ok := admitted[session.uid]; ok {
			continue
		}
		revoked = append(revoked, revokedSession{sessionID: sessionID, uid: session.uid})
	}
	if len(revoked) > 0 {
		bySession := make(map[string]*revokedSession, len(revoked))
		for i := range revoked {
			bySession[revoked[i].sessionID] = &revoked[i]
		}
		for stream, sessionID := range h.tracedStreams {
			entry, ok := bySession[sessionID]
			if !ok {
				continue
			}
			delete(h.tracedStreams, stream)
			closeStreams = append(closeStreams, stream)
			entry.streams++
		}
	}
	h.mu.Unlock()

	for _, stream := range closeStreams {
		_ = stream.Close()
	}
	for _, entry := range revoked {
		if h.logger != nil {
			h.logger.WithFields(log.Fields{"uid": entry.uid, "streams": entry.streams}).Warn("Hysteria2 closing connection: user removed from committed user list")
		}
	}
}

// syncUsers syncs the internal user map from the panel provided user list.
func (h *Hysteria2Service) syncUsers(userInfo *[]api.UserInfo) {
	nodeInfo, _, _ := h.appliedStateSnapshot()
	h.syncUsersFor(userInfo, nodeInfo)
}

func (h *Hysteria2Service) syncUsersFor(userInfo *[]api.UserInfo, nodeInfo *api.NodeInfo) {
	if userInfo == nil {
		return
	}

	var nodeLimit uint64
	if nodeInfo != nil {
		nodeLimit = nodeInfo.SpeedLimit
	}

	h.mu.Lock()
	h.users, h.rateLimiters = reconcileUsers(
		userInfo,
		nodeLimit,
		h.traffic,
		h.onlineIPs,
		h.ipLastActive,
		h.rateLimiters,
	)
	h.uidCredentials = buildUIDCredentials(h.users)
	h.userGeneration++
	admission := h.globalAdmission
	limits := userDeviceLimits(h.users)
	h.mu.Unlock()
	// Policy publication never performs network I/O; the manager's renewal
	// worker publishes it.
	if admission != nil {
		admission.SetUsers(limits)
	}
}

func reconcileUsers(
	userInfo *[]api.UserInfo,
	nodeLimit uint64,
	traffic map[int]*userTraffic,
	onlineIPs map[string]map[string]struct{},
	ipLastActive map[string]map[string]time.Time,
	rateLimiters map[string]*rate.Limiter,
) (map[string]userRecord, map[string]*rate.Limiter) {
	newUsers := make(map[string]userRecord, len(*userInfo))
	newRateLimiters := make(map[string]*rate.Limiter)

	for _, u := range *userInfo {
		// Primary auth key is UUID; fallback to Passwd for panels that
		// use the password field for Hysteria2 authentication.
		keys := []string{u.UUID, u.Passwd}
		limiterKey := u.UUID
		if limiterKey == "" {
			limiterKey = u.Passwd
		}
		rec := userRecord{
			UID:         u.UID,
			Email:       u.Email,
			DeviceLimit: u.DeviceLimit,
			SpeedLimit:  u.SpeedLimit,
			LimiterKey:  limiterKey,
		}

		// Pending traffic belongs to the UID; credentials remain auth keys.
		if _, ok := traffic[rec.UID]; !ok {
			traffic[rec.UID] = &userTraffic{}
		}

		limit := determineRate(nodeLimit, u.SpeedLimit)
		var limiter *rate.Limiter
		if limit > 0 {
			// Try to reuse an existing limiter if present.
			for _, k := range keys {
				if k == "" {
					continue
				}
				if old, ok := rateLimiters[k]; ok && old != nil {
					old.SetLimit(rate.Limit(limit))
					old.SetBurst(int(limit))
					limiter = old
					break
				}
			}
			if limiter == nil {
				limiter = rate.NewLimiter(rate.Limit(limit), int(limit))
			}
		}

		for _, k := range keys {
			if k == "" {
				continue
			}
			if _, ok := newUsers[k]; !ok {
				newUsers[k] = rec
			}
			if limiter != nil {
				newRateLimiters[k] = limiter
			}
		}
	}

	// Clean online IP records for removed users
	for uuid := range onlineIPs {
		if _, ok := newUsers[uuid]; !ok {
			delete(onlineIPs, uuid)
		}
	}
	// Clean ipLastActive records for removed users
	for uuid := range ipLastActive {
		if _, ok := newUsers[uuid]; !ok {
			delete(ipLastActive, uuid)
		}
	}
	return newUsers, newRateLimiters
}

type candidateUserState struct {
	users        map[string]userRecord
	traffic      map[int]*userTraffic
	overLimit    map[string]bool
	onlineIPs    map[string]map[string]struct{}
	ipLastActive map[string]map[string]time.Time
	rateLimiters map[string]*rate.Limiter
}

func (h *Hysteria2Service) buildCandidateUserState(userInfo *[]api.UserInfo, nodeInfo *api.NodeInfo) candidateUserState {
	h.mu.RLock()
	state := candidateUserState{
		users:        cloneUserRecords(h.users),
		traffic:      cloneUserTraffic(h.traffic),
		overLimit:    cloneBoolValues(h.overLimit),
		onlineIPs:    cloneStringSets(h.onlineIPs),
		ipLastActive: cloneLastActive(h.ipLastActive),
		rateLimiters: cloneRateLimiters(h.rateLimiters),
	}
	h.mu.RUnlock()

	var nodeLimit uint64
	if nodeInfo != nil {
		nodeLimit = nodeInfo.SpeedLimit
	}
	if userInfo != nil {
		state.users, state.rateLimiters = reconcileUsers(
			userInfo,
			nodeLimit,
			state.traffic,
			state.onlineIPs,
			state.ipLastActive,
			state.rateLimiters,
		)
	} else {
		state.rateLimiters = rebuildNodeRateLimiters(state.users, state.rateLimiters, nodeLimit)
	}
	return state
}

func cloneUserRecords(source map[string]userRecord) map[string]userRecord {
	cloned := make(map[string]userRecord, len(source))
	for key, value := range source {
		cloned[key] = value
	}
	return cloned
}

func cloneUserTraffic(source map[int]*userTraffic) map[int]*userTraffic {
	cloned := make(map[int]*userTraffic, len(source))
	for key, value := range source {
		if value == nil {
			cloned[key] = nil
			continue
		}
		snapshot := *value
		cloned[key] = &snapshot
	}
	return cloned
}

func cloneBoolValues(source map[string]bool) map[string]bool {
	cloned := make(map[string]bool, len(source))
	for key, value := range source {
		cloned[key] = value
	}
	return cloned
}

func cloneStringSets(source map[string]map[string]struct{}) map[string]map[string]struct{} {
	cloned := make(map[string]map[string]struct{}, len(source))
	for key, values := range source {
		valueCopy := make(map[string]struct{}, len(values))
		for value := range values {
			valueCopy[value] = struct{}{}
		}
		cloned[key] = valueCopy
	}
	return cloned
}

func cloneLastActive(source map[string]map[string]time.Time) map[string]map[string]time.Time {
	cloned := make(map[string]map[string]time.Time, len(source))
	for key, values := range source {
		valueCopy := make(map[string]time.Time, len(values))
		for value, lastActive := range values {
			valueCopy[value] = lastActive
		}
		cloned[key] = valueCopy
	}
	return cloned
}

func cloneRateLimiters(source map[string]*rate.Limiter) map[string]*rate.Limiter {
	cloned := make(map[string]*rate.Limiter, len(source))
	for key, limiter := range source {
		if limiter != nil {
			cloned[key] = rate.NewLimiter(limiter.Limit(), limiter.Burst())
		}
	}
	return cloned
}

func determineRate(nodeLimit, userLimit uint64) (limit uint64) {
	if nodeLimit == 0 || userLimit == 0 {
		if nodeLimit > userLimit {
			return nodeLimit
		} else if nodeLimit < userLimit {
			return userLimit
		}
		return 0
	}

	if nodeLimit > userLimit {
		return userLimit
	} else if nodeLimit < userLimit {
		return nodeLimit
	}
	return nodeLimit
}

func rebuildNodeRateLimiters(users map[string]userRecord, rateLimiters map[string]*rate.Limiter, nodeLimit uint64) map[string]*rate.Limiter {
	sharedByKey := make(map[string]*rate.Limiter)
	for key, user := range users {
		limiterKey := user.LimiterKey
		if limiterKey == "" {
			limiterKey = key
		}
		if rateLimiters[key] != nil {
			sharedByKey[limiterKey] = rateLimiters[key]
		}
	}

	updated := make(map[string]*rate.Limiter)
	for key, user := range users {
		limit := determineRate(nodeLimit, user.SpeedLimit)
		if limit == 0 {
			continue
		}
		limiterKey := user.LimiterKey
		if limiterKey == "" {
			limiterKey = key
		}
		limiter := sharedByKey[limiterKey]
		if limiter == nil {
			limiter = rateLimiters[key]
		}
		if limiter == nil {
			limiter = rate.NewLimiter(rate.Limit(limit), int(limit))
		} else {
			limiter.SetLimit(rate.Limit(limit))
			limiter.SetBurst(int(limit))
		}
		updated[key] = limiter
		sharedByKey[limiterKey] = limiter
	}
	return updated
}

func (h *Hysteria2Service) applyNodeRateLimitLocked(nodeLimit uint64) {
	h.rateLimiters = rebuildNodeRateLimiters(h.users, h.rateLimiters, nodeLimit)
}

// collectUsage builds traffic and online user reports and resets the
// corresponding in-memory counters.
//
// It returns a snapshot of the per-user traffic that was reported so that
// callers can restore the counters if reporting fails, avoiding silent
// loss of usage data.
func (h *Hysteria2Service) collectUsage() ([]api.UserTraffic, []api.OnlineUser, map[int]userTraffic) {
	h.mu.Lock()
	defer h.mu.Unlock()

	// snapshot keeps a copy of the counters that are being reported in this
	// cycle so that userMonitorContext can restore them on report failure.
	snapshot := make(map[int]userTraffic)
	var uts []api.UserTraffic
	for uid, t := range h.traffic {
		// The counter survives while the UID is absent from the list; it is
		// collected again after the UID returns, even with another credential.
		credential, ok := h.uidCredentials[uid]
		if !ok {
			continue
		}
		user, ok := h.users[credential]
		if !ok {
			continue
		}
		if t.Upload == 0 && t.Download == 0 {
			continue
		}
		snapshot[uid] = userTraffic{
			Upload:   t.Upload,
			Download: t.Download,
		}
		uts = append(uts, api.UserTraffic{
			UID:      user.UID,
			Email:    user.Email,
			Upload:   t.Upload,
			Download: t.Download,
		})
		// reset counters after taking the snapshot
		t.Upload = 0
		t.Download = 0
	}

	// Collect online users before clearing stale entries only.
	// For Hysteria2, long-lived connections may authenticate once and then remain
	// active without a fresh auth event every reporting cycle, so we keep active
	// IPs across cycles and rely on TTL cleanup instead of full map reset.
	var onlineUsers []api.OnlineUser
	if h.globalAdmission != nil {
		// Redis admission owns the shared guarantee: report the source IPs of
		// live sessions, including idle authenticated ones, instead of using
		// the local TTL snapshot.
		live := h.liveSessionIPsLocked()
		for uid, ips := range live {
			for _, ip := range ips {
				onlineUsers = append(onlineUsers, api.OnlineUser{UID: uid, IP: ip})
			}
		}
		return uts, onlineUsers, snapshot
	}
	h.cleanupStaleOnlineIPsLocked(time.Now())
	for uuid, ipSet := range h.onlineIPs {
		user, ok := h.users[uuid]
		if !ok {
			continue
		}
		for ip := range ipSet {
			onlineUsers = append(onlineUsers, api.OnlineUser{UID: user.UID, IP: ip})
		}
	}

	return uts, onlineUsers, snapshot
}

// restoreTraffic merges a previously captured snapshot back into the
// in-memory counters. This is used when ReportUserTraffic fails so that
// the usage data can be retried in a later reporting cycle.
func (h *Hysteria2Service) restoreTraffic(snapshot map[int]userTraffic) {
	if len(snapshot) == 0 {
		return
	}

	h.mu.Lock()
	defer h.mu.Unlock()

	for uid, snap := range snapshot {
		counter, ok := h.traffic[uid]
		if !ok || counter == nil {
			counter = &userTraffic{}
			h.traffic[uid] = counter
		}
		counter.Upload = trafficstats.Add(counter.Upload, uint64(snap.Upload))
		counter.Download = trafficstats.Add(counter.Download, uint64(snap.Download))
	}
}

func (h *Hysteria2Service) userMonitorContext(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	// delay to start
	_, tag, startAt := h.appliedStateSnapshot()
	if startAt.IsZero() || time.Since(startAt) < time.Duration(h.config.UpdatePeriodic)*time.Second {
		return nil
	}
	h.SubmitSnapshotSync(service.SnapshotSyncTrigger{
		Scope:      service.SnapshotSyncUsers | service.SnapshotSyncRules,
		Source:     service.SnapshotSyncSourcePolling,
		OccurredAt: time.Now(),
	})

	// Get server status
	CPU, Mem, Disk, Uptime, err := serverstatus.GetSystemInfo()
	if err != nil {
		h.logger.Print(err)
	} else {
		if err = api.ReportNodeStatusContext(ctx, h.apiClient, &api.NodeStatus{CPU: CPU, Mem: Mem, Disk: Disk, Uptime: Uptime}); err != nil {
			h.logger.Print(err)
		}
	}

	h.mu.Lock()
	h.cleanupStaleOnlineIPsLocked(time.Now())
	h.mu.Unlock()

	// Collect traffic & online users
	if err := ctx.Err(); err != nil {
		return err
	}
	userTraffic, onlineUsers, snapshot := h.collectUsage()
	h.health.SetTrafficBacklog(len(userTraffic))
	if err := ctx.Err(); err != nil {
		h.restoreTraffic(snapshot)
		return err
	}
	if len(userTraffic) > 0 {
		var reportErr error
		if !h.config.DisableUploadTraffic {
			reportErr = api.ReportUserTrafficContext(ctx, h.apiClient, &userTraffic)
		}
		if reportErr != nil {
			h.logger.Print(reportErr)
			// Restore counters so traffic is not lost and can be retried.
			h.restoreTraffic(snapshot)
			h.health.RecordFailure(service.FailureStageReport, time.Now())
		} else {
			h.health.SetTrafficBacklog(0)
		}
	} else {
		h.health.SetTrafficBacklog(0)
	}
	if len(onlineUsers) > 0 {
		if err = api.ReportNodeOnlineUsersContext(ctx, h.apiClient, &onlineUsers); err != nil {
			h.logger.Print(err)
		}
	}

	// Report Illegal user
	if h.rules != nil {
		if detectResult, err := h.rules.GetDetectResult(tag); err != nil {
			h.logger.Print(err)
		} else if len(*detectResult) > 0 {
			if err = api.ReportIllegalContext(ctx, h.apiClient, detectResult); err != nil {
				h.logger.Print(err)
			} else {
				h.logger.Printf("Report %d illegal behaviors", len(*detectResult))
			}
		}
	}

	return nil
}

func (h *Hysteria2Service) nodeMonitorContext(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	// delay to start, keep in sync with userMonitorContext behaviour
	_, _, startAt := h.appliedStateSnapshot()
	if startAt.IsZero() || time.Since(startAt) < time.Duration(h.config.UpdatePeriodic)*time.Second {
		return nil
	}

	h.SubmitSnapshotSync(service.SnapshotSyncTrigger{
		Scope:      service.SnapshotSyncNode,
		Source:     service.SnapshotSyncSourcePolling,
		OccurredAt: time.Now(),
	})
	return nil
}
