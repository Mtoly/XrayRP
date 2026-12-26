package anytls

import (
	"context"
	"errors"
	"time"

	"github.com/sagernet/sing-box/option"
	log "github.com/sirupsen/logrus"
	"golang.org/x/time/rate"

	"github.com/Mtoly/XrayRP/api"
	"github.com/Mtoly/XrayRP/common/serverstatus"
	"github.com/Mtoly/XrayRP/service"
	"github.com/Mtoly/XrayRP/service/internal/trafficstats"
)

// syncUsers installs a user snapshot in the published runtime before changing
// in-memory user state. Callers hold reloadMu so the runtime cannot be
// replaced concurrently.
func (s *AnyTLSService) syncUsers(userInfo *[]api.UserInfo) error {
	if userInfo == nil {
		return nil
	}

	nodeInfo, _, _ := s.appliedStateSnapshot()
	var nodeLimit uint64
	if nodeInfo != nil {
		nodeLimit = nodeInfo.SpeedLimit
	}
	s.lifecycleMu.Lock()
	runtime := s.box
	s.lifecycleMu.Unlock()
	if runtime == nil {
		return errors.New("no published AnyTLS runtime")
	}

	s.mu.Lock()
	state := reconcileUserState(*userInfo, nodeLimit, userState{
		traffic:      s.traffic,
		onlineIPs:    s.onlineIPs,
		ipLastActive: s.ipLastActive,
	})
	if err := runtime.UpdateUsers(state.authUsers); err != nil {
		s.mu.Unlock()
		return err
	}
	s.applyUserStateLocked(state)
	admission := s.globalAdmission
	limits := userDeviceLimits(state.users)
	s.mu.Unlock()
	if admission != nil {
		admission.SetUsers(limits)
	}
	return nil
}

func (s *AnyTLSService) buildCandidateUserState(userInfo *[]api.UserInfo, nodeInfo *api.NodeInfo) userState {
	state := s.cloneCandidateUserState()
	if userInfo == nil {
		return state
	}
	var nodeLimit uint64
	if nodeInfo != nil {
		nodeLimit = nodeInfo.SpeedLimit
	}
	return reconcileUserState(*userInfo, nodeLimit, state)
}

func (s *AnyTLSService) cloneCandidateUserState() userState {
	s.mu.RLock()
	defer s.mu.RUnlock()

	state := userState{
		users:        make(map[string]userRecord, len(s.users)),
		traffic:      make(map[int]*userTraffic, len(s.traffic)),
		onlineIPs:    make(map[int]map[string]struct{}, len(s.onlineIPs)),
		ipLastActive: make(map[int]map[string]time.Time, len(s.ipLastActive)),
		authUsers:    append([]option.AnyTLSUser(nil), s.authUsers...),
	}
	for key, user := range s.users {
		state.users[key] = user
	}
	for key, traffic := range s.traffic {
		if traffic == nil {
			state.traffic[key] = nil
			continue
		}
		cloned := *traffic
		state.traffic[key] = &cloned
	}
	for key, ips := range s.onlineIPs {
		cloned := make(map[string]struct{}, len(ips))
		for ip := range ips {
			cloned[ip] = struct{}{}
		}
		state.onlineIPs[key] = cloned
	}
	for key, activity := range s.ipLastActive {
		cloned := make(map[string]time.Time, len(activity))
		for ip, seenAt := range activity {
			cloned[ip] = seenAt
		}
		state.ipLastActive[key] = cloned
	}
	return state
}

func (s *AnyTLSService) authUsersSnapshot() []option.AnyTLSUser {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return append([]option.AnyTLSUser(nil), s.authUsers...)
}

func reconcileUserState(userInfo []api.UserInfo, nodeLimit uint64, state userState) userState {
	if state.traffic == nil {
		state.traffic = make(map[int]*userTraffic)
	}
	if state.onlineIPs == nil {
		state.onlineIPs = make(map[int]map[string]struct{})
	}
	if state.ipLastActive == nil {
		state.ipLastActive = make(map[int]map[string]time.Time)
	}

	newUsers := make(map[string]userRecord, len(userInfo))
	authUsers := make([]option.AnyTLSUser, 0, len(userInfo)*2)
	limits := make(map[int]uint64, len(userInfo))

	for _, u := range userInfo {
		rec := userRecord{
			UID:         u.UID,
			Email:       u.Email,
			DeviceLimit: u.DeviceLimit,
			SpeedLimit:  u.SpeedLimit,
		}

		limits[rec.UID] = determineRate(nodeLimit, u.SpeedLimit)

		// Pending traffic belongs to the UID, not to the credential that
		// happened to carry it. UUID and Passwd remain authentication aliases.
		if _, ok := state.traffic[rec.UID]; !ok {
			state.traffic[rec.UID] = &userTraffic{}
		}
		for _, k := range []string{u.UUID, u.Passwd} {
			if k == "" {
				continue
			}
			if _, ok := newUsers[k]; !ok {
				newUsers[k] = rec
			}
		}

		if u.UUID != "" {
			authUsers = append(authUsers, option.AnyTLSUser{
				Name:     u.UUID,
				Password: u.UUID,
			})
		}
		if u.Passwd != "" && u.Passwd != u.UUID {
			authUsers = append(authUsers, option.AnyTLSUser{
				Name:     u.Passwd,
				Password: u.Passwd,
			})
		}
	}

	state.users = newUsers
	state.authUsers = authUsers
	state.limits = limits

	return state
}

func (s *AnyTLSService) applyUserStateLocked(state userState) {
	// User updates affect new authentication; established streams of removed
	// users are closed by applyCommittedUserRevocation after the list commits.
	s.users = state.users
	s.traffic = state.traffic
	s.onlineIPs = state.onlineIPs
	s.ipLastActive = state.ipLastActive
	s.authUsers = state.authUsers
	s.uidCredentials = buildUIDCredentials(state.users)
	s.applyUserLimitsLocked(state.limits)
	s.policyGeneration++
}

// buildUIDCredentials picks one deterministic credential per UID so usage and
// throttling stay attached to the user across credential rotation.
func buildUIDCredentials(users map[string]userRecord) map[int]string {
	credentials := make(map[int]string, len(users))
	for key, user := range users {
		existing, ok := credentials[user.UID]
		if !ok || key < existing {
			credentials[user.UID] = key
		}
	}
	return credentials
}

// applyUserLimitsLocked publishes the per-UID limit map. Existing slots keep
// their identity so live streams observe limit changes without re-lookup, and
// a zero limit is stored as a nil limiter to lift throttling in place.
func (s *AnyTLSService) applyUserLimitsLocked(limits map[int]uint64) {
	slots := make(map[int]*userRate, len(limits))
	for uid, limit := range limits {
		slot := s.rateSlots[uid]
		if slot == nil {
			slot = &userRate{}
		}
		limiter := slot.load()
		switch {
		case limit == 0:
			if limiter != nil {
				slot.store(nil)
			}
		case limiter == nil:
			slot.store(rate.NewLimiter(rate.Limit(limit), int(limit)))
		default:
			limiter.SetLimit(rate.Limit(limit))
			limiter.SetBurst(int(limit))
		}
		slots[uid] = slot
	}
	s.rateSlots = slots
}

func (s *AnyTLSService) recordTraffic(uid int, up, down uint64, host string) {
	s.mu.Lock()
	defer s.mu.Unlock()

	// Only currently admitted UIDs meter new traffic. Pending counters of
	// UIDs that temporarily leave the list are kept untouched below and are
	// collected again if the UID returns.
	if _, ok := s.uidCredentials[uid]; !ok {
		return
	}

	t, ok := s.traffic[uid]
	if !ok {
		t = &userTraffic{}
		s.traffic[uid] = t
	}
	t.Upload = trafficstats.Add(t.Upload, up)
	t.Download = trafficstats.Add(t.Download, down)

	// Admission owns online membership. Late traffic must not recreate an IP
	// after its last connection released the reservation. Device state is
	// keyed by UID so a credential rotation keeps one shared quota.
	if _, ok := s.onlineIPs[uid][host]; ok {
		s.ipLastActive[uid][host] = time.Now()
	}
}

// registerLiveConn admits a wrapper into the revocation registry only while
// the credential still maps to uid under the current user list. Rechecking
// under s.mu closes the race between admission revalidation and a removal
// applied right before registration.
func (s *AnyTLSService) registerLiveConn(conn revocableConn, credential string, uid int) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	current, ok := s.users[credential]
	if !ok || current.UID != uid {
		return false
	}
	if s.liveConns == nil {
		s.liveConns = make(map[revocableConn]struct{})
	}
	s.liveConns[conn] = struct{}{}
	return true
}

func (s *AnyTLSService) unregisterLiveConn(conn revocableConn) {
	s.mu.Lock()
	delete(s.liveConns, conn)
	s.mu.Unlock()
}

// applyCommittedUserRevocation closes streams and associations whose UID is
// absent from the committed user list. It must run only after commit(), so a
// failed or uncommitted apply never touches live connections, and wrappers
// are closed outside s.mu because Close releases the device reservation under
// that lock.
func (s *AnyTLSService) applyCommittedUserRevocation(users *[]api.UserInfo) {
	if users == nil {
		return
	}
	admitted := make(map[int]struct{}, len(*users))
	for _, user := range *users {
		admitted[user.UID] = struct{}{}
	}

	s.mu.Lock()
	revoked := make(map[int][]revocableConn)
	for conn := range s.liveConns {
		uid := conn.revocationUID()
		if _, ok := admitted[uid]; ok {
			continue
		}
		revoked[uid] = append(revoked[uid], conn)
	}
	for _, conns := range revoked {
		for _, conn := range conns {
			delete(s.liveConns, conn)
		}
	}
	s.mu.Unlock()

	for uid, conns := range revoked {
		for _, conn := range conns {
			if err := conn.Close(); err != nil && s.logger != nil {
				s.logger.WithFields(log.Fields{"uid": uid, "error": err}).Warn("failed to close revoked AnyTLS connection")
			}
		}
		if s.logger != nil {
			s.logger.WithFields(log.Fields{"uid": uid, "connections": len(conns)}).Warn("revoked AnyTLS user connections")
		}
	}
}

// allowConnection reserves one connection slot for an authenticated user and
// returns this connection's shared global lease, if any.
//
// Redis admission runs outside s.mu: the user snapshot and manager are read
// under a read lock, the shared reservation happens without locks, and the
// local slot is only published after the same user policy and manager are
// revalidated. Any rejection aborts the tentative Redis hold so a denied
// connection never leaves a phantom reservation behind.
func (s *AnyTLSService) allowConnection(ctx context.Context, uuid, ip string) (*deviceConnections, globalLease, bool) {
	host := admissionHost(ip)

	s.mu.RLock()
	user, known := s.users[uuid]
	admission := s.globalAdmission
	generation := s.policyGeneration
	var existing *deviceConnections
	if known {
		existing = s.connections[user.UID][host]
	}
	s.mu.RUnlock()

	if !known {
		return nil, nil, false
	}
	uid := user.UID

	// A live reservation for this user and IP already holds the local slot.
	// Reusing it is local-only; in Redis mode each connection owns its own
	// global lease so renewal stops exactly when that connection closes.
	if existing != nil && admission == nil {
		s.mu.Lock()
		current, stillKnown := s.users[uuid]
		device := s.connections[uid][host]
		if !stillKnown || current != user || device != existing || s.globalAdmission != admission || s.policyGeneration != generation {
			s.mu.Unlock()
			return nil, nil, false
		}
		device.count++
		s.onlineIPs[uid][host] = struct{}{}
		s.ipLastActive[uid][host] = time.Now()
		s.mu.Unlock()
		return device, nil, true
	}

	var lease globalLease
	if admission != nil {
		acquired, err := admission.Acquire(admissionContext(ctx), user.UID, host, user.DeviceLimit)
		if err != nil {
			s.logger.WithFields(log.Fields{
				"uid":    user.UID,
				"remote": ip,
			}).Warn("AnyTLS global device admission rejected connection")
			return nil, nil, false
		}
		lease = acquired
	}

	s.mu.Lock()
	current, stillKnown := s.users[uuid]
	if !stillKnown || current != user || s.globalAdmission != admission || s.policyGeneration != generation {
		s.mu.Unlock()
		abortGlobalLease(lease)
		return nil, nil, false
	}

	// The shared manager owns distributed capacity. Local capacity would
	// otherwise count /64-normalized IPs as separate devices, so it is only
	// applied in local-only mode. Online/reporting state is preserved either
	// way.
	if admission == nil && current.DeviceLimit > 0 {
		if _, exists := s.onlineIPs[uid][host]; !exists && len(s.onlineIPs[uid]) >= current.DeviceLimit {
			s.mu.Unlock()
			s.logger.WithFields(log.Fields{
				"uid":         current.UID,
				"deviceLimit": current.DeviceLimit,
				"remote":      ip,
			}).Warn("AnyTLS user exceeded device limit")
			return nil, nil, false
		}
	}

	if s.onlineIPs == nil {
		s.onlineIPs = make(map[int]map[string]struct{})
	}
	ips, ok := s.onlineIPs[uid]
	if !ok {
		ips = make(map[string]struct{})
		s.onlineIPs[uid] = ips
	}
	ips[host] = struct{}{}

	if s.ipLastActive == nil {
		s.ipLastActive = make(map[int]map[string]time.Time)
	}
	activeMap, ok := s.ipLastActive[uid]
	if !ok {
		activeMap = make(map[string]time.Time)
		s.ipLastActive[uid] = activeMap
	}
	activeMap[host] = time.Now()

	if s.connections == nil {
		s.connections = make(map[int]map[string]*deviceConnections)
	}
	if s.connections[uid] == nil {
		s.connections[uid] = make(map[string]*deviceConnections)
	}
	device := s.connections[uid][host]
	if device == nil {
		device = &deviceConnections{}
		s.connections[uid][host] = device
	}
	device.count++
	s.mu.Unlock()

	if lease != nil {
		if err := lease.Commit(); err != nil {
			s.logger.WithFields(log.Fields{
				"uid":    user.UID,
				"remote": ip,
			}).Warn("AnyTLS global device admission commit failed, rejecting connection")
			s.releaseConnection(uid, host, device)
			_ = closeGlobalLease(lease)
			return nil, nil, false
		}
	}
	return device, lease, true
}

func (s *AnyTLSService) collectUsage() ([]api.UserTraffic, []api.OnlineUser, map[int]userTraffic) {
	s.mu.Lock()
	defer s.mu.Unlock()

	snapshot := make(map[int]userTraffic)
	var uts []api.UserTraffic
	for uid, t := range s.traffic {
		// The counter survives while the UID is absent from the list; it is
		// collected again after the UID returns, even with another credential.
		credential, ok := s.uidCredentials[uid]
		if !ok {
			continue
		}
		user, ok := s.users[credential]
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
		t.Upload = 0
		t.Download = 0
	}

	// Reporting observes admission state without consuming connection ownership.
	// Device state is keyed by UID, so rotation and mixed credentials report
	// each online device exactly once.
	var online []api.OnlineUser
	for uid, ipSet := range s.onlineIPs {
		user, ok := s.users[s.uidCredentials[uid]]
		if !ok {
			continue
		}
		for ip := range ipSet {
			online = append(online, api.OnlineUser{UID: user.UID, IP: ip})
		}
	}

	return uts, online, snapshot
}

func (s *AnyTLSService) restoreTraffic(snapshot map[int]userTraffic) {
	if len(snapshot) == 0 {
		return
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	for uid, snap := range snapshot {
		counter, ok := s.traffic[uid]
		if !ok || counter == nil {
			counter = &userTraffic{}
			s.traffic[uid] = counter
		}
		counter.Upload = trafficstats.Add(counter.Upload, uint64(snap.Upload))
		counter.Download = trafficstats.Add(counter.Download, uint64(snap.Download))
	}
}

func (s *AnyTLSService) userMonitorContext(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	_, tag, startAt := s.appliedStateSnapshot()
	if startAt.IsZero() || time.Since(startAt) < time.Duration(s.config.UpdatePeriodic)*time.Second {
		return nil
	}
	s.SubmitSnapshotSync(service.SnapshotSyncTrigger{
		Scope:      service.SnapshotSyncUsers | service.SnapshotSyncRules,
		Source:     service.SnapshotSyncSourcePolling,
		OccurredAt: time.Now(),
	})

	CPU, Mem, Disk, Uptime, err := serverstatus.GetSystemInfo()
	if err != nil {
		s.logger.Print(err)
	} else {
		if err = api.ReportNodeStatusContext(ctx, s.apiClient, &api.NodeStatus{CPU: CPU, Mem: Mem, Disk: Disk, Uptime: Uptime}); err != nil {
			s.logger.Print(err)
		}
	}

	if err := ctx.Err(); err != nil {
		return err
	}
	userTraffic, onlineUsers, snapshot := s.collectUsage()
	s.health.SetTrafficBacklog(len(userTraffic))
	if err := ctx.Err(); err != nil {
		s.restoreTraffic(snapshot)
		return err
	}
	if len(userTraffic) > 0 && !s.config.DisableUploadTraffic {
		if err = api.ReportUserTrafficContext(ctx, s.apiClient, &userTraffic); err != nil {
			s.logger.Print(err)
			// Restore counters so traffic is not lost and can be retried.
			s.restoreTraffic(snapshot)
			s.health.RecordFailure(service.FailureStageReport, time.Now())
		} else {
			s.health.SetTrafficBacklog(0)
		}
	} else {
		s.health.SetTrafficBacklog(0)
	}
	if len(onlineUsers) > 0 {
		if err = api.ReportNodeOnlineUsersContext(ctx, s.apiClient, &onlineUsers); err != nil {
			s.logger.Print(err)
		}
	}

	// Report Illegal user
	if s.rules != nil {
		if detectResult, err := s.rules.GetDetectResult(tag); err != nil {
			s.logger.Print(err)
		} else if len(*detectResult) > 0 {
			if err = api.ReportIllegalContext(ctx, s.apiClient, detectResult); err != nil {
				s.logger.Print(err)
			} else {
				s.logger.Printf("Report %d illegal behaviors", len(*detectResult))
			}
		}
	}

	return nil
}

func (s *AnyTLSService) nodeMonitorContext(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	_, _, startAt := s.appliedStateSnapshot()
	if startAt.IsZero() || time.Since(startAt) < time.Duration(s.config.UpdatePeriodic)*time.Second {
		return nil
	}

	s.SubmitSnapshotSync(service.SnapshotSyncTrigger{
		Scope:      service.SnapshotSyncNode,
		Source:     service.SnapshotSyncSourcePolling,
		OccurredAt: time.Now(),
	})
	return nil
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

func (s *AnyTLSService) applyNodeRateLimitLocked(nodeLimit uint64) {
	credentials := buildUIDCredentials(s.users)
	limits := make(map[int]uint64, len(credentials))
	for uid, credential := range credentials {
		limits[uid] = determineRate(nodeLimit, s.users[credential].SpeedLimit)
	}
	s.applyUserLimitsLocked(limits)
}
