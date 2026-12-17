package anytls

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	M "github.com/sagernet/sing/common/metadata"

	"github.com/Mtoly/XrayRP/api"
	"github.com/Mtoly/XrayRP/service/controller"
)

func newRevocationTestService(t *testing.T, users []api.UserInfo) (*AnyTLSService, *configurablePanelClient, *fakeRuntimeInstance) {
	t.Helper()
	client := &configurablePanelClient{users: users}
	svc := New(client, &controller.Config{})
	runtime := &fakeRuntimeInstance{events: &lifecycleEvents{}}
	svc.lifecycleMu.Lock()
	svc.nodeInfo = &api.NodeInfo{NodeType: "AnyTLS", NodeID: 8}
	svc.box = runtime
	svc.state = stateRunning
	svc.lifecycleMu.Unlock()
	if err := svc.syncUsers(&users); err != nil {
		t.Fatalf("initial syncUsers() error = %v", err)
	}
	return svc, client, runtime
}

func applyTestUserList(t *testing.T, svc *AnyTLSService, client *configurablePanelClient, users []api.UserInfo) error {
	t.Helper()
	client.users = users
	return svc.syncUserSnapshotContext(context.Background())
}

func trackTestStream(t *testing.T, svc *AnyTLSService, ctx context.Context, user, source string) (*connCounter, *limiterTestConn) {
	t.Helper()
	conn := &limiterTestConn{remoteAddr: limiterTestAddr(source)}
	tracked := (&anyTLSTracker{svc: svc}).RoutedConnection(ctx, conn, adapter.InboundContext{
		User:   user,
		Source: M.ParseSocksaddr(source),
	}, nil, nil)
	counter, ok := tracked.(*connCounter)
	if !ok {
		t.Fatalf("RoutedConnection() = %T, want *connCounter", tracked)
	}
	if counter.blocked {
		t.Fatalf("RoutedConnection() blocked tracked user %q", user)
	}
	return counter, conn
}

func trackTestPacket(t *testing.T, svc *AnyTLSService, ctx context.Context, user, source string) (*packetConnCounter, *limiterTestPacketConn) {
	t.Helper()
	conn := &limiterTestPacketConn{}
	tracked := (&anyTLSTracker{svc: svc}).RoutedPacketConnection(ctx, conn, adapter.InboundContext{
		User:   user,
		Source: M.ParseSocksaddr(source),
	}, nil, nil)
	counter, ok := tracked.(*packetConnCounter)
	if !ok {
		t.Fatalf("RoutedPacketConnection() = %T, want *packetConnCounter", tracked)
	}
	if counter.blocked {
		t.Fatalf("RoutedPacketConnection() blocked tracked user %q", user)
	}
	return counter, conn
}

func TestAnyTLSRemovalClosesEstablishedStreamsAndAssociations(t *testing.T) {
	users := []api.UserInfo{
		{UID: 101, UUID: "uuid-a", Passwd: "pass-a", Email: "a@example.test"},
		{UID: 102, UUID: "uuid-b", Passwd: "pass-b", Email: "b@example.test"},
	}
	svc, client, _ := newRevocationTestService(t, users)
	ctx := context.Background()
	_, streamA1 := trackTestStream(t, svc, ctx, "uuid-a", "192.0.2.1:1101")
	_, streamAPasswd := trackTestStream(t, svc, ctx, "pass-a", "192.0.2.2:1102")
	streamB, connB := trackTestStream(t, svc, ctx, "uuid-b", "192.0.2.3:1103")
	_, packetA := trackTestPacket(t, svc, ctx, "uuid-a", "192.0.2.4:1104")
	_, connPacketB := trackTestPacket(t, svc, ctx, "uuid-b", "192.0.2.5:1105")

	if err := applyTestUserList(t, svc, client, []api.UserInfo{{UID: 102, UUID: "uuid-b", Passwd: "pass-b", Email: "b@example.test"}}); err != nil {
		t.Fatalf("apply removal list error = %v", err)
	}
	if !streamA1.closed || !streamAPasswd.closed || !packetA.closed {
		t.Fatalf("removed user's connections not closed: uuid=%v passwd=%v packet=%v", streamA1.closed, streamAPasswd.closed, packetA.closed)
	}
	if connB.closed || connPacketB.closed {
		t.Fatalf("other user's connections were closed: stream=%v packet=%v", connB.closed, connPacketB.closed)
	}
	if _, err := streamB.Write([]byte{1}); err != nil {
		t.Fatalf("other user's stream write error = %v", err)
	}
	svc.mu.RLock()
	_, stillReserved := svc.connections[101]
	svc.mu.RUnlock()
	if stillReserved {
		t.Fatal("device reservation for removed user was not released")
	}
}

func TestAnyTLSRemovalReleasesGlobalLeases(t *testing.T) {
	users := []api.UserInfo{{UID: 101, UUID: "uuid-a", Email: "a@example.test"}}
	svc, client, _ := newRevocationTestService(t, users)
	admission := &fakeGlobalAdmission{nextLease: &fakeAdmissionLease{}}
	svc.mu.Lock()
	svc.globalAdmission = admission
	svc.mu.Unlock()

	trackTestStream(t, svc, context.Background(), "uuid-a", "192.0.2.1:1101")
	if acquires := admission.acquireCalls(); len(acquires) != 1 {
		t.Fatalf("acquired leases = %d, want 1", len(acquires))
	}
	if err := applyTestUserList(t, svc, client, []api.UserInfo{}); err != nil {
		t.Fatalf("apply empty list error = %v", err)
	}
	commits, aborts, closes := admission.nextLease.counts()
	if commits != 1 {
		t.Fatalf("lease commits = %d, want 1", commits)
	}
	if closes != 1 {
		t.Fatalf("lease closes = %d, want 1 after revocation", closes)
	}
	if aborts != 0 {
		t.Fatalf("lease aborts = %d, want 0", aborts)
	}
}

func TestAnyTLSRotationKeepsEstablishedStreamsAndMetersUnderCurrentCredential(t *testing.T) {
	users := []api.UserInfo{
		{UID: 101, UUID: "uuid-old", Email: "a@example.test"},
		{UID: 102, UUID: "uuid-b", Email: "b@example.test"},
	}
	svc, client, _ := newRevocationTestService(t, users)
	old, connOld := trackTestStream(t, svc, context.Background(), "uuid-old", "192.0.2.1:1101")

	if err := applyTestUserList(t, svc, client, []api.UserInfo{
		{UID: 101, UUID: "uuid-new", Email: "a@example.test"},
		{UID: 102, UUID: "uuid-b", Email: "b@example.test"},
	}); err != nil {
		t.Fatalf("apply rotation list error = %v", err)
	}
	if connOld.closed {
		t.Fatal("rotation closed the established stream")
	}
	if _, err := old.Write([]byte{1}); err != nil {
		t.Fatalf("old stream write after rotation error = %v", err)
	}
	if _, err := old.Write([]byte{1}); err != nil {
		t.Fatalf("old stream second write after rotation error = %v", err)
	}
	fresh, _ := trackTestStream(t, svc, context.Background(), "uuid-new", "192.0.2.2:1102")
	if _, err := fresh.Write([]byte{1}); err != nil {
		t.Fatalf("new credential stream write error = %v", err)
	}

	svc.mu.RLock()
	current := svc.traffic["uuid-new"]
	stale := svc.traffic["uuid-old"]
	svc.mu.RUnlock()
	if current == nil || current.Download != 3 {
		t.Fatalf("current credential traffic = %#v, want 3 bytes from old and new streams", current)
	}
	if stale != nil && stale.Download != 0 {
		t.Fatalf("rotated-out credential received new traffic: %#v", stale)
	}
}

func TestAnyTLSRotationAppliesSharedLimitToOldAndNewStreams(t *testing.T) {
	users := []api.UserInfo{
		{UID: 101, UUID: "uuid-old", Email: "a@example.test"},
		{UID: 102, UUID: "uuid-b", Email: "b@example.test"},
	}
	svc, client, _ := newRevocationTestService(t, users)
	oldCtx, cancelOld := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancelOld()
	old, _ := trackTestStream(t, svc, oldCtx, "uuid-old", "192.0.2.1:1101")
	if _, err := old.Write([]byte{1}); err != nil {
		t.Fatalf("unlimited old stream write error = %v", err)
	}

	if err := applyTestUserList(t, svc, client, []api.UserInfo{
		{UID: 101, UUID: "uuid-new", Email: "a@example.test", SpeedLimit: 1},
		{UID: 102, UUID: "uuid-b", Email: "b@example.test"},
	}); err != nil {
		t.Fatalf("apply rotation with limit error = %v", err)
	}
	if _, err := old.Write([]byte{1}); err != nil {
		t.Fatalf("first limited write on rotated stream error = %v", err)
	}
	if _, err := old.Write([]byte{1}); err == nil {
		t.Fatal("rotated stream was not throttled by the new limit")
	}

	newCtx, cancelNew := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancelNew()
	fresh, _ := trackTestStream(t, svc, newCtx, "uuid-new", "192.0.2.2:1102")
	if _, err := fresh.Write([]byte{1}); err == nil {
		t.Fatal("new stream did not share the rotated user's limiter budget")
	}
}

func TestAnyTLSRotationToUnlimitedLiftsThrottle(t *testing.T) {
	users := []api.UserInfo{
		{UID: 101, UUID: "uuid-old", Email: "a@example.test", SpeedLimit: 1},
		{UID: 102, UUID: "uuid-b", Email: "b@example.test"},
	}
	svc, client, _ := newRevocationTestService(t, users)
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	old, _ := trackTestStream(t, svc, ctx, "uuid-old", "192.0.2.1:1101")
	if _, err := old.Write([]byte{1}); err != nil {
		t.Fatalf("first limited write error = %v", err)
	}

	if err := applyTestUserList(t, svc, client, []api.UserInfo{
		{UID: 101, UUID: "uuid-new", Email: "a@example.test"},
		{UID: 102, UUID: "uuid-b", Email: "b@example.test"},
	}); err != nil {
		t.Fatalf("apply unlimited rotation error = %v", err)
	}
	if _, err := old.Write([]byte{1}); err != nil {
		t.Fatalf("rotated stream still throttled after limit removal: %v", err)
	}
}

func TestAnyTLSRotationRejectsNewStreamsOnOldCredential(t *testing.T) {
	users := []api.UserInfo{
		{UID: 101, UUID: "uuid-old", Email: "a@example.test"},
		{UID: 102, UUID: "uuid-b", Email: "b@example.test"},
	}
	svc, client, _ := newRevocationTestService(t, users)
	if err := applyTestUserList(t, svc, client, []api.UserInfo{
		{UID: 101, UUID: "uuid-new", Email: "a@example.test"},
		{UID: 102, UUID: "uuid-b", Email: "b@example.test"},
	}); err != nil {
		t.Fatalf("apply rotation list error = %v", err)
	}

	newTracker := func() *anyTLSTracker { return &anyTLSTracker{svc: svc} }
	inbound := adapter.InboundContext{User: "uuid-old", Source: M.ParseSocksaddr("192.0.2.1:1101")}

	t.Run("stream", func(t *testing.T) {
		conn := &limiterTestConn{remoteAddr: limiterTestAddr("192.0.2.1:1101")}
		tracked := newTracker().RoutedConnection(context.Background(), conn, inbound, nil, nil)
		counter, ok := tracked.(*connCounter)
		if !ok || !counter.blocked {
			t.Fatalf("old-credential stream = %#v, want blocked", tracked)
		}
		if !conn.closed {
			t.Fatal("old-credential stream was not closed")
		}
	})

	t.Run("packet", func(t *testing.T) {
		conn := &limiterTestPacketConn{}
		tracked := newTracker().RoutedPacketConnection(context.Background(), conn, inbound, nil, nil)
		counter, ok := tracked.(*packetConnCounter)
		if !ok || !counter.blocked {
			t.Fatalf("old-credential association = %#v, want blocked", tracked)
		}
		if !conn.closed {
			t.Fatal("old-credential association was not closed")
		}
	})
}

// UUID and Passwd are aliases of one user: they share the device quota and
// the speed budget, and traffic/online reporting is deduplicated by UID.
func TestAnyTLSDualCredentialsShareQuotaLimitAndDedupe(t *testing.T) {
	users := []api.UserInfo{{UID: 101, UUID: "uuid-a", Passwd: "pass-a", Email: "a@example.test", DeviceLimit: 1}}
	svc, _, _ := newRevocationTestService(t, users)
	ctx := context.Background()

	_, connUUID := trackTestStream(t, svc, ctx, "uuid-a", "192.0.2.1:1101")
	_, connPasswd := trackTestStream(t, svc, ctx, "pass-a", "192.0.2.1:1102")
	if connUUID.closed || connPasswd.closed {
		t.Fatal("same user's second credential was rejected despite shared slot")
	}
	if _, _, admitted := svc.allowConnection(ctx, "pass-a", "192.0.2.2:1103"); admitted {
		t.Fatal("second device admitted under a different credential; quota is not shared")
	}

	streamUUID, _ := trackTestStream(t, svc, ctx, "uuid-a", "192.0.2.1:1104")
	streamPasswd, _ := trackTestStream(t, svc, ctx, "pass-a", "192.0.2.1:1105")
	if _, err := streamUUID.Write([]byte{1, 1}); err != nil {
		t.Fatalf("uuid stream write error = %v", err)
	}
	if _, err := streamPasswd.Write([]byte{1}); err != nil {
		t.Fatalf("passwd stream write error = %v", err)
	}
	traffic, online, _ := svc.collectUsage()
	if len(traffic) != 1 || traffic[0].UID != 101 || traffic[0].Download != 3 {
		t.Fatalf("traffic = %#v, want one UID 101 entry with 3 bytes", traffic)
	}
	if len(online) != 1 || online[0].IP != "192.0.2.1" {
		t.Fatalf("online = %#v, want one deduplicated device", online)
	}
}

func TestAnyTLSDualCredentialsShareSpeedBudget(t *testing.T) {
	users := []api.UserInfo{{UID: 101, UUID: "uuid-a", Passwd: "pass-a", Email: "a@example.test", SpeedLimit: 1}}
	svc, _, _ := newRevocationTestService(t, users)
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()

	uuidStream, _ := trackTestStream(t, svc, ctx, "uuid-a", "192.0.2.1:1101")
	if _, err := uuidStream.Write([]byte{1}); err != nil {
		t.Fatalf("first write on uuid credential error = %v", err)
	}
	passwdStream, _ := trackTestStream(t, svc, ctx, "pass-a", "192.0.2.2:1102")
	if _, err := passwdStream.Write([]byte{1}); err == nil {
		t.Fatal("passwd credential did not share the uuid credential's speed budget")
	}
}

func TestAnyTLSFailedApplyKeepsLimitPolicyAndUsers(t *testing.T) {
	users := []api.UserInfo{
		{UID: 101, UUID: "uuid-a", Email: "a@example.test", SpeedLimit: 1},
		{UID: 102, UUID: "uuid-b", Email: "b@example.test"},
	}
	svc, client, runtime := newRevocationTestService(t, users)
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	old, _ := trackTestStream(t, svc, ctx, "uuid-a", "192.0.2.1:1101")
	if _, err := old.Write([]byte{1}); err != nil {
		t.Fatalf("first limited write error = %v", err)
	}

	client.users = []api.UserInfo{
		{UID: 101, UUID: "uuid-a", Email: "a@example.test", SpeedLimit: 100},
		{UID: 102, UUID: "uuid-b", Email: "b@example.test"},
	}
	runtime.updateUsersErr = errors.New("runtime rejected users")
	if err := svc.syncUserSnapshotContext(context.Background()); !errors.Is(err, runtime.updateUsersErr) {
		t.Fatalf("sync error = %v, want %v", err, runtime.updateUsersErr)
	}
	if _, err := old.Write([]byte{1}); err == nil {
		t.Fatal("failed apply changed the effective limit policy")
	}
	svc.mu.RLock()
	_, kept := svc.users["uuid-a"]
	svc.mu.RUnlock()
	if !kept {
		t.Fatal("failed apply dropped the applied user")
	}
}

func TestAnyTLSFailedApplyDoesNotCommitOrRevoke(t *testing.T) {
	users := []api.UserInfo{
		{UID: 101, UUID: "uuid-a", Email: "a@example.test"},
		{UID: 102, UUID: "uuid-b", Email: "b@example.test"},
	}
	base := &configurablePanelClient{users: users}
	client := &commitCountingPanelClient{configurablePanelClient: base}
	svc := New(client, &controller.Config{})
	runtime := &fakeRuntimeInstance{events: &lifecycleEvents{}}
	svc.lifecycleMu.Lock()
	svc.nodeInfo = &api.NodeInfo{NodeType: "AnyTLS", NodeID: 8}
	svc.box = runtime
	svc.state = stateRunning
	svc.lifecycleMu.Unlock()
	if err := svc.syncUsers(&users); err != nil {
		t.Fatalf("initial syncUsers() error = %v", err)
	}
	_, connA := trackTestStream(t, svc, context.Background(), "uuid-a", "192.0.2.1:1101")

	base.users = []api.UserInfo{{UID: 102, UUID: "uuid-b", Email: "b@example.test"}}
	runtime.updateUsersErr = errors.New("runtime rejected users")
	if err := svc.syncUserSnapshotContext(context.Background()); err == nil {
		t.Fatal("sync error = nil, want runtime rejection")
	}
	if client.commits != 0 {
		t.Fatalf("failed apply advanced the user list commit: %d", client.commits)
	}
	if connA.closed {
		t.Fatal("failed apply closed the established stream")
	}

	runtime.updateUsersErr = nil
	if err := svc.syncUserSnapshotContext(context.Background()); err != nil {
		t.Fatalf("retry sync error = %v", err)
	}
	if client.commits != 1 {
		t.Fatalf("successful apply commits = %d, want 1", client.commits)
	}
	if !connA.closed {
		t.Fatal("committed removal did not close the established stream")
	}
}

func TestAnyTLSPanelFetchFailureDoesNotChangeConnections(t *testing.T) {
	users := []api.UserInfo{{UID: 101, UUID: "uuid-a", Email: "a@example.test"}}
	svc, client, _ := newRevocationTestService(t, users)
	_, connA := trackTestStream(t, svc, context.Background(), "uuid-a", "192.0.2.1:1101")

	client.userListErr = errors.New("panel unavailable")
	if err := svc.syncUserSnapshotContext(context.Background()); err == nil {
		t.Fatal("sync error = nil, want panel failure")
	}
	if connA.closed {
		t.Fatal("panel failure closed the established stream")
	}
}

func TestAnyTLSEmptyListRevokesAllAndRestoreAllowsNewStreams(t *testing.T) {
	users := []api.UserInfo{
		{UID: 101, UUID: "uuid-a", Passwd: "pass-a", Email: "a@example.test"},
		{UID: 102, UUID: "uuid-b", Email: "b@example.test"},
	}
	svc, client, _ := newRevocationTestService(t, users)
	ctx := context.Background()
	_, streamA := trackTestStream(t, svc, ctx, "uuid-a", "192.0.2.1:1101")
	_, streamB := trackTestStream(t, svc, ctx, "uuid-b", "192.0.2.2:1102")
	_, packetA := trackTestPacket(t, svc, ctx, "pass-a", "192.0.2.3:1103")

	if err := applyTestUserList(t, svc, client, []api.UserInfo{}); err != nil {
		t.Fatalf("apply empty list error = %v", err)
	}
	if !streamA.closed || !streamB.closed || !packetA.closed {
		t.Fatalf("empty list left connections open: a=%v b=%v packet=%v", streamA.closed, streamB.closed, packetA.closed)
	}
	if err := applyTestUserList(t, svc, client, users); err != nil {
		t.Fatalf("restore list error = %v", err)
	}
	restored, connRestored := trackTestStream(t, svc, ctx, "uuid-a", "192.0.2.4:1104")
	if connRestored.closed {
		t.Fatal("restored user's new stream was closed")
	}
	if _, err := restored.Write([]byte{1}); err != nil {
		t.Fatalf("restored user's write error = %v", err)
	}
}

type commitCountingPanelClient struct {
	*configurablePanelClient
	commits int
}

func (c *commitCountingPanelClient) GetUserListContextWithCommit(context.Context) (*[]api.UserInfo, func(), error) {
	if c.userListErr != nil {
		return nil, nil, c.userListErr
	}
	return &c.users, func() { c.commits++ }, nil
}
