package anytls

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/sagernet/sing-box/adapter"
	M "github.com/sagernet/sing/common/metadata"

	"github.com/Mtoly/XrayRP/api"
	"github.com/Mtoly/XrayRP/service/controller"
)

func duplicateUIDBaseUsers() []api.UserInfo {
	return []api.UserInfo{
		{UID: 101, UUID: "uuid-a", Email: "a@example.test"},
		{UID: 102, UUID: "uuid-b", Email: "b@example.test"},
	}
}

func newDuplicateUIDTestService(t *testing.T, users []api.UserInfo) (*AnyTLSService, *commitCountingPanelClient) {
	t.Helper()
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
	return svc, client
}

func duplicateUIDStream(t *testing.T, svc *AnyTLSService, user, source string) (blocked, closed bool) {
	t.Helper()
	conn := &limiterTestConn{remoteAddr: limiterTestAddr(source)}
	tracked := (&anyTLSTracker{svc: svc}).RoutedConnection(context.Background(), conn, adapter.InboundContext{
		User:   user,
		Source: M.ParseSocksaddr(source),
	}, nil, nil)
	counter, ok := tracked.(*connCounter)
	if !ok {
		t.Fatalf("RoutedConnection() = %T, want *connCounter", tracked)
	}
	return counter.blocked, conn.closed
}

func TestStartRejectsDuplicateUIDList(t *testing.T) {
	events := &lifecycleEvents{}
	service := newStartTestService(events, &fakeRuntimeInstance{events: events})
	service.apiClient.(*configurablePanelClient).users = []api.UserInfo{
		{UID: 101, UUID: "uuid-a", Email: "a@example.test"},
		{UID: 101, UUID: "uuid-rot", Email: "a@example.test"},
		{UID: 102, UUID: "uuid-b", Email: "b@example.test"},
	}

	err := service.Start()
	if err == nil || !strings.Contains(err.Error(), "duplicate UID 101") {
		t.Fatalf("Start() error = %v, want duplicate UID rejection", err)
	}
	if got := events.snapshot(); len(got) != 0 {
		t.Fatalf("events = %v, want no runtime or task work", got)
	}
	if service.nodeInfo != nil || service.box != nil || service.tasks != nil {
		t.Fatalf("duplicate rejection published runtime ownership: node=%v box=%v tasks=%v", service.nodeInfo, service.box, service.tasks)
	}
	if service.state != stateFailed {
		t.Fatalf("state = %v, want failed", service.state)
	}
}

func TestSnapshotRejectsDuplicateUIDLists(t *testing.T) {
	cases := []struct {
		name    string
		users   []api.UserInfo
		wantUID int
		rogue   string
	}{
		{
			name: "existing uid with different credential",
			users: []api.UserInfo{
				{UID: 101, UUID: "uuid-a", Email: "a@example.test"},
				{UID: 101, UUID: "uuid-rot", Email: "a@example.test"},
				{UID: 102, UUID: "uuid-b", Email: "b@example.test"},
			},
			wantUID: 101,
			rogue:   "uuid-rot",
		},
		{
			name: "existing uid with same credential",
			users: []api.UserInfo{
				{UID: 101, UUID: "uuid-a", Email: "a@example.test"},
				{UID: 101, UUID: "uuid-a", Email: "a@example.test"},
				{UID: 102, UUID: "uuid-b", Email: "b@example.test"},
			},
			wantUID: 101,
		},
		{
			name: "new uid with two credentials",
			users: []api.UserInfo{
				{UID: 101, UUID: "uuid-a", Email: "a@example.test"},
				{UID: 102, UUID: "uuid-b", Email: "b@example.test"},
				{UID: 201, UUID: "uuid-c", Email: "c@example.test"},
				{UID: 201, UUID: "uuid-c2", Email: "c@example.test"},
			},
			wantUID: 201,
			rogue:   "uuid-c2",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			svc, client := newDuplicateUIDTestService(t, duplicateUIDBaseUsers())
			_, connA := trackTestStream(t, svc, context.Background(), "uuid-a", "192.0.2.1:1101")

			client.users = tc.users
			err := svc.syncUserSnapshotContext(context.Background())
			if err == nil || !strings.Contains(err.Error(), fmt.Sprintf("duplicate UID %d", tc.wantUID)) {
				t.Fatalf("sync error = %v, want duplicate UID %d rejection", err, tc.wantUID)
			}
			if client.commits != 0 {
				t.Fatalf("rejected list advanced the commit: %d", client.commits)
			}
			if connA.closed {
				t.Fatal("rejected list revoked an established stream")
			}
			svc.mu.RLock()
			_, keptA := svc.users["uuid-a"]
			svc.mu.RUnlock()
			if !keptA {
				t.Fatal("rejected list dropped the applied user")
			}
			if tc.rogue != "" {
				svc.mu.RLock()
				_, rogueKnown := svc.users[tc.rogue]
				svc.mu.RUnlock()
				if rogueKnown {
					t.Fatalf("rejected list admitted the rogue credential %q", tc.rogue)
				}
				blocked, closed := duplicateUIDStream(t, svc, tc.rogue, "192.0.2.2:1102")
				if !blocked || !closed {
					t.Fatalf("rogue credential %q was admitted after rejection", tc.rogue)
				}
			}
		})
	}
}

func TestSnapshotRecoversAfterDuplicateUIDRejection(t *testing.T) {
	base := duplicateUIDBaseUsers()
	svc, client := newDuplicateUIDTestService(t, base)
	ctx := context.Background()
	_, connA := trackTestStream(t, svc, ctx, "uuid-a", "192.0.2.1:1101")
	_, connB := trackTestStream(t, svc, ctx, "uuid-b", "192.0.2.2:1102")

	client.users = []api.UserInfo{
		{UID: 101, UUID: "uuid-a", Email: "a@example.test"},
		{UID: 101, UUID: "uuid-rot", Email: "a@example.test"},
		{UID: 102, UUID: "uuid-b", Email: "b@example.test"},
	}
	if err := svc.syncUserSnapshotContext(ctx); err == nil {
		t.Fatal("sync error = nil, want duplicate UID rejection")
	}
	if client.commits != 0 {
		t.Fatalf("rejected list advanced the commit: %d", client.commits)
	}
	if connA.closed || connB.closed {
		t.Fatal("rejected list revoked established streams")
	}

	client.users = []api.UserInfo{{UID: 102, UUID: "uuid-b", Email: "b@example.test"}}
	if err := svc.syncUserSnapshotContext(ctx); err != nil {
		t.Fatalf("legal list after rejection error = %v", err)
	}
	if client.commits != 1 {
		t.Fatalf("legal apply commits = %d, want 1", client.commits)
	}
	if !connA.closed {
		t.Fatal("legal list after rejection did not revoke the removed user")
	}
	if connB.closed {
		t.Fatal("legal list after rejection revoked an unrelated user")
	}

	client.users = base
	if err := svc.syncUserSnapshotContext(ctx); err != nil {
		t.Fatalf("restore list error = %v", err)
	}
	if client.commits != 2 {
		t.Fatalf("restore commits = %d, want 2", client.commits)
	}
	restored, connRestored := trackTestStream(t, svc, ctx, "uuid-a", "192.0.2.3:1103")
	if connRestored.closed {
		t.Fatal("restored user's new stream was closed")
	}
	if _, err := restored.Write([]byte{1}); err != nil {
		t.Fatalf("restored user's write error = %v", err)
	}
}

func TestSnapshotAcceptsSingleRowDualCredentials(t *testing.T) {
	svc, client := newDuplicateUIDTestService(t, []api.UserInfo{
		{UID: 101, UUID: "uuid-a", Email: "a@example.test"},
	})
	client.users = []api.UserInfo{
		{UID: 101, UUID: "uuid-a", Passwd: "pass-a", Email: "a@example.test"},
	}
	if err := svc.syncUserSnapshotContext(context.Background()); err != nil {
		t.Fatalf("single-row dual credentials rejected: %v", err)
	}
	if client.commits != 1 {
		t.Fatalf("dual-credential commits = %d, want 1", client.commits)
	}
	trackTestStream(t, svc, context.Background(), "uuid-a", "192.0.2.1:1101")
	trackTestStream(t, svc, context.Background(), "pass-a", "192.0.2.2:1102")
}

func TestSnapshotAcceptsLegalEmptyList(t *testing.T) {
	svc, client := newDuplicateUIDTestService(t, duplicateUIDBaseUsers())
	_, connA := trackTestStream(t, svc, context.Background(), "uuid-a", "192.0.2.1:1101")

	client.users = []api.UserInfo{}
	if err := svc.syncUserSnapshotContext(context.Background()); err != nil {
		t.Fatalf("legal empty list rejected: %v", err)
	}
	if client.commits != 1 {
		t.Fatalf("empty list commits = %d, want 1", client.commits)
	}
	if !connA.closed {
		t.Fatal("committed empty list did not revoke the established stream")
	}
}

func TestSnapshotNotModifiedSkipsDuplicateValidation(t *testing.T) {
	svc, client := newDuplicateUIDTestService(t, duplicateUIDBaseUsers())
	client.userListErr = api.ErrUserNotModified
	if err := svc.syncUserSnapshotContext(context.Background()); err != nil {
		t.Fatalf("not-modified sync error = %v", err)
	}
	if client.commits != 0 {
		t.Fatalf("not-modified sync advanced the commit: %d", client.commits)
	}
}
