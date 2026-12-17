package hysteria2

import (
	"context"
	"fmt"
	"net"
	"strings"
	"testing"

	"github.com/Mtoly/XrayRP/api"
	"github.com/Mtoly/XrayRP/service/controller"
)

func duplicateUIDBaseUsers() []api.UserInfo {
	return []api.UserInfo{
		{UID: 101, UUID: "cred-a"},
		{UID: 102, UUID: "cred-b"},
	}
}

type hy2CommitCountingPanelClient struct {
	*configurablePanelClient
	commits int
}

func (c *hy2CommitCountingPanelClient) GetUserListContextWithCommit(context.Context) (*[]api.UserInfo, func(), error) {
	if c.userListErr != nil {
		return nil, nil, c.userListErr
	}
	return &c.users, func() { c.commits++ }, nil
}

func newDuplicateUIDTestService(t *testing.T, users []api.UserInfo) (*Hysteria2Service, *hy2CommitCountingPanelClient, *hyAuthenticator, *hyTrafficLogger) {
	t.Helper()
	base := &configurablePanelClient{users: users}
	client := &hy2CommitCountingPanelClient{configurablePanelClient: base}
	svc := New(client, &controller.Config{})
	svc.tag = "node"
	auth := &hyAuthenticator{svc: svc}
	traffic := &hyTrafficLogger{svc: svc}
	svc.syncUsers(&users)
	svc.applyCommittedUserRevocation(&users)
	return svc, client, auth, traffic
}

func duplicateUIDAuth(auth *hyAuthenticator, ip, credential string) (bool, string) {
	return auth.Authenticate(&net.UDPAddr{IP: net.ParseIP(ip), Port: 5000}, credential, 0)
}

func TestStartRejectsDuplicateUIDList(t *testing.T) {
	events := &lifecycleEvents{}
	service := newStartTestService(events, &fakeRuntimeServer{events: events})
	service.apiClient.(*configurablePanelClient).users = []api.UserInfo{
		{UID: 101, UUID: "cred-a"},
		{UID: 101, UUID: "cred-rot"},
		{UID: 102, UUID: "cred-b"},
	}

	err := service.Start()
	if err == nil || !strings.Contains(err.Error(), "duplicate UID 101") {
		t.Fatalf("Start() error = %v, want duplicate UID rejection", err)
	}
	if got := events.snapshot(); len(got) != 0 {
		t.Fatalf("events = %v, want no runtime or task work", got)
	}
	if service.nodeInfo != nil || service.server != nil || service.tasks != nil || service.tag != "" {
		t.Fatalf("duplicate rejection published runtime ownership: node=%v server=%v tasks=%v tag=%q", service.nodeInfo, service.server, service.tasks, service.tag)
	}
	if service.state != stateFailed {
		t.Fatalf("state = %v, want failed", service.state)
	}
}

func TestSnapshotRejectsDuplicateUIDLists(t *testing.T) {
	base := duplicateUIDBaseUsers()
	cases := []struct {
		name    string
		users   []api.UserInfo
		wantUID int
		rogue   string
	}{
		{
			name: "existing uid with different credential",
			users: []api.UserInfo{
				{UID: 101, UUID: "cred-a"},
				{UID: 101, UUID: "cred-rot"},
				{UID: 102, UUID: "cred-b"},
			},
			wantUID: 101,
			rogue:   "cred-rot",
		},
		{
			name: "existing uid with same credential",
			users: []api.UserInfo{
				{UID: 101, UUID: "cred-a"},
				{UID: 101, UUID: "cred-a"},
				{UID: 102, UUID: "cred-b"},
			},
			wantUID: 101,
		},
		{
			name: "new uid with two credentials",
			users: []api.UserInfo{
				{UID: 101, UUID: "cred-a"},
				{UID: 102, UUID: "cred-b"},
				{UID: 201, UUID: "cred-c"},
				{UID: 201, UUID: "cred-c2"},
			},
			wantUID: 201,
			rogue:   "cred-c2",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			svc, client, auth, traffic := newDuplicateUIDTestService(t, base)
			idA := authenticateRevocationSession(t, auth, "192.0.2.1", "cred-a")
			idB := authenticateRevocationSession(t, auth, "192.0.2.2", "cred-b")

			client.users = tc.users
			err := svc.syncUserSnapshotContext(context.Background())
			if err == nil || !strings.Contains(err.Error(), fmt.Sprintf("duplicate UID %d", tc.wantUID)) {
				t.Fatalf("sync error = %v, want duplicate UID %d rejection", err, tc.wantUID)
			}
			if client.commits != 0 {
				t.Fatalf("rejected list advanced the commit: %d", client.commits)
			}
			if !traffic.LogTraffic(idA, 1, 0) || !traffic.LogTraffic(idB, 1, 0) {
				t.Fatal("rejected list revoked admitted sessions")
			}
			svc.mu.RLock()
			_, keptA := svc.users["cred-a"]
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
				if ok, _ := duplicateUIDAuth(auth, "192.0.2.9", tc.rogue); ok {
					t.Fatalf("rogue credential %q authenticates after rejection", tc.rogue)
				}
			}
		})
	}
}

func TestSnapshotRecoversAfterDuplicateUIDRejection(t *testing.T) {
	base := duplicateUIDBaseUsers()
	svc, client, auth, traffic := newDuplicateUIDTestService(t, base)
	idA := authenticateRevocationSession(t, auth, "192.0.2.1", "cred-a")
	idB := authenticateRevocationSession(t, auth, "192.0.2.2", "cred-b")

	client.users = []api.UserInfo{
		{UID: 101, UUID: "cred-a"},
		{UID: 101, UUID: "cred-rot"},
		{UID: 102, UUID: "cred-b"},
	}
	if err := svc.syncUserSnapshotContext(context.Background()); err == nil {
		t.Fatal("sync error = nil, want duplicate UID rejection")
	}
	if client.commits != 0 {
		t.Fatalf("rejected list advanced the commit: %d", client.commits)
	}
	if !traffic.LogTraffic(idA, 1, 0) || !traffic.LogTraffic(idB, 1, 0) {
		t.Fatal("rejected list revoked admitted sessions")
	}

	client.users = []api.UserInfo{{UID: 102, UUID: "cred-b"}}
	if err := svc.syncUserSnapshotContext(context.Background()); err != nil {
		t.Fatalf("legal list after rejection error = %v", err)
	}
	if client.commits != 1 {
		t.Fatalf("legal apply commits = %d, want 1", client.commits)
	}
	if traffic.LogTraffic(idA, 1, 0) {
		t.Fatal("legal list after rejection did not revoke the removed user")
	}
	if !traffic.LogTraffic(idB, 1, 0) {
		t.Fatal("legal list after rejection revoked an unrelated user")
	}

	client.users = base
	if err := svc.syncUserSnapshotContext(context.Background()); err != nil {
		t.Fatalf("restore list error = %v", err)
	}
	if client.commits != 2 {
		t.Fatalf("restore commits = %d, want 2", client.commits)
	}
	authenticateRevocationSession(t, auth, "192.0.2.3", "cred-a")
}

func TestSnapshotAcceptsSingleRowDualCredentials(t *testing.T) {
	base := []api.UserInfo{{UID: 101, UUID: "cred-u", Passwd: "cred-p"}}
	svc, client, auth, _ := newDuplicateUIDTestService(t, base)
	client.users = base
	if err := svc.syncUserSnapshotContext(context.Background()); err != nil {
		t.Fatalf("single-row dual credentials rejected: %v", err)
	}
	if client.commits != 1 {
		t.Fatalf("dual-credential commits = %d, want 1", client.commits)
	}
	svc.mu.RLock()
	_, uuidKnown := svc.users["cred-u"]
	_, passwdKnown := svc.users["cred-p"]
	svc.mu.RUnlock()
	if !uuidKnown || !passwdKnown {
		t.Fatalf("dual credentials registered = uuid:%v passwd:%v, want both", uuidKnown, passwdKnown)
	}
	authenticateRevocationSession(t, auth, "192.0.2.1", "cred-u")
	authenticateRevocationSession(t, auth, "192.0.2.2", "cred-p")
}

func TestSnapshotAcceptsLegalEmptyList(t *testing.T) {
	base := duplicateUIDBaseUsers()
	svc, client, auth, traffic := newDuplicateUIDTestService(t, base)
	idA := authenticateRevocationSession(t, auth, "192.0.2.1", "cred-a")

	client.users = []api.UserInfo{}
	if err := svc.syncUserSnapshotContext(context.Background()); err != nil {
		t.Fatalf("legal empty list rejected: %v", err)
	}
	if client.commits != 1 {
		t.Fatalf("empty list commits = %d, want 1", client.commits)
	}
	if traffic.LogTraffic(idA, 1, 0) {
		t.Fatal("committed empty list left the session admitted")
	}
}

func TestSnapshotNotModifiedSkipsDuplicateValidation(t *testing.T) {
	svc, client, _, _ := newDuplicateUIDTestService(t, duplicateUIDBaseUsers())
	client.userListErr = api.ErrUserNotModified
	if err := svc.syncUserSnapshotContext(context.Background()); err != nil {
		t.Fatalf("not-modified sync error = %v", err)
	}
	if client.commits != 0 {
		t.Fatalf("not-modified sync advanced the commit: %d", client.commits)
	}
}
