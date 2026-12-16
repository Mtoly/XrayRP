package hysteria2

import (
	"context"
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/apernet/hysteria/core/v2/server"
	"golang.org/x/time/rate"

	"github.com/Mtoly/XrayRP/api"
	"github.com/Mtoly/XrayRP/service/controller"
)

// fakeHyStream only needs Close for revocation tests; the embedded interface
// satisfies server.HyStream without pulling in the QUIC types.
type fakeHyStream struct {
	server.HyStream
	closed atomic.Bool
}

func (s *fakeHyStream) Close() error {
	s.closed.Store(true)
	return nil
}

func newRevocationTestService(t *testing.T) (*Hysteria2Service, *hyAuthenticator, *hyTrafficLogger) {
	t.Helper()
	svc := New(&configurablePanelClient{}, &controller.Config{})
	svc.tag = "node"
	svc.users["cred-a"] = userRecord{UID: 101}
	svc.users["cred-b"] = userRecord{UID: 102}
	return svc, &hyAuthenticator{svc: svc}, &hyTrafficLogger{svc: svc}
}

func authenticateRevocationSession(t *testing.T, auth *hyAuthenticator, ip, credential string) string {
	t.Helper()
	ok, id := auth.Authenticate(&net.UDPAddr{IP: net.ParseIP(ip), Port: 5000}, credential, 0)
	if !ok {
		t.Fatalf("Authenticate(%q) rejected the connection", credential)
	}
	return id
}

func committedUserList(uids ...int) *[]api.UserInfo {
	users := make([]api.UserInfo, 0, len(uids))
	for _, uid := range uids {
		users = append(users, api.UserInfo{UID: uid})
	}
	return &users
}

func TestLogTrafficRevokesRemovedUIDAndSparesOthers(t *testing.T) {
	svc, auth, traffic := newRevocationTestService(t)
	idA := authenticateRevocationSession(t, auth, "192.0.2.1", "cred-a")
	idB := authenticateRevocationSession(t, auth, "192.0.2.2", "cred-b")

	svc.applyCommittedUserRevocation(committedUserList(101, 102))
	if !traffic.LogTraffic(idA, 100, 0) || !traffic.LogTraffic(idB, 100, 0) {
		t.Fatal("LogTraffic() rejected an admitted session")
	}

	svc.applyCommittedUserRevocation(committedUserList(102))
	if traffic.LogTraffic(idA, 100, 0) {
		t.Fatal("LogTraffic() admitted a session whose UID left the committed list")
	}
	svc.mu.RLock()
	uploadA := svc.traffic["cred-a"].Upload
	svc.mu.RUnlock()
	if uploadA != 100 {
		t.Fatalf("revoked traffic was counted: upload = %d, want 100", uploadA)
	}
	if !traffic.LogTraffic(idB, 50, 0) {
		t.Fatal("LogTraffic() revoked a session of an unrelated UID")
	}
}

func TestRevocationClearsWhenUIDReturns(t *testing.T) {
	svc, auth, traffic := newRevocationTestService(t)
	idA := authenticateRevocationSession(t, auth, "192.0.2.1", "cred-a")

	svc.applyCommittedUserRevocation(committedUserList(101))
	if !traffic.LogTraffic(idA, 1, 0) {
		t.Fatal("LogTraffic() rejected an admitted session")
	}
	svc.applyCommittedUserRevocation(committedUserList(102))
	if traffic.LogTraffic(idA, 1, 0) {
		t.Fatal("LogTraffic() admitted a removed UID")
	}
	svc.applyCommittedUserRevocation(committedUserList(101))
	if !traffic.LogTraffic(idA, 1, 0) {
		t.Fatal("LogTraffic() kept a session revoked after its UID returned")
	}
}

func TestRotationKeepsExistingSessionByUID(t *testing.T) {
	svc, auth, traffic := newRevocationTestService(t)
	idA := authenticateRevocationSession(t, auth, "192.0.2.1", "cred-a")
	svc.applyCommittedUserRevocation(committedUserList(101, 102))

	rotated := []api.UserInfo{
		{UID: 101, UUID: "cred-rot"},
		{UID: 102, UUID: "cred-b"},
	}
	svc.syncUsers(&rotated)
	svc.applyCommittedUserRevocation(&rotated)

	if !traffic.LogTraffic(idA, 10, 0) {
		t.Fatal("LogTraffic() disconnected a session whose UID stayed admitted across credential rotation")
	}
	if ok, _ := auth.Authenticate(&net.UDPAddr{IP: net.ParseIP("192.0.2.9"), Port: 5001}, "cred-a", 0); ok {
		t.Fatal("Authenticate() accepted the rotated-out credential")
	}
	if ok, _ := auth.Authenticate(&net.UDPAddr{IP: net.ParseIP("192.0.2.10"), Port: 5002}, "cred-rot", 0); !ok {
		t.Fatal("Authenticate() rejected the new credential of the same UID")
	}
}

func TestRotationMetersOldSessionsUnderCurrentUID(t *testing.T) {
	svc := New(&configurablePanelClient{}, &controller.Config{})
	svc.tag = "node"
	auth := &hyAuthenticator{svc: svc}
	traffic := &hyTrafficLogger{svc: svc}

	initial := []api.UserInfo{{UID: 101, UUID: "cred-a"}}
	svc.syncUsers(&initial)
	svc.applyCommittedUserRevocation(&initial)
	idOld := authenticateRevocationSession(t, auth, "192.0.2.1", "cred-a")
	if !traffic.LogTraffic(idOld, 100, 40) {
		t.Fatal("LogTraffic() rejected the admitted session")
	}
	svc.mu.RLock()
	preUpload := svc.traffic["cred-a"].Upload
	preDownload := svc.traffic["cred-a"].Download
	svc.mu.RUnlock()
	if preUpload != 100 || preDownload != 40 {
		t.Fatalf("pre-rotation counters = %d/%d, want 100/40", preUpload, preDownload)
	}

	var limiterMu sync.Mutex
	var limiterRates []rate.Limit
	svc.waitTraffic = func(_ context.Context, limiter *rate.Limiter, _ uint64) error {
		limiterMu.Lock()
		limiterRates = append(limiterRates, limiter.Limit())
		limiterMu.Unlock()
		return nil
	}

	rotated := []api.UserInfo{{UID: 101, UUID: "cred-rot", SpeedLimit: 1000}}
	svc.syncUsers(&rotated)
	svc.applyCommittedUserRevocation(&rotated)

	// The old session keeps forwarding; its new usage is accounted under the
	// rotated-in credential of the same UID and subject to the current limit.
	if !traffic.LogTraffic(idOld, 200, 80) {
		t.Fatal("LogTraffic() disconnected a rotated old session")
	}

	// Assert the old session itself drove the current limiter before any new
	// session runs, so a passing test cannot rely on the new session's traffic.
	limiterMu.Lock()
	rotatedRates := append([]rate.Limit(nil), limiterRates...)
	limiterMu.Unlock()
	if len(rotatedRates) == 0 {
		t.Fatal("rotated old session bypassed the speed limiter")
	}
	for _, limit := range rotatedRates {
		if limit != 1000 {
			t.Fatalf("rotated old session used limiter rate %v, want 1000", limit)
		}
	}

	idNew := authenticateRevocationSession(t, auth, "192.0.2.2", "cred-rot")
	if !traffic.LogTraffic(idNew, 50, 20) {
		t.Fatal("LogTraffic() rejected the new-credential session")
	}

	svc.mu.RLock()
	counter := svc.traffic["cred-rot"]
	upload, download := counter.Upload, counter.Download
	svc.mu.RUnlock()
	if upload != 250 || download != 100 {
		t.Fatalf("rotated counters = %d/%d, want 250/100 (old stream 200/80 + new stream 50/20)", upload, download)
	}

	uts, _, _ := svc.collectUsage()
	count := 0
	var reported api.UserTraffic
	for _, ut := range uts {
		if ut.UID == 101 {
			count++
			reported = ut
		}
	}
	if count != 1 || reported.Upload != 250 || reported.Download != 100 {
		t.Fatalf("collectUsage() = %#v, want one UID 101 entry with 250/100", uts)
	}
}

func TestRevocationClosesTracedStreamsOfRemovedUser(t *testing.T) {
	svc, auth, traffic := newRevocationTestService(t)
	idA := authenticateRevocationSession(t, auth, "192.0.2.1", "cred-a")
	idB := authenticateRevocationSession(t, auth, "192.0.2.2", "cred-b")
	svc.applyCommittedUserRevocation(committedUserList(101, 102))

	streamA := &fakeHyStream{}
	streamB := &fakeHyStream{}
	traffic.TraceStream(streamA, &server.StreamStats{AuthID: idA})
	traffic.TraceStream(streamB, &server.StreamStats{AuthID: idB})

	svc.applyCommittedUserRevocation(committedUserList(102))
	if !streamA.closed.Load() {
		t.Fatal("revocation did not close the stream of the removed UID")
	}
	if streamB.closed.Load() {
		t.Fatal("revocation closed a stream of an admitted UID")
	}
	svc.mu.RLock()
	_, tracedA := svc.tracedStreams[streamA]
	_, tracedB := svc.tracedStreams[streamB]
	svc.mu.RUnlock()
	if tracedA {
		t.Fatal("revoked stream stayed in the trace registry")
	}
	if !tracedB {
		t.Fatal("admitted stream was dropped from the trace registry")
	}

	late := &fakeHyStream{}
	traffic.TraceStream(late, &server.StreamStats{AuthID: idA})
	if !late.closed.Load() {
		t.Fatal("a new stream of a revoked session was not closed")
	}

	traffic.UntraceStream(streamB)
	svc.mu.RLock()
	_, stillTraced := svc.tracedStreams[streamB]
	svc.mu.RUnlock()
	if stillTraced {
		t.Fatal("UntraceStream() left the stream in the registry")
	}
}

func TestEmptyCommittedListRevokesEverySession(t *testing.T) {
	svc, auth, traffic := newRevocationTestService(t)
	idA := authenticateRevocationSession(t, auth, "192.0.2.1", "cred-a")
	idB := authenticateRevocationSession(t, auth, "192.0.2.2", "cred-b")

	svc.applyCommittedUserRevocation(committedUserList(101, 102))
	if !traffic.LogTraffic(idA, 1, 0) || !traffic.LogTraffic(idB, 1, 0) {
		t.Fatal("LogTraffic() rejected an admitted session")
	}

	svc.applyCommittedUserRevocation(committedUserList())
	if traffic.LogTraffic(idA, 1, 0) || traffic.LogTraffic(idB, 1, 0) {
		t.Fatal("an empty committed list left sessions admitted")
	}

	svc.applyCommittedUserRevocation(committedUserList(101, 102))
	if !traffic.LogTraffic(idA, 1, 0) || !traffic.LogTraffic(idB, 1, 0) {
		t.Fatal("restoring the committed list did not re-admit surviving sessions")
	}
}

func TestUnavailableCommittedListDoesNotRevoke(t *testing.T) {
	svc, auth, traffic := newRevocationTestService(t)
	idA := authenticateRevocationSession(t, auth, "192.0.2.1", "cred-a")

	// Before the first commit revocation stays disabled.
	svc.applyCommittedUserRevocation(nil)
	if !traffic.LogTraffic(idA, 1, 0) {
		t.Fatal("LogTraffic() revoked before any committed list existed")
	}

	svc.applyCommittedUserRevocation(committedUserList(101))
	// A nil list is not a commit; the previous admitted set stays in force.
	svc.applyCommittedUserRevocation(nil)
	if !traffic.LogTraffic(idA, 1, 0) {
		t.Fatal("LogTraffic() revoked on an unavailable list")
	}
}

func TestSyncUserSnapshotRevokesOnlyAfterSuccessfulCommit(t *testing.T) {
	panel := &configurablePanelClient{}
	svc := New(panel, &controller.Config{})
	svc.tag = "node"
	auth := &hyAuthenticator{svc: svc}
	traffic := &hyTrafficLogger{svc: svc}

	panel.users = []api.UserInfo{
		{UID: 101, UUID: "cred-a"},
		{UID: 102, UUID: "cred-b"},
	}
	if err := svc.syncUserSnapshotContext(context.Background()); err != nil {
		t.Fatalf("syncUserSnapshotContext() error = %v", err)
	}
	idA := authenticateRevocationSession(t, auth, "192.0.2.1", "cred-a")
	idB := authenticateRevocationSession(t, auth, "192.0.2.2", "cred-b")
	if !traffic.LogTraffic(idA, 1, 0) || !traffic.LogTraffic(idB, 1, 0) {
		t.Fatal("LogTraffic() rejected an admitted session")
	}

	// A failed panel fetch must not change the admitted set.
	panel.userListErr = errors.New("panel responded 500")
	if err := svc.syncUserSnapshotContext(context.Background()); err == nil {
		t.Fatal("syncUserSnapshotContext() accepted a failing panel")
	}
	if !traffic.LogTraffic(idA, 1, 0) {
		t.Fatal("a failed panel fetch revoked a session")
	}
	panel.userListErr = nil

	// A committed list without A revokes A and leaves B alone.
	panel.users = []api.UserInfo{{UID: 102, UUID: "cred-b"}}
	if err := svc.syncUserSnapshotContext(context.Background()); err != nil {
		t.Fatalf("syncUserSnapshotContext() error = %v", err)
	}
	if traffic.LogTraffic(idA, 1, 0) {
		t.Fatal("removal from the committed list was not applied")
	}
	if !traffic.LogTraffic(idB, 1, 0) {
		t.Fatal("removal of one UID revoked another")
	}

	// Restoring the list admits new sessions and surviving existing ones.
	panel.users = []api.UserInfo{
		{UID: 101, UUID: "cred-a"},
		{UID: 102, UUID: "cred-b"},
	}
	if err := svc.syncUserSnapshotContext(context.Background()); err != nil {
		t.Fatalf("syncUserSnapshotContext() error = %v", err)
	}
	if !traffic.LogTraffic(idA, 1, 0) {
		t.Fatal("restoring the committed list did not re-admit the surviving session")
	}
	authenticateRevocationSession(t, auth, "192.0.2.7", "cred-a")
}
