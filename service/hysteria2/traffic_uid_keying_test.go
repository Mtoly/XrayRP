package hysteria2

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/Mtoly/XrayRP/api"
	"github.com/Mtoly/XrayRP/api/newV2board"
	"github.com/Mtoly/XrayRP/service/controller"
)

func newUIDKeyingTestService(t *testing.T, users []api.UserInfo) *Hysteria2Service {
	t.Helper()
	svc := New(&configurablePanelClient{}, &controller.Config{})
	svc.syncUsers(&users)
	return svc
}

func addUIDKeyingSession(t *testing.T, svc *Hysteria2Service, id, credential string, uid int) {
	t.Helper()
	svc.mu.Lock()
	svc.sessions[id] = &hySession{credential: credential, uid: uid, local: true}
	svc.mu.Unlock()
}

func collectSingleUID(t *testing.T, svc *Hysteria2Service, wantUID int) api.UserTraffic {
	t.Helper()
	uts, _, _ := svc.collectUsage()
	if len(uts) != 1 {
		t.Fatalf("collectUsage() returned %d entries, want exactly one: %#v", len(uts), uts)
	}
	if uts[0].UID != wantUID {
		t.Fatalf("collectUsage() UID = %d, want %d", uts[0].UID, wantUID)
	}
	return uts[0]
}

func TestUIDKeyedTrafficSurvivesCredentialRotation(t *testing.T) {
	svc := newUIDKeyingTestService(t, []api.UserInfo{
		{UID: 101, UUID: "uuid-a", Passwd: "pass-a", Email: "a@example.test"},
	})
	addUIDKeyingSession(t, svc, "session-old", "uuid-a", 101)
	traffic := &hyTrafficLogger{svc: svc}
	if !traffic.LogTraffic("session-old", 100, 200) {
		t.Fatal("LogTraffic() rejected the initial session")
	}

	rotated := []api.UserInfo{
		{UID: 101, UUID: "uuid-c", Passwd: "pass-c", Email: "a@example.test"},
	}
	svc.syncUsers(&rotated)

	got := collectSingleUID(t, svc, 101)
	if got.Upload != 100 || got.Download != 200 {
		t.Fatalf("collected traffic after rotation = %+v, want 100/200", got)
	}
}

func TestUIDKeyedTrafficSumsOldAndNewStreamsAfterRotation(t *testing.T) {
	svc := newUIDKeyingTestService(t, []api.UserInfo{
		{UID: 101, UUID: "uuid-a", Passwd: "pass-a", Email: "a@example.test"},
	})
	addUIDKeyingSession(t, svc, "session-old", "uuid-a", 101)
	traffic := &hyTrafficLogger{svc: svc}
	if !traffic.LogTraffic("session-old", 100, 200) {
		t.Fatal("LogTraffic() rejected the initial session")
	}

	rotated := []api.UserInfo{
		{UID: 101, UUID: "uuid-c", Passwd: "pass-c", Email: "a@example.test"},
	}
	svc.syncUsers(&rotated)
	addUIDKeyingSession(t, svc, "session-new", "uuid-c", 101)

	if !traffic.LogTraffic("session-old", 50, 50) {
		t.Fatal("LogTraffic() rejected the rotated old session")
	}
	if !traffic.LogTraffic("session-new", 10, 10) {
		t.Fatal("LogTraffic() rejected the new-credential session")
	}

	got := collectSingleUID(t, svc, 101)
	if got.Upload != 160 || got.Download != 260 {
		t.Fatalf("collected traffic = %+v, want 160/260", got)
	}
}

func TestUIDKeyedRestoreAfterRotationKeepsOriginalAndNewTraffic(t *testing.T) {
	svc := newUIDKeyingTestService(t, []api.UserInfo{
		{UID: 101, UUID: "uuid-a", Passwd: "pass-a", Email: "a@example.test"},
	})
	addUIDKeyingSession(t, svc, "session-old", "uuid-a", 101)
	traffic := &hyTrafficLogger{svc: svc}
	if !traffic.LogTraffic("session-old", 100, 200) {
		t.Fatal("LogTraffic() rejected the initial session")
	}

	_, _, snapshot := svc.collectUsage()
	rotated := []api.UserInfo{
		{UID: 101, UUID: "uuid-c", Passwd: "pass-c", Email: "a@example.test"},
	}
	svc.syncUsers(&rotated)
	if !traffic.LogTraffic("session-old", 50, 50) {
		t.Fatal("LogTraffic() rejected the rotated old session")
	}
	svc.restoreTraffic(snapshot)

	got := collectSingleUID(t, svc, 101)
	if got.Upload != 150 || got.Download != 250 {
		t.Fatalf("collected traffic after restore = %+v, want 150/250", got)
	}
}

func TestUIDKeyedTrafficMergesDualCredentials(t *testing.T) {
	svc := newUIDKeyingTestService(t, []api.UserInfo{
		{UID: 101, UUID: "uuid-a", Passwd: "pass-a", Email: "a@example.test"},
	})
	addUIDKeyingSession(t, svc, "session-uuid", "uuid-a", 101)
	addUIDKeyingSession(t, svc, "session-pass", "pass-a", 101)
	traffic := &hyTrafficLogger{svc: svc}
	if !traffic.LogTraffic("session-uuid", 100, 200) {
		t.Fatal("LogTraffic() rejected the UUID session")
	}
	if !traffic.LogTraffic("session-pass", 10, 20) {
		t.Fatal("LogTraffic() rejected the Passwd session")
	}

	got := collectSingleUID(t, svc, 101)
	if got.Upload != 110 || got.Download != 220 {
		t.Fatalf("collected traffic = %+v, want 110/220", got)
	}
}

func TestUIDKeyedTrafficReportsAfterRemovalAndDifferentCredentialReadd(t *testing.T) {
	svc := newUIDKeyingTestService(t, []api.UserInfo{
		{UID: 101, UUID: "uuid-a", Passwd: "pass-a", Email: "a@example.test"},
	})
	addUIDKeyingSession(t, svc, "session-old", "uuid-a", 101)
	traffic := &hyTrafficLogger{svc: svc}
	if !traffic.LogTraffic("session-old", 100, 200) {
		t.Fatal("LogTraffic() rejected the initial session")
	}

	svc.syncUsers(&[]api.UserInfo{})
	if uts, _, _ := svc.collectUsage(); len(uts) != 0 {
		t.Fatalf("collectUsage() while removed = %#v, want pending traffic retained", uts)
	}

	readded := []api.UserInfo{
		{UID: 101, UUID: "uuid-z", Passwd: "pass-z", Email: "a@example.test"},
	}
	svc.syncUsers(&readded)

	got := collectSingleUID(t, svc, 101)
	if got.Upload != 100 || got.Download != 200 {
		t.Fatalf("collected late traffic = %+v, want 100/200", got)
	}
}

func TestUIDKeyedTrafficHTTPReportAndSecondCollect(t *testing.T) {
	svc := newUIDKeyingTestService(t, []api.UserInfo{
		{UID: 101, UUID: "uuid-a", Passwd: "pass-a", Email: "a@example.test"},
	})
	addUIDKeyingSession(t, svc, "session-uuid", "uuid-a", 101)
	addUIDKeyingSession(t, svc, "session-pass", "pass-a", 101)
	traffic := &hyTrafficLogger{svc: svc}
	if !traffic.LogTraffic("session-uuid", 100, 200) {
		t.Fatal("LogTraffic() rejected the UUID session")
	}
	if !traffic.LogTraffic("session-pass", 10, 20) {
		t.Fatal("LogTraffic() rejected the Passwd session")
	}

	uts, _, _ := svc.collectUsage()
	if len(uts) != 1 {
		t.Fatalf("collectUsage() returned %d entries, want one: %#v", len(uts), uts)
	}

	var received []map[string][]int64
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var payload struct {
			Type    string             `json:"type"`
			Traffic map[string][]int64 `json:"traffic"`
		}
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			t.Errorf("decode report body: %v", err)
		}
		received = append(received, payload.Traffic)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"data":true}`))
	}))
	defer server.Close()

	client := newV2board.New(&api.Config{
		APIHost:     server.URL,
		Key:         "secret",
		NodeID:      100,
		NodeType:    "V2ray",
		EnableVless: true,
	})
	if err := api.ReportUserTrafficContext(context.Background(), client, &uts); err != nil {
		t.Fatalf("ReportUserTrafficContext() error = %v", err)
	}
	if len(received) != 1 {
		t.Fatalf("panel received %d reports, want 1", len(received))
	}
	got, ok := received[0]["101"]
	if !ok || len(got) != 2 || got[0] != 110 || got[1] != 220 {
		t.Fatalf("panel traffic = %#v, want UID 101 [110 220]", received[0])
	}

	if again, _, _ := svc.collectUsage(); len(again) != 0 {
		t.Fatalf("collectUsage() after successful report = %#v, want empty", again)
	}
}

func TestUIDKeyedTrafficRestoresAfterFailedHTTPReport(t *testing.T) {
	svc := newUIDKeyingTestService(t, []api.UserInfo{
		{UID: 101, UUID: "uuid-a", Passwd: "pass-a", Email: "a@example.test"},
	})
	addUIDKeyingSession(t, svc, "session-old", "uuid-a", 101)
	traffic := &hyTrafficLogger{svc: svc}
	if !traffic.LogTraffic("session-old", 100, 200) {
		t.Fatal("LogTraffic() rejected the initial session")
	}

	uts, _, snapshot := svc.collectUsage()
	if !traffic.LogTraffic("session-old", 10, 10) {
		t.Fatal("LogTraffic() rejected in-flight traffic")
	}

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "panel unavailable", http.StatusInternalServerError)
	}))
	defer server.Close()

	client := newV2board.New(&api.Config{
		APIHost:     server.URL,
		Key:         "secret",
		NodeID:      100,
		NodeType:    "V2ray",
		EnableVless: true,
	})
	if err := api.ReportUserTrafficContext(context.Background(), client, &uts); err == nil {
		t.Fatal("ReportUserTrafficContext() error = nil, want failure")
	}
	svc.restoreTraffic(snapshot)

	got := collectSingleUID(t, svc, 101)
	if got.Upload != 110 || got.Download != 210 {
		t.Fatalf("collected traffic after failed report = %+v, want 110/210", got)
	}
}
