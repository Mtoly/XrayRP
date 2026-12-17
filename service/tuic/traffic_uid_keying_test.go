package tuic

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/Mtoly/XrayRP/api"
	"github.com/Mtoly/XrayRP/api/newV2board"
)

func collectSingleUID(t *testing.T, svc *TuicService, wantUID int) api.UserTraffic {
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
	svc, client, _ := newRevocationTestService(t, []api.UserInfo{
		{UID: 101, UUID: "uuid-a", Email: "a@example.test"},
	})
	svc.recordTraffic(101, 100, 200, "192.0.2.1")

	if err := applyTestUserList(t, svc, client, []api.UserInfo{
		{UID: 101, UUID: "uuid-c", Email: "a@example.test"},
	}); err != nil {
		t.Fatalf("apply rotated list error = %v", err)
	}

	got := collectSingleUID(t, svc, 101)
	if got.Upload != 100 || got.Download != 200 {
		t.Fatalf("collected traffic after rotation = %+v, want 100/200", got)
	}
}

func TestUIDKeyedTrafficSumsOldAndNewStreamsAfterRotation(t *testing.T) {
	svc, client, _ := newRevocationTestService(t, []api.UserInfo{
		{UID: 101, UUID: "uuid-a", Email: "a@example.test"},
	})
	svc.recordTraffic(101, 100, 200, "192.0.2.1")

	if err := applyTestUserList(t, svc, client, []api.UserInfo{
		{UID: 101, UUID: "uuid-c", Email: "a@example.test"},
	}); err != nil {
		t.Fatalf("apply rotated list error = %v", err)
	}
	svc.recordTraffic(101, 50, 50, "192.0.2.1")
	svc.recordTraffic(101, 10, 10, "192.0.2.2")

	got := collectSingleUID(t, svc, 101)
	if got.Upload != 160 || got.Download != 260 {
		t.Fatalf("collected traffic = %+v, want 160/260", got)
	}
}

func TestUIDKeyedRestoreAfterRotationKeepsOriginalAndNewTraffic(t *testing.T) {
	svc, client, _ := newRevocationTestService(t, []api.UserInfo{
		{UID: 101, UUID: "uuid-a", Email: "a@example.test"},
	})
	svc.recordTraffic(101, 100, 200, "192.0.2.1")

	_, _, snapshot := svc.collectUsage()
	if err := applyTestUserList(t, svc, client, []api.UserInfo{
		{UID: 101, UUID: "uuid-c", Email: "a@example.test"},
	}); err != nil {
		t.Fatalf("apply rotated list error = %v", err)
	}
	svc.recordTraffic(101, 50, 50, "192.0.2.1")
	svc.restoreTraffic(snapshot)

	got := collectSingleUID(t, svc, 101)
	if got.Upload != 150 || got.Download != 250 {
		t.Fatalf("collected traffic after restore = %+v, want 150/250", got)
	}
}

func TestUIDKeyedTrafficAggregatesSameUID(t *testing.T) {
	// TUIC registers one auth key per row (UUID); two rows with the same UID
	// are rejected at the input boundary, so the accumulation contract is
	// asserted at the traffic layer with two metering calls for one UID.
	svc, _, _ := newRevocationTestService(t, []api.UserInfo{
		{UID: 101, UUID: "uuid-a", Passwd: "pass-a", Email: "a@example.test"},
	})
	svc.recordTraffic(101, 100, 200, "192.0.2.1")
	svc.recordTraffic(101, 10, 20, "192.0.2.2")

	got := collectSingleUID(t, svc, 101)
	if got.Upload != 110 || got.Download != 220 {
		t.Fatalf("collected traffic = %+v, want 110/220", got)
	}
}

func TestUIDKeyedTrafficReportsAfterRemovalAndDifferentCredentialReadd(t *testing.T) {
	svc, client, _ := newRevocationTestService(t, []api.UserInfo{
		{UID: 101, UUID: "uuid-a", Email: "a@example.test"},
	})
	svc.recordTraffic(101, 100, 200, "192.0.2.1")

	if err := applyTestUserList(t, svc, client, []api.UserInfo{}); err != nil {
		t.Fatalf("apply empty list error = %v", err)
	}
	if uts, _, _ := svc.collectUsage(); len(uts) != 0 {
		t.Fatalf("collectUsage() while removed = %#v, want pending traffic retained", uts)
	}

	if err := applyTestUserList(t, svc, client, []api.UserInfo{
		{UID: 101, UUID: "uuid-z", Email: "a@example.test"},
	}); err != nil {
		t.Fatalf("apply re-added list error = %v", err)
	}
	got := collectSingleUID(t, svc, 101)
	if got.Upload != 100 || got.Download != 200 {
		t.Fatalf("collected late traffic = %+v, want 100/200", got)
	}
}

func TestUIDKeyedTrafficHTTPReportAndSecondCollect(t *testing.T) {
	svc, _, _ := newRevocationTestService(t, []api.UserInfo{
		{UID: 101, UUID: "uuid-a", Email: "a@example.test"},
	})
	svc.recordTraffic(101, 100, 200, "192.0.2.1")
	svc.recordTraffic(101, 10, 20, "192.0.2.2")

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
	svc, _, _ := newRevocationTestService(t, []api.UserInfo{
		{UID: 101, UUID: "uuid-a", Email: "a@example.test"},
	})
	svc.recordTraffic(101, 100, 200, "192.0.2.1")

	uts, _, snapshot := svc.collectUsage()
	svc.recordTraffic(101, 10, 10, "192.0.2.1")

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
