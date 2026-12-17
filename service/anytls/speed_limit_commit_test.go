package anytls

import (
	"errors"
	"testing"

	"golang.org/x/time/rate"

	"github.com/Mtoly/XrayRP/api"
	"github.com/Mtoly/XrayRP/service/controller"
)

// A failed runtime user update must leave the applied speed-limit policy
// untouched. The limiter captured by live streams is the object that matters:
// mutating it before UpdateUsers succeeds throttles existing traffic even
// though the panel list was never committed.
func TestFailedRuntimeUpdateKeepsAppliedSpeedLimit(t *testing.T) {
	svc := New(&configurablePanelClient{}, &controller.Config{})
	fake := &fakeRuntimeInstance{events: &lifecycleEvents{}}
	svc.box = fake

	users := []api.UserInfo{{UID: 17, UUID: "user", SpeedLimit: 1000}}
	if err := svc.syncUsers(&users); err != nil {
		t.Fatalf("initial syncUsers: %v", err)
	}
	slot := svc.rateSlots[17]
	if slot == nil || slot.load() == nil {
		t.Fatal("initial sync did not install a limiter slot")
	}
	live := slot.load()

	fake.updateUsersErr = errors.New("rejected update")
	changed := []api.UserInfo{{UID: 17, UUID: "user", SpeedLimit: 2000}}
	if err := svc.syncUsers(&changed); !errors.Is(err, fake.updateUsersErr) {
		t.Fatalf("syncUsers() = %v, want rejected update", err)
	}
	if got := live.Limit(); got != rate.Limit(1000) {
		t.Fatalf("live limiter rate = %v after failed update, want 1000", got)
	}
	if got := live.Burst(); got != 1000 {
		t.Fatalf("live limiter burst = %d after failed update, want 1000", got)
	}
}
