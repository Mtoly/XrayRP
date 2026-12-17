package anytls

import (
	"bytes"
	"errors"
	"strings"
	"testing"
	"time"

	log "github.com/sirupsen/logrus"

	"github.com/Mtoly/XrayRP/api"
	"github.com/Mtoly/XrayRP/service"
	"github.com/Mtoly/XrayRP/service/internal/specialruntime"
)

func newSnapshotWarningTestService() (*AnyTLSService, *bytes.Buffer) {
	var output bytes.Buffer
	logger := log.New()
	logger.SetOutput(&output)
	logger.SetFormatter(&log.TextFormatter{DisableTimestamp: true})
	svc := &AnyTLSService{}
	svc.logger = log.NewEntry(logger)
	return svc, &output
}

func duplicateUIDError(t *testing.T) error {
	t.Helper()
	users := []api.UserInfo{{UID: 7, UUID: "a"}, {UID: 7, UUID: "b"}}
	return service.ValidateUniqueUserUIDs(&users)
}

func TestRecordSnapshotSyncResultLogsOtherFailuresBesideDuplicateUID(t *testing.T) {
	svc, output := newSnapshotWarningTestService()
	svc.recordSnapshotSyncResult(specialruntime.SnapshotSyncResult{
		FinishedAt: time.Now(),
		Err:        errors.Join(duplicateUIDError(t), errors.New("refresh AnyTLS rules: panel unavailable")),
	})

	if !strings.Contains(output.String(), "snapshot sync failed") {
		t.Fatalf("logs = %q, want a generic snapshot failure warning for the other error", output.String())
	}
	if got := svc.health.Snapshot().LastFailureStage; got != service.FailureStageSync {
		t.Fatalf("failure stage = %v, want %v", got, service.FailureStageSync)
	}
}

func TestRecordSnapshotSyncResultKeepsDuplicateUIDWarningSingle(t *testing.T) {
	svc, output := newSnapshotWarningTestService()
	svc.recordSnapshotSyncResult(specialruntime.SnapshotSyncResult{
		FinishedAt: time.Now(),
		Err:        duplicateUIDError(t),
	})

	if strings.Contains(output.String(), "snapshot sync failed") {
		t.Fatalf("logs = %q, want no generic warning for a duplicate-UID-only failure", output.String())
	}
	if got := svc.health.Snapshot().LastFailureStage; got != service.FailureStageSync {
		t.Fatalf("failure stage = %v, want %v", got, service.FailureStageSync)
	}
}
