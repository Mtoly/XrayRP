package anytls

import (
	"context"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing-box/option"
	log "github.com/sirupsen/logrus"
	"golang.org/x/time/rate"

	"github.com/Mtoly/XrayRP/api"
	"github.com/Mtoly/XrayRP/common/mylego"
	"github.com/Mtoly/XrayRP/common/rule"
	"github.com/Mtoly/XrayRP/internal/operation"
	"github.com/Mtoly/XrayRP/service"
	"github.com/Mtoly/XrayRP/service/controller"
	"github.com/Mtoly/XrayRP/service/internal/specialruntime"
)

type runtimeInstance interface {
	Start() error
	Close() error
	UpdateUsers([]option.AnyTLSUser) error
}

type runtimeFactory func(*AnyTLSService, runtimeBuildSpec) (runtimeInstance, string, error)
type runtimeBuildSpec struct {
	nodeInfo            *api.NodeInfo
	inboundTag          string
	certConfig          *mylego.CertConfig
	certificateIdentity string
	certificatePEM      []byte
	privateKeyPEM       []byte
	authUsers           []option.AnyTLSUser
}
type reloadRuntimeFactory func(*AnyTLSService, runtimeBuildSpec) (runtimeInstance, string, error)
type startRuntimeFunc func(runtimeInstance) error
type closeRuntimeFunc func(runtimeInstance) error

type preparedCertificateRenewal interface {
	Renewed() bool
	CertificatePEM() []byte
	PrivateKeyPEM() []byte
	Commit() error
	Rollback() error
}

type prepareCertificateRenewalFunc func(*mylego.CertConfig) (preparedCertificateRenewal, error)

type lifecycleState uint8

const (
	stateStopped lifecycleState = iota
	stateStarting
	stateRunning
	stateReloading
	stateStopping
	stateFailed
)

type lifecycleTask interface {
	Start() error
	Close() error
}

type taskFactory func(tag string, interval time.Duration, execute func() error) lifecycleTask

func defaultTaskFactory(tag string, interval time.Duration, execute func() error) lifecycleTask {
	return specialruntime.NewPeriodic(interval, execute)
}

func (s *AnyTLSService) newTask(tag string, interval time.Duration, execute func(context.Context) error) lifecycleTask {
	if s.taskFactory != nil {
		return s.taskFactory(tag, interval, func() error {
			ctx, cancel := service.WithDefaultTimeout(context.Background(), service.DefaultSyncTimeout)
			defer cancel()
			return execute(ctx)
		})
	}
	return specialruntime.NewPeriodicContext(interval, execute)
}

type AnyTLSService struct {
	apiClient PanelClient
	config    *controller.Config

	clientInfo api.ClientInfo
	nodeInfo   *api.NodeInfo

	box                        runtimeInstance
	cleanupRuntimes            []runtimeInstance
	runtimeFactory             runtimeFactory
	reloadRuntimeFactory       reloadRuntimeFactory
	startRuntime               startRuntimeFunc
	closeRuntime               closeRuntimeFunc
	prepareRenewal             prepareCertificateRenewalFunc
	beforeCertificateStateRead func()
	taskFactory                taskFactory
	inboundTag                 string

	lifecycleMu sync.Mutex
	state       lifecycleState
	runtimeErr  error
	closed      bool
	health      service.RuntimeHealthState

	tag             string
	startAt         time.Time
	tasks           *specialruntime.Tasks
	syncCoordinator *specialruntime.SnapshotSyncCoordinator
	logger          *log.Entry

	rules *rule.Manager

	mu             sync.RWMutex
	connections    map[int]map[string]*deviceConnections // uid -> live connection ownership, not a candidate snapshot
	users          map[string]userRecord                 // authKey -> user
	traffic        map[int]*userTraffic                  // uid -> pending counters
	onlineIPs      map[int]map[string]struct{}           // uid -> set of IPs
	ipLastActive   map[int]map[string]time.Time          // uid -> ip -> last active time
	authUsers      []option.AnyTLSUser                   // users for sing-anytls authentication
	rateSlots      map[int]*userRate                     // uid -> shared speed limiter slot
	uidCredentials map[int]string                        // uid -> current credential key
	liveConns      map[revocableConn]struct{}            // admitted wrappers awaiting revocation
	// policyGeneration changes whenever the published user policy snapshot is
	// replaced. Admission revalidates it after the Redis round trip so a
	// reservation is never committed against a superseded policy view.
	policyGeneration uint64

	// globalAdmission is the shared Redis-backed manager when global device
	// limiting is enabled. It is nil in local-only mode.
	globalAdmission  globalAdmission
	admissionFactory func(api.ClientInfo) (globalAdmission, error)

	// reloadMu prevents concurrent rebuilds of the underlying sing-box
	// instance when node configuration or certificates change.
	reloadMu operation.Gate
}

type userRecord struct {
	UID         int
	Email       string
	DeviceLimit int
	SpeedLimit  uint64
}

type userState struct {
	users        map[string]userRecord
	traffic      map[int]*userTraffic
	onlineIPs    map[int]map[string]struct{}
	ipLastActive map[int]map[string]time.Time
	authUsers    []option.AnyTLSUser
	limits       map[int]uint64 // uid -> effective speed limit in bytes/s, 0 = unlimited
}

// userRate is shared by every live stream and association of one UID so that
// a credential rotation keeps metering and throttling on a single budget.
type userRate struct {
	limiter atomic.Pointer[rate.Limiter]
}

func (r *userRate) load() *rate.Limiter {
	return r.limiter.Load()
}

func (r *userRate) store(limiter *rate.Limiter) {
	r.limiter.Store(limiter)
}

// revocableConn is the wrapper behavior needed to revoke an admitted stream
// or association without entering its traffic path.
type revocableConn interface {
	Close() error
	revocationUID() int
}

type userTraffic struct {
	Upload   int64
	Download int64
}
