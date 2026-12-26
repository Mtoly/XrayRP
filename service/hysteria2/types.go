package hysteria2

import (
	"context"
	"sync"
	"sync/atomic"
	"time"

	"github.com/apernet/hysteria/core/v2/server"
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

const onlineIPTTL = 2 * time.Minute

type runtimeServer interface {
	Serve() error
	Close() error
}

type serverConfigFactory func(*Hysteria2Service, serverBuildSpec) (*server.Config, error)
type serverBuildSpec struct {
	nodeInfo            *api.NodeInfo
	certConfig          *mylego.CertConfig
	certificateIdentity string
	certificatePEM      []byte
	privateKeyPEM       []byte
	authGate            *runtimeAuthGate
	trafficContext      context.Context
}
type runtimeServerFactory func(*server.Config) (runtimeServer, error)
type serveRuntimeFunc func(runtimeServer) error
type closeRuntimeFunc func(runtimeServer) error
type trafficWaitFunc func(context.Context, *rate.Limiter, uint64) error

type preparedCertificateRenewal interface {
	Renewed() bool
	CertificatePEM() []byte
	PrivateKeyPEM() []byte
	Commit() error
	Rollback() error
}

type prepareCertificateRenewalFunc func(*mylego.CertConfig) (preparedCertificateRenewal, error)

type portHopRulesFunc func(context.Context, []portHopRule, *log.Entry) error

type runtimeServeOutcome struct {
	done chan struct{}
	err  error
}

type reloadRuntime struct {
	runtime  runtimeServer
	serve    *runtimeServeOutcome
	authGate *runtimeAuthGate
	cancel   context.CancelFunc
}

type runtimeAuthGate struct {
	ready   chan struct{}
	once    sync.Once
	allowed bool
}

func newRuntimeAuthGate() *runtimeAuthGate {
	return &runtimeAuthGate{ready: make(chan struct{})}
}

func (g *runtimeAuthGate) resolve(allowed bool) {
	if g == nil {
		return
	}
	g.once.Do(func() {
		g.allowed = allowed
		close(g.ready)
	})
}

func (g *runtimeAuthGate) wait() bool {
	if g == nil {
		return true
	}
	<-g.ready
	return g.allowed
}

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
type serveHandshakeFunc func(start func(), started <-chan struct{}, result <-chan error) error

func defaultTaskFactory(tag string, interval time.Duration, execute func() error) lifecycleTask {
	return specialruntime.NewPeriodic(interval, execute)
}

func (h *Hysteria2Service) newTask(tag string, interval time.Duration, execute func(context.Context) error) lifecycleTask {
	if h.taskFactory != nil {
		return h.taskFactory(tag, interval, func() error {
			ctx, cancel := service.WithDefaultTimeout(context.Background(), service.DefaultSyncTimeout)
			defer cancel()
			return execute(ctx)
		})
	}
	return specialruntime.NewPeriodicContext(interval, execute)
}

// defaultServeHandshake only establishes that the Serve goroutine reached the
// call point. A Serve error not already buffered is recorded by the watcher.
func defaultServeHandshake(start func(), started <-chan struct{}, result <-chan error) error {
	start()
	<-started
	select {
	case err := <-result:
		return err
	default:
		return nil
	}
}

type Hysteria2Service struct {
	apiClient PanelClient
	config    *controller.Config

	clientInfo api.ClientInfo
	nodeInfo   *api.NodeInfo

	server                     runtimeServer
	serverConfigFactory        serverConfigFactory
	cleanupRuntimes            []reloadRuntime
	runtimeServerFactory       runtimeServerFactory
	serveRuntime               serveRuntimeFunc
	closeRuntime               closeRuntimeFunc
	prepareRenewal             prepareCertificateRenewalFunc
	beforeCertificateStateRead func()
	taskFactory                taskFactory
	serveHandshake             serveHandshakeFunc
	serveDone                  <-chan struct{}
	watcherDone                <-chan struct{}
	trafficCancel              context.CancelFunc
	waitTraffic                trafficWaitFunc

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

	mu           sync.RWMutex
	users        map[string]userRecord           // uuid -> user
	traffic      map[int]*userTraffic            // uid -> pending counters
	overLimit    map[string]bool                 // uuid -> over device limit
	onlineIPs    map[string]map[string]struct{}  // uuid -> set of IPs
	ipLastActive map[string]map[string]time.Time // uuid -> ip -> last active time
	blockedIDs   map[string]bool                 // connection id -> blocked by audit
	rateLimiters map[string]*rate.Limiter        // uuid -> per-user speed limiter

	// userGeneration increments whenever the published user policy snapshot is
	// replaced. Global admission revalidates it after the Redis round trip so a
	// reservation cannot commit against a superseded policy.
	userGeneration uint64

	// sessions maps each opaque core connection id to its credential and any
	// global lease it owns. Every authenticated connection gets its own id so
	// audit marks and disconnects stay scoped to that connection.
	sessions map[string]*hySession

	// committedUIDs is the UID set of the last user list that was committed to
	// the runtime. A nil map means no list has been committed yet; revocation
	// stays disabled until the first successful commit.
	committedUIDs map[int]struct{}

	// uidCredentials indexes each admitted UID to the credential key that owns
	// its current limiter and online identity. Sessions opened with a
	// credential that later rotated out resolve their usage through this index.
	uidCredentials map[int]string

	// tracedStreams maps every live core stream to the session id that opened
	// it so revocation can close streams of removed users. The core registers
	// each stream once and unregisters it when the handler returns.
	tracedStreams map[server.HyStream]string

	// globalAdmission is the shared Redis-backed manager when global device
	// limiting is enabled. It is nil in local-only mode.
	globalAdmission  globalAdmission
	admissionFactory func(api.ClientInfo) (globalAdmission, error)

	rateLimitFailures atomic.Uint64

	// reloadMu serializes hot-reload operations (node / cert changes) so that
	// we never rebuild the underlying Hysteria2 server concurrently from
	// multiple goroutines (nodeMonitorContext, certMonitor, Start).
	reloadMu operation.Gate

	// portHopRules keeps track of the iptables rules we added for Hysteria2
	// port hopping so that we can reliably remove or update them when the
	// panel configuration changes or the service stops.
	portHopRules []portHopRule
}

type userRecord struct {
	UID         int
	Email       string
	DeviceLimit int
	SpeedLimit  uint64
	LimiterKey  string
}

type userTraffic struct {
	Upload   int64
	Download int64
}

// portHopRule describes a single iptables REDIRECT rule for a contiguous
// destination port range. FromPortStart and FromPortEnd are inclusive. ToPort
// is the underlying Hysteria2 server port (offset_port_node) to which traffic
// is redirected.
type portHopRule struct {
	FromPortStart uint16
	FromPortEnd   uint16
	ToPort        uint16
}
