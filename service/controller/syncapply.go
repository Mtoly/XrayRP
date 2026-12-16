package controller

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"sort"

	"github.com/Mtoly/XrayRP/api"
	"github.com/Mtoly/XrayRP/common/limiter"
	"github.com/Mtoly/XrayRP/common/mylego"
	xraycommon "github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/features/outbound"
)

type syncApplySnapshot struct {
	Action       syncAction
	NodeSnapshot *api.NodeSnapshot
	// NodeInfo is a compatibility view populated only for legacy snapshot
	// observers. Runtime preparation uses NodeSnapshot directly.
	NodeInfo          *api.NodeInfo
	UserList          *[]api.UserInfo
	userCommit        func()
	RuleList          *[]api.DetectRule
	CertConfig        *api.XrayRCertConfig
	BaseConfig        *api.BaseConfig
	CertConfigFetched bool
}

func (snapshot syncApplySnapshot) clone() syncApplySnapshot {
	cloned := snapshot
	cloned.Action.Payload.Devices = cloneDeviceMap(snapshot.Action.Payload.Devices)
	cloned.NodeSnapshot = snapshot.NodeSnapshot.Clone()
	if snapshot.NodeInfo != nil {
		cloned.NodeInfo = api.NormalizeNodeInfo(snapshot.NodeInfo).ToNodeInfo()
	}
	cloned.UserList = cloneUserList(snapshot.UserList)
	cloned.RuleList = cloneRuleList(snapshot.RuleList)
	cloned.CertConfig = clonePanelCertConfig(snapshot.CertConfig)
	cloned.BaseConfig = cloneBaseConfig(snapshot.BaseConfig)
	return cloned
}

func (snapshot syncApplySnapshot) legacyView() syncApplySnapshot {
	cloned := snapshot.clone()
	if cloned.NodeInfo == nil && cloned.NodeSnapshot != nil {
		cloned.NodeInfo = cloned.NodeSnapshot.ToNodeInfo()
	}
	return cloned
}

func cloneUserList(users *[]api.UserInfo) *[]api.UserInfo {
	if users == nil {
		return nil
	}
	cloned := cloneSlice(*users)
	return &cloned
}

func cloneRuleList(rules *[]api.DetectRule) *[]api.DetectRule {
	if rules == nil {
		return nil
	}
	cloned := cloneDetectRules(*rules)
	return &cloned
}

func cloneBaseConfig(config *api.BaseConfig) *api.BaseConfig {
	if config == nil {
		return nil
	}
	cloned := *config
	return &cloned
}

func cloneDeviceMap(devices map[int][]string) map[int][]string {
	if devices == nil {
		return nil
	}
	cloned := make(map[int][]string, len(devices))
	for uid, ips := range devices {
		cloned[uid] = cloneSlice(ips)
	}
	return cloned
}

func nodeStateChanged(currentNodeInfo, newNodeInfo *api.NodeInfo) bool {
	return !api.NormalizeNodeInfo(currentNodeInfo).Equal(api.NormalizeNodeInfo(newNodeInfo))
}

func nodeSnapshotStateChanged(currentSnapshot, newSnapshot *api.NodeSnapshot) bool {
	return !currentSnapshot.Equal(newSnapshot)
}

type globalDeviceApply struct {
	Devices map[int][]string
	Clear   bool
}

type syncApplyRuntimeHooks struct {
	cleanupTag         func(*api.NodeInfo, string) error
	addTag             func(*api.NodeInfo, string, *Config) error
	addUsers           func(*[]api.UserInfo, *api.NodeInfo, string, *Config) (int, error)
	cleanupTagSnapshot func(*api.NodeSnapshot, string) error
	addTagSnapshot     func(*api.NodeSnapshot, string, *Config) error
	addUsersSnapshot   func(*[]api.UserInfo, *api.NodeSnapshot, string, *Config) (int, error)
	removeUsers        func([]string, string) error
}

func (hooks syncApplyRuntimeHooks) cleanupTagForSnapshot(snapshot *api.NodeSnapshot, tag string) error {
	if hooks.cleanupTagSnapshot != nil {
		return hooks.cleanupTagSnapshot(snapshot.Clone(), tag)
	}
	if hooks.cleanupTag != nil {
		return hooks.cleanupTag(snapshot.Clone().ToNodeInfo(), tag)
	}
	return nil
}

func (hooks syncApplyRuntimeHooks) addTagForSnapshot(snapshot *api.NodeSnapshot, tag string, config *Config) error {
	if hooks.addTagSnapshot != nil {
		return hooks.addTagSnapshot(snapshot.Clone(), tag, cloneControllerConfig(config))
	}
	if hooks.addTag != nil {
		return hooks.addTag(snapshot.Clone().ToNodeInfo(), tag, cloneControllerConfig(config))
	}
	return nil
}

// addUsersForSnapshot returns the number of users added before the error, so
// callers can roll back only the entries this attempt actually applied.
func (hooks syncApplyRuntimeHooks) addUsersForSnapshot(users *[]api.UserInfo, snapshot *api.NodeSnapshot, tag string, config *Config) (int, error) {
	if hooks.addUsersSnapshot != nil {
		return hooks.addUsersSnapshot(cloneUserList(users), snapshot.Clone(), tag, cloneControllerConfig(config))
	}
	if hooks.addUsers != nil {
		return hooks.addUsers(cloneUserList(users), snapshot.Clone().ToNodeInfo(), tag, cloneControllerConfig(config))
	}
	return len(*users), nil
}

func (hooks syncApplyHooks) updateRuleForApply(tag string, rules []api.DetectRule) error {
	if hooks.updateRule == nil {
		return nil
	}
	return hooks.updateRule(tag, cloneDetectRules(rules))
}

type syncApplyLimiterHooks struct {
	addInbound           func(string, uint64, *[]api.UserInfo, *limiter.GlobalDeviceLimitConfig) error
	deleteInbound        func(string) error
	replaceInbound       func(string, *[]api.UserInfo) error
	applyInboundUserDiff func(string, []api.UserInfo, []api.UserInfo, []api.UserInfo) error
	snapshotInbound      func(string) (*limiter.InboundLimiterStateSnapshot, error)
	restoreInbound       func(string, *limiter.InboundLimiterStateSnapshot) error
	applyGlobalDevices   func(string, globalDeviceApply) error
}

type syncApplyHooks struct {
	runtime           syncApplyRuntimeHooks
	limiter           syncApplyLimiterHooks
	updateRule        func(string, []api.DetectRule) error
	retireRuleTag     func(string, string)
	beforeReloadLock  func()
	onSnapshotApplied func(syncApplySnapshot)
}

type nodeRuntimeStateApplyModule struct {
	controller *Controller
	ctx        context.Context
	hooks      syncApplyHooks
}

func newNodeRuntimeStateApplyModule(controller *Controller, contexts ...context.Context) nodeRuntimeStateApplyModule {
	ctx := context.Background()
	if len(contexts) > 0 && contexts[0] != nil {
		ctx = contexts[0]
	}
	return nodeRuntimeStateApplyModule{
		controller: controller,
		ctx:        ctx,
		hooks:      controller.resolveSyncApplyHooks(ctx),
	}
}

func (c *Controller) ExecuteSyncAction(ctx context.Context, action syncAction) error {
	err := newNodeRuntimeStateApplyModule(c, ctx).Apply(ctx, action)
	c.recordSyncHealthResult(err)
	return err
}

func (a nodeRuntimeStateApplyModule) Apply(ctx context.Context, action syncAction) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	snapshot, err := a.fetchSyncApplySnapshotContext(ctx, action)
	if err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return a.applySyncSnapshotContext(ctx, snapshot)
}

func (a nodeRuntimeStateApplyModule) operationContext() context.Context {
	if a.ctx == nil {
		return context.Background()
	}
	return a.ctx
}

func (a nodeRuntimeStateApplyModule) fetchSyncApplySnapshot(action syncAction) (syncApplySnapshot, error) {
	return a.fetchSyncApplySnapshotContext(a.operationContext(), action)
}

func (a nodeRuntimeStateApplyModule) fetchSyncApplySnapshotContext(ctx context.Context, action syncAction) (syncApplySnapshot, error) {
	c := a.controller
	currentNodeSnapshot, _, currentUserList := c.getSnapshotState()
	snapshot := syncApplySnapshot{Action: action}

	fetchNode := false
	fetchUsers := false
	fetchRules := false
	fetchCert := false

	switch action.Type {
	case syncActionTypeSyncNodeConfig:
		fetchNode = true
		fetchRules = true
	case syncActionTypeSyncUsers:
		fetchUsers = true
	case syncActionTypeSyncCertConfig:
		fetchCert = true
	case syncActionTypeSyncRoutesAndOutbounds:
		fetchNode = true
		fetchRules = true
	case syncActionTypeResyncAll:
		fetchNode = true
		fetchUsers = true
		fetchRules = true
		fetchCert = true
	case syncActionTypeSyncAliveState:
		return snapshot, nil
	case syncActionTypeSyncDevices, syncActionTypeClearGlobalDevices:
		return snapshot, nil
	default:
		fetchNode = true
		fetchUsers = true
		fetchRules = true
		fetchCert = true
	}

	if fetchNode {
		nodeSnapshot, err := api.GetNodeSnapshotContext(ctx, c.apiClient)
		if err != nil {
			if errors.Is(err, api.ErrNodeNotModified) {
				snapshot.NodeSnapshot = currentNodeSnapshot.Clone()
			} else {
				return snapshot, err
			}
		} else {
			if nodeSnapshot == nil {
				return snapshot, errors.New("controller: panel returned nil node info")
			}
			if nodeSnapshot.Port == 0 || nodeSnapshot.Port > 65535 {
				return snapshot, fmt.Errorf("invalid server port: %d, must be 1-65535", nodeSnapshot.Port)
			}
			snapshot.NodeSnapshot = nodeSnapshot.Clone()
		}
		snapshot.BaseConfig = cloneBaseConfig(c.currentBaseConfig())
	}

	if fetchUsers {
		userList, commit, err := api.GetUserListContextWithCommit(ctx, c.apiClient)
		if err != nil {
			if errors.Is(err, api.ErrUserNotModified) {
				snapshot.UserList = cloneUserList(currentUserList)
			} else {
				return snapshot, err
			}
		} else {
			if err := validateUniqueUserUIDs(userList); err != nil {
				return snapshot, err
			}
			snapshot.UserList = cloneUserList(userList)
			snapshot.userCommit = commit
		}
	}

	if fetchRules && !c.config.DisableGetRule {
		ruleList, err := api.GetNodeRuleContext(ctx, c.apiClient)
		if err != nil {
			if errors.Is(err, api.ErrRuleNotModified) {
				rules := c.getAppliedRuleList()
				snapshot.RuleList = cloneRuleList(&rules)
			} else {
				return snapshot, err
			}
		} else {
			snapshot.RuleList = cloneRuleList(ruleList)
		}
	}

	if fetchCert {
		provider, ok := c.apiClient.(api.CertConfigProvider)
		if !ok {
			return snapshot, nil
		}
		certConfig, err := api.GetXrayRCertConfigContext(ctx, provider)
		if err != nil {
			if !errors.Is(err, api.ErrUnsupportedPanelFeature) {
				return snapshot, err
			}
		} else {
			snapshot.CertConfig = clonePanelCertConfig(certConfig)
			snapshot.CertConfigFetched = true
		}
	}

	return snapshot, nil
}

func (a nodeRuntimeStateApplyModule) applySyncSnapshot(snapshot syncApplySnapshot) error {
	return a.applySyncSnapshotContext(a.operationContext(), snapshot)
}

func (a nodeRuntimeStateApplyModule) applySyncSnapshotContext(ctx context.Context, snapshot syncApplySnapshot) error {
	userCommit := snapshot.userCommit
	snapshot.userCommit = nil
	if err := ctx.Err(); err != nil {
		return err
	}
	snapshot = snapshot.clone()
	c := a.controller
	hooks := a.hooks
	if hooks.beforeReloadLock != nil {
		hooks.beforeReloadLock()
	}
	c.reloadMu.Lock()
	defer c.reloadMu.Unlock()

	appliedState := c.runtimeStateSnapshot()
	currentNodeSnapshot := appliedState.nodeSnapshot()
	currentTag := appliedState.tag
	currentUserList := appliedState.userListSnapshot()

	switch snapshot.Action.Type {
	case syncActionTypeSyncDevices:
		if currentTag != "" {
			if err := hooks.limiter.applyGlobalDevices(currentTag, globalDeviceApply{Devices: snapshot.Action.Payload.Devices}); err != nil {
				return err
			}
		}
		if hooks.onSnapshotApplied != nil {
			hooks.onSnapshotApplied(snapshot.legacyView())
		}
		return nil
	case syncActionTypeClearGlobalDevices:
		if currentTag != "" {
			if err := hooks.limiter.applyGlobalDevices(currentTag, globalDeviceApply{Clear: true}); err != nil {
				return err
			}
		}
		if hooks.onSnapshotApplied != nil {
			hooks.onSnapshotApplied(snapshot.legacyView())
		}
		return nil
	}

	nodeChanged := false
	var nextCertConfig *mylego.CertConfig
	certChanged := false
	if snapshot.CertConfigFetched {
		nextCertConfig = candidateCertConfig(c.config.localCertConfig, snapshot.CertConfig)
		certChanged = !certConfigEqual(c.config.CertConfig, nextCertConfig)
	}
	appliedConfig := cloneControllerConfig(c.config)
	candidateConfig := cloneControllerConfig(c.config)
	if certChanged {
		candidateConfig.CertConfig = nextCertConfig
	}
	nextNodeSnapshot := snapshot.NodeSnapshot
	forceCertificateRebuild := certChanged && currentNodeSnapshot != nil && currentNodeSnapshot.EnableTLS && !currentNodeSnapshot.EnableREALITY && !candidateConfig.EnableREALITY
	if nextNodeSnapshot == nil && forceCertificateRebuild {
		nextNodeSnapshot = currentNodeSnapshot
	}
	appliedNodeSnapshot := appliedState.nodeSnapshot()
	appliedTag := appliedState.tag
	appliedUserList := appliedState.userListSnapshot()
	appliedRuleTag := appliedState.appliedRuleTag
	appliedRules := appliedState.appliedRuleList
	var appliedLimiterSnapshot *limiter.InboundLimiterStateSnapshot
	deferNodePublication := nextNodeSnapshot != nil &&
		(currentNodeSnapshot == nil || forceCertificateRebuild || nodeSnapshotStateChanged(currentNodeSnapshot, nextNodeSnapshot))
	if deferNodePublication && currentTag != "" {
		var err error
		appliedLimiterSnapshot, err = hooks.limiter.snapshotInbound(currentTag)
		if err != nil {
			return err
		}
	}
	certPublishedWithRuntime := false
	certOnlyRebuild := forceCertificateRebuild &&
		currentTag != "" &&
		(snapshot.NodeSnapshot == nil || !nodeSnapshotStateChanged(currentNodeSnapshot, snapshot.NodeSnapshot))
	if certOnlyRebuild {
		if err := a.replaceRuntimeConfigSnapshot(
			currentNodeSnapshot,
			currentTag,
			currentUserList,
			appliedConfig,
			candidateConfig,
		); err != nil {
			return err
		}
		c.config.CertConfig = cloneRuntimeCertConfig(candidateConfig.CertConfig)
		certPublishedWithRuntime = true
	} else if nextNodeSnapshot != nil {
		var err error
		currentNodeSnapshot, currentTag, nodeChanged, err = a.applyNodeSnapshot(
			currentNodeSnapshot,
			currentTag,
			currentUserList,
			nextNodeSnapshot,
			appliedConfig,
			candidateConfig,
			forceCertificateRebuild,
			deferNodePublication,
		)
		if err != nil {
			return err
		}
	}

	pendingNodePublication := nodeChanged && deferNodePublication
	rulesAppliedToCandidate := false
	candidateRuleStateChanged := false
	rollbackPendingNode := func(primary error) error {
		if !pendingNodePublication {
			return primary
		}
		rollbackErr := a.rollbackNodeCertificateApply(
			currentNodeSnapshot,
			currentTag,
			appliedNodeSnapshot,
			appliedTag,
			appliedUserList,
			appliedConfig,
			appliedLimiterSnapshot,
			appliedRuleTag,
			appliedRules,
			rulesAppliedToCandidate,
		)
		if rollbackErr == nil {
			return primary
		}
		return errors.Join(primary, fmt.Errorf("rollback failed node and certificate apply: %w", rollbackErr))
	}
	if pendingNodePublication && appliedTag != "" {
		if err := hooks.limiter.deleteInbound(appliedTag); err != nil {
			return rollbackPendingNode(err)
		}
	}
	if err := c.applyBaseConfigContext(ctx, snapshot.BaseConfig); err != nil {
		return rollbackPendingNode(err)
	}

	if snapshot.RuleList != nil && !c.config.DisableGetRule {
		var err error
		candidateRuleStateChanged, err = a.applyRuleSnapshot(
			currentTag,
			*snapshot.RuleList,
			!pendingNodePublication,
		)
		if err != nil {
			return rollbackPendingNode(err)
		}
		rulesAppliedToCandidate = pendingNodePublication && candidateRuleStateChanged
	}

	effectiveUsers := snapshot.UserList
	if effectiveUsers == nil {
		effectiveUsers = currentUserList
	}
	var userOverlay limiterUserOverlayCandidate
	var appliedUserKeys userApplyResult
	publishUserState := false
	if currentNodeSnapshot != nil && effectiveUsers != nil {
		userOverlay = c.buildLimiterUserOverlayCandidate(effectiveUsers)
		userApply, err := a.applyUserSnapshot(nodeChanged, currentNodeSnapshot, currentTag, currentUserList, effectiveUsers, userOverlay.limiterUsers, candidateConfig)
		if err != nil {
			return rollbackPendingNode(err)
		}
		appliedUserKeys = userApply
		publishUserState = nodeChanged || snapshot.UserList != nil
	}

	if err := ctx.Err(); err != nil {
		return rollbackPendingNode(err)
	}

	if pendingNodePublication {
		candidateState := appliedState
		candidateState.node = normalizeNodeSnapshot(currentNodeSnapshot)
		candidateState.tag = currentTag
		if nodeChanged || snapshot.UserList != nil {
			candidateState.userListSet = effectiveUsers != nil
			if effectiveUsers == nil {
				candidateState.userList = nil
			} else {
				candidateState.userList = cloneSlice(*effectiveUsers)
			}
		}
		if candidateRuleStateChanged {
			candidateState.appliedRuleTag = currentTag
			candidateState.appliedRuleList = cloneDetectRules(*snapshot.RuleList)
		}
		if certChanged {
			c.config.CertConfig = cloneRuntimeCertConfig(candidateConfig.CertConfig)
			certPublishedWithRuntime = true
		}
		if publishUserState {
			c.commitRuntimeStateWithUserOverlay(candidateState, userOverlay)
		} else {
			c.commitRuntimeState(candidateState)
		}
	} else if publishUserState {
		c.commitUserListWithOverlay(effectiveUsers, userOverlay)
	}
	if publishUserState && userCommit != nil {
		userCommit()
	}
	if publishUserState {
		c.activeLinks.apply(currentTag, appliedUserKeys.allowed, appliedUserKeys.removed)
	}
	if candidateRuleStateChanged &&
		appliedRuleTag != "" &&
		appliedRuleTag != currentTag {
		hooks.retireRuleTag(appliedRuleTag, currentTag)
	}
	if certChanged && !certPublishedWithRuntime {
		c.config.CertConfig = cloneRuntimeCertConfig(candidateConfig.CertConfig)
	}

	if hooks.onSnapshotApplied != nil {
		hooks.onSnapshotApplied(snapshot.legacyView())
	}
	return nil
}

func (a nodeRuntimeStateApplyModule) replaceRuntimeConfigSnapshot(
	snapshot *api.NodeSnapshot,
	tag string,
	users *[]api.UserInfo,
	appliedConfig *Config,
	candidateConfig *Config,
) error {
	if err := a.cleanupRuntimeTagSnapshot(snapshot, tag); err != nil {
		if restoreErr := a.restoreRuntimeAfterFailedApplySnapshot(snapshot, tag, users, appliedConfig); restoreErr != nil {
			return errors.Join(err, fmt.Errorf("restore old runtime after failed certificate cleanup: %w", restoreErr))
		}
		return err
	}

	fail := func(primary error) error {
		cleanupErr := a.cleanupRuntimeTagSnapshot(snapshot, tag)
		restoreErr := a.restoreRuntimeAfterFailedApplySnapshot(snapshot, tag, users, appliedConfig)
		joined := []error{primary}
		if cleanupErr != nil {
			joined = append(joined, fmt.Errorf("cleanup candidate certificate runtime: %w", cleanupErr))
		}
		if restoreErr != nil {
			joined = append(joined, fmt.Errorf("restore last-known-good certificate runtime: %w", restoreErr))
		}
		return errors.Join(joined...)
	}

	if err := a.hooks.runtime.addTagForSnapshot(snapshot, tag, candidateConfig); err != nil {
		return fail(err)
	}
	if users != nil {
		if _, err := a.hooks.runtime.addUsersForSnapshot(users, snapshot, tag, candidateConfig); err != nil {
			return fail(err)
		}
	}
	return nil
}

func (a nodeRuntimeStateApplyModule) applyNodeSnapshot(
	currentNodeSnapshot *api.NodeSnapshot,
	currentTag string,
	currentUserList *[]api.UserInfo,
	nextNodeSnapshot *api.NodeSnapshot,
	appliedConfig *Config,
	candidateConfig *Config,
	force bool,
	deferPublication bool,
) (*api.NodeSnapshot, string, bool, error) {
	c := a.controller
	hooks := a.hooks
	if nextNodeSnapshot == nil {
		return currentNodeSnapshot, currentTag, false, nil
	}
	if nextNodeSnapshot.Port == 0 || nextNodeSnapshot.Port > 65535 {
		return currentNodeSnapshot, currentTag, false, fmt.Errorf("invalid server port: %d, must be 1-65535", nextNodeSnapshot.Port)
	}
	if !force && currentNodeSnapshot != nil && !nodeSnapshotStateChanged(currentNodeSnapshot, nextNodeSnapshot) {
		return currentNodeSnapshot, currentTag, false, nil
	}

	newTag := c.buildNodeTagFromSnapshot(nextNodeSnapshot)
	removeCurrentRuntime := func() error {
		return a.cleanupRuntimeTagSnapshot(currentNodeSnapshot, currentTag)
	}

	// Xray assigns the default on add and clears it on removal without
	// promoting an already registered handler. Replace its owner in order.
	replacesDefault := false
	if newTag != currentTag && c.obm != nil {
		defaultHandler := c.obm.GetDefaultHandler()
		replacesDefault = defaultHandler != nil && defaultHandler.Tag() == currentTag
	}
	switch {
	case currentNodeSnapshot == nil || currentTag == "":
		if err := hooks.runtime.addTagForSnapshot(nextNodeSnapshot, newTag, candidateConfig); err != nil {
			if cleanupErr := a.cleanupRuntimeTagSnapshot(nextNodeSnapshot, newTag); cleanupErr != nil {
				err = errors.Join(err, fmt.Errorf("cleanup partial candidate after build failure: %w", cleanupErr))
			}
			return currentNodeSnapshot, currentTag, false, err
		}
	case newTag != currentTag && !replacesDefault:
		// When the runtime tag changes, stage the new runtime before tearing down
		// the old one so add failures don't drop the currently serving node.
		if err := hooks.runtime.addTagForSnapshot(nextNodeSnapshot, newTag, candidateConfig); err != nil {
			if cleanupErr := a.cleanupRuntimeTagSnapshot(nextNodeSnapshot, newTag); cleanupErr != nil {
				err = errors.Join(err, fmt.Errorf("cleanup partial candidate after build failure: %w", cleanupErr))
			}
			return currentNodeSnapshot, currentTag, false, err
		}
		if err := removeCurrentRuntime(); err != nil {
			cleanupErr := a.cleanupRuntimeTagSnapshot(nextNodeSnapshot, newTag)
			restoreErr := a.restoreRuntimeAfterFailedApplySnapshot(currentNodeSnapshot, currentTag, currentUserList, appliedConfig)
			var joined []error
			joined = append(joined, err)
			if cleanupErr != nil {
				joined = append(joined, fmt.Errorf("cleanup candidate after failed old runtime removal: %w", cleanupErr))
			}
			if restoreErr != nil {
				joined = append(joined, fmt.Errorf("restore old runtime after failed tag change: %w", restoreErr))
			}
			return currentNodeSnapshot, currentTag, false, errors.Join(joined...)
		}
	default:
		// Remove first when reusing a tag or transferring default ownership.
		// Restore the previous runtime if the replacement fails.
		if err := removeCurrentRuntime(); err != nil {
			if restoreErr := a.restoreRuntimeAfterFailedApplySnapshot(currentNodeSnapshot, currentTag, currentUserList, appliedConfig); restoreErr != nil {
				return currentNodeSnapshot, currentTag, false, errors.Join(err, fmt.Errorf("restore old runtime after failed cleanup: %w", restoreErr))
			}
			return currentNodeSnapshot, currentTag, false, err
		}
		if err := hooks.runtime.addTagForSnapshot(nextNodeSnapshot, newTag, candidateConfig); err != nil {
			cleanupErr := a.cleanupRuntimeTagSnapshot(nextNodeSnapshot, newTag)
			restoreErr := a.restoreRuntimeAfterFailedApplySnapshot(currentNodeSnapshot, currentTag, currentUserList, appliedConfig)
			switch {
			case cleanupErr != nil && restoreErr != nil:
				return currentNodeSnapshot, currentTag, false, errors.Join(err, fmt.Errorf("cleanup partial same-tag rebuild runtime: %w", cleanupErr), fmt.Errorf("restore old runtime after failed same-tag rebuild: %w", restoreErr))
			case cleanupErr != nil:
				return currentNodeSnapshot, currentTag, false, errors.Join(err, fmt.Errorf("cleanup partial same-tag rebuild runtime: %w", cleanupErr))
			case restoreErr != nil:
				return currentNodeSnapshot, currentTag, false, errors.Join(err, fmt.Errorf("restore old runtime after failed same-tag rebuild: %w", restoreErr))
			default:
				return currentNodeSnapshot, currentTag, false, err
			}
		}
	}
	if currentNodeSnapshot != nil && currentTag != "" && !deferPublication {
		if err := hooks.limiter.deleteInbound(currentTag); err != nil {
			return currentNodeSnapshot, currentTag, false, err
		}
	}
	if !deferPublication {
		c.setNodeSnapshot(nextNodeSnapshot, newTag)
	}
	return nextNodeSnapshot, newTag, true, nil
}

func (a nodeRuntimeStateApplyModule) applyRuleSnapshot(tag string, rules []api.DetectRule, publish bool) (bool, error) {
	c := a.controller
	hooks := a.hooks
	if tag == "" {
		return false, nil
	}
	currentRuleTag, currentRules := c.getAppliedRuleState()
	if detectRuleListsEqual(currentRules, rules) {
		if tag == currentRuleTag || (len(currentRules) == 0 && len(rules) == 0) {
			return false, nil
		}
	}
	if err := hooks.updateRuleForApply(tag, rules); err != nil {
		return false, err
	}
	if publish {
		c.setAppliedRuleState(tag, rules)
	}
	return true, nil
}

// userApplyResult carries the user set and the keys removed from a node. The
// caller publishes it only after the runtime state is committed.
type userApplyResult struct {
	allowed []string
	removed []string
}

func runtimeUserKeys(tag string, users []api.UserInfo) []string {
	if len(users) == 0 {
		return nil
	}
	keys := make([]string, 0, len(users))
	for _, user := range users {
		keys = append(keys, buildRuntimeUserTag(user, tag))
	}
	return keys
}

func (a nodeRuntimeStateApplyModule) applyUserSnapshot(
	nodeChanged bool,
	snapshot *api.NodeSnapshot,
	tag string,
	currentUserList, nextUserList *[]api.UserInfo,
	limiterUsers *[]api.UserInfo,
	config *Config,
) (userApplyResult, error) {
	c := a.controller
	hooks := a.hooks
	if snapshot == nil || nextUserList == nil {
		return userApplyResult{}, nil
	}
	allowed := userApplyResult{allowed: runtimeUserKeys(tag, *nextUserList)}
	if nodeChanged {
		if _, err := hooks.runtime.addUsersForSnapshot(nextUserList, snapshot, tag, config); err != nil {
			return userApplyResult{}, err
		}
		if err := hooks.limiter.addInbound(tag, snapshot.SpeedLimit, cloneUserList(limiterUsers), cloneGlobalDeviceLimitConfig(c.config.GlobalDeviceLimitConfig)); err != nil {
			return userApplyResult{}, err
		}
		return allowed, nil
	}
	if currentUserList == nil {
		rollbackRuntime := func(added int, applyErr error) error {
			var rollbackErr error
			if snapshot.NodeType == "Socks" || snapshot.NodeType == "HTTP" {
				emptyUsers := []api.UserInfo{}
				_, rollbackErr = hooks.runtime.addUsersForSnapshot(&emptyUsers, snapshot, tag, config)
			} else {
				rollbackErr = a.removeRuntimeUsersBestEffort(tag, (*nextUserList)[:added])
			}
			if rollbackErr != nil {
				return errors.Join(applyErr, fmt.Errorf("remove initial candidate runtime users: %w", rollbackErr))
			}
			return applyErr
		}
		added, err := hooks.runtime.addUsersForSnapshot(nextUserList, snapshot, tag, config)
		if err != nil {
			return userApplyResult{}, rollbackRuntime(added, err)
		}
		if err := hooks.limiter.addInbound(tag, snapshot.SpeedLimit, cloneUserList(limiterUsers), cloneGlobalDeviceLimitConfig(c.config.GlobalDeviceLimitConfig)); err != nil {
			if cleanupErr := hooks.limiter.deleteInbound(tag); cleanupErr != nil {
				err = errors.Join(err, fmt.Errorf("delete failed initial limiter: %w", cleanupErr))
			}
			return userApplyResult{}, rollbackRuntime(len(*nextUserList), err)
		}
		return allowed, nil
	}
	if reflect.DeepEqual(currentUserList, nextUserList) {
		return allowed, nil
	}

	if snapshot.NodeType == "Socks" || snapshot.NodeType == "HTTP" {
		limiterSnapshot, err := hooks.limiter.snapshotInbound(tag)
		if err != nil {
			return userApplyResult{}, err
		}
		restoreRuntime := func(applyErr error) error {
			if _, restoreErr := hooks.runtime.addUsersForSnapshot(currentUserList, snapshot, tag, config); restoreErr != nil {
				return errors.Join(applyErr, fmt.Errorf("restore embedded runtime users: %w", restoreErr))
			}
			return applyErr
		}
		if _, err := hooks.runtime.addUsersForSnapshot(nextUserList, snapshot, tag, config); err != nil {
			return userApplyResult{}, restoreRuntime(err)
		}
		if err := hooks.limiter.replaceInbound(tag, cloneUserList(limiterUsers)); err != nil {
			err = restoreRuntime(err)
			if restoreErr := hooks.limiter.restoreInbound(tag, limiterSnapshot); restoreErr != nil {
				err = errors.Join(err, fmt.Errorf("restore inbound limiter: %w", restoreErr))
			}
			return userApplyResult{}, err
		}
		return allowed, nil
	}

	diff := diffUserList(currentUserList, nextUserList)
	if len(diff.Deleted) == 0 && len(diff.Added) == 0 && len(diff.LimitOnly) == 0 && len(diff.RuntimeUpdated) == 0 {
		return allowed, nil
	}

	limiterSnapshot, err := hooks.limiter.snapshotInbound(tag)
	if err != nil {
		return userApplyResult{}, err
	}
	restoreLimiter := func(applyErr error) error {
		if restoreErr := hooks.limiter.restoreInbound(tag, limiterSnapshot); restoreErr != nil {
			return errors.Join(applyErr, fmt.Errorf("restore inbound limiter: %w", restoreErr))
		}
		return applyErr
	}

	usersToRemove := make([]api.UserInfo, 0, len(diff.Deleted)+len(diff.RuntimeUpdated))
	usersToRemove = append(usersToRemove, diff.Deleted...)
	usersToRemove = append(usersToRemove, diff.RuntimeUpdated...)
	usersToRestore := currentRuntimeUsersForTargets(currentUserList, usersToRemove)
	if len(usersToRemove) > 0 {
		removedUserKeys := buildRemovedUserKeys(tag, currentUserList, usersToRemove)
		if len(removedUserKeys) > 0 {
			if err := hooks.runtime.removeUsers(removedUserKeys, tag); err != nil {
				if rollbackErr := a.restoreRuntimeUsersBestEffortSnapshot(snapshot, tag, usersToRestore, config); rollbackErr != nil {
					err = errors.Join(err, fmt.Errorf("restore runtime users after remove failure: %w", rollbackErr))
				}
				return userApplyResult{}, restoreLimiter(err)
			}
		}
	}

	usersToAdd := make([]api.UserInfo, 0, len(diff.Added)+len(diff.RuntimeUpdated))
	usersToAdd = append(usersToAdd, diff.Added...)
	usersToAdd = append(usersToAdd, diff.RuntimeUpdated...)
	if len(usersToAdd) > 0 {
		added, err := hooks.runtime.addUsersForSnapshot(&usersToAdd, snapshot, tag, config)
		if err != nil {
			if rollbackErr := a.rollbackRuntimeUsersAfterAddFailureSnapshot(snapshot, tag, usersToRestore, usersToAdd[:added], config); rollbackErr != nil {
				err = errors.Join(err, rollbackErr)
			}
			return userApplyResult{}, restoreLimiter(err)
		}
	}
	updated := make([]api.UserInfo, 0, len(diff.LimitOnly)+len(diff.RuntimeUpdated))
	updated = append(updated, diff.LimitOnly...)
	updated = append(updated, diff.RuntimeUpdated...)
	// Apply the existing auto-speed overlay only to changed limiter policies.
	changed := make(map[userIdentityKey]*api.UserInfo, len(diff.Added)+len(updated))
	for _, users := range [][]api.UserInfo{diff.Added, updated} {
		for index := range users {
			user := &users[index]
			changed[userIdentityKey{UID: user.UID, Email: user.Email}] = user
		}
	}
	if limiterUsers != nil {
		for _, user := range *limiterUsers {
			if target := changed[userIdentityKey{UID: user.UID, Email: user.Email}]; target != nil {
				*target = user
			}
		}
	}
	if err := hooks.limiter.applyInboundUserDiff(tag, diff.Added, updated, diff.Deleted); err != nil {
		if rollbackErr := a.rollbackRuntimeUsersAfterAddFailureSnapshot(snapshot, tag, usersToRestore, usersToAdd, config); rollbackErr != nil {
			err = errors.Join(err, rollbackErr)
		}
		return userApplyResult{}, restoreLimiter(err)
	}
	return userApplyResult{allowed: runtimeUserKeys(tag, *nextUserList), removed: runtimeUserKeys(tag, diff.Deleted)}, nil
}

func currentRuntimeUsersForTargets(currentUserList *[]api.UserInfo, targets []api.UserInfo) []api.UserInfo {
	if currentUserList == nil || len(targets) == 0 {
		return nil
	}

	currentByKey := make(map[userIdentityKey]api.UserInfo, len(*currentUserList))
	for _, user := range *currentUserList {
		currentByKey[userIdentityKey{UID: user.UID, Email: user.Email}] = user
	}

	users := make([]api.UserInfo, 0, len(targets))
	for _, target := range targets {
		if current, ok := currentByKey[userIdentityKey{UID: target.UID, Email: target.Email}]; ok {
			users = append(users, current)
		}
	}
	return users
}

func (a nodeRuntimeStateApplyModule) rollbackRuntimeUsersAfterAddFailureSnapshot(
	snapshot *api.NodeSnapshot,
	tag string,
	usersToRestore, usersToRemove []api.UserInfo,
	config *Config,
) error {
	var rollbackErrs []error
	if err := a.removeRuntimeUsersBestEffort(tag, usersToRemove); err != nil {
		rollbackErrs = append(rollbackErrs, fmt.Errorf("remove partially added runtime users: %w", err))
	}
	if err := a.restoreRuntimeUsersBestEffortSnapshot(snapshot, tag, usersToRestore, config); err != nil {
		rollbackErrs = append(rollbackErrs, fmt.Errorf("restore removed runtime users: %w", err))
	}
	return errors.Join(rollbackErrs...)
}

func (a nodeRuntimeStateApplyModule) removeRuntimeUsersBestEffort(tag string, users []api.UserInfo) error {
	var rollbackErrs []error
	for _, user := range users {
		key := buildRuntimeUserTag(user, tag)
		if err := a.hooks.runtime.removeUsers([]string{key}, tag); err != nil {
			rollbackErrs = append(rollbackErrs, err)
		}
	}
	return errors.Join(rollbackErrs...)
}

func (a nodeRuntimeStateApplyModule) restoreRuntimeUsersBestEffortSnapshot(snapshot *api.NodeSnapshot, tag string, users []api.UserInfo, config *Config) error {
	var rollbackErrs []error
	for _, user := range users {
		restoreUsers := []api.UserInfo{user}
		if _, err := a.hooks.runtime.addUsersForSnapshot(&restoreUsers, snapshot, tag, config); err != nil {
			rollbackErrs = append(rollbackErrs, err)
		}
	}
	return errors.Join(rollbackErrs...)
}

// candidateCertConfig merges one panel snapshot over the local certificate
// basis, the same rule startup applies, so both paths converge on one result.
func candidateCertConfig(local *mylego.CertConfig, next *api.XrayRCertConfig) *mylego.CertConfig {
	return mergePanelCertConfig(local, next)
}

func cloneRuntimeCertConfig(certConfig *mylego.CertConfig) *mylego.CertConfig {
	return cloneCertConfig(certConfig)
}

func cloneControllerConfig(config *Config) *Config {
	if config == nil {
		return &Config{}
	}
	return config.Clone()
}

func ignoreNoClue(err error) error {
	if err == nil || errors.Is(err, xraycommon.ErrNoClue) {
		return nil
	}
	return err
}

func (a nodeRuntimeStateApplyModule) cleanupRuntimeTagSnapshot(snapshot *api.NodeSnapshot, tag string) error {
	if snapshot == nil || tag == "" {
		return nil
	}
	var cleanupErrs []error
	if err := ignoreNoClue(a.hooks.runtime.cleanupTagForSnapshot(snapshot, tag)); err != nil {
		cleanupErrs = append(cleanupErrs, err)
	}
	if snapshot.NodeType == "Shadowsocks-Plugin" {
		dokodemoTag := fmt.Sprintf("dokodemo-door_%s+1", tag)
		if err := ignoreNoClue(a.hooks.runtime.cleanupTagForSnapshot(snapshot, dokodemoTag)); err != nil {
			cleanupErrs = append(cleanupErrs, err)
		}
	}
	return errors.Join(cleanupErrs...)
}

// cleanupRuntimeTagForLifecycle removes a controller runtime during lifecycle
// cleanup and, when the removed tag owned the shared core's default outbound,
// transfers default ownership to another managed node outbound. Xray clears the
// default when its owner is removed and does not select a replacement, so a
// remaining node would lose the only egress for traffic that falls back to the
// default. Custom outbounds are never promoted.
func (a nodeRuntimeStateApplyModule) cleanupRuntimeTagForLifecycle(snapshot *api.NodeSnapshot, tag string) error {
	// Capture ownership before cleanup: an already-empty default (for example a
	// transient window during a port update) must not be filled by closing an
	// unrelated node.
	ownedDefault := a.runtimeOwnsDefaultOutbound(tag)
	cleanupErr := a.cleanupRuntimeTagSnapshot(snapshot, tag)
	// Outbound removal can succeed even when another cleanup step fails. The
	// promotion is state-checked, so running it after any cleanup outcome keeps
	// remaining nodes reachable while the failed controller retains ownership
	// for a retry.
	var promoteErr error
	if ownedDefault {
		promoteErr = a.promoteManagedDefaultOutbound(tag)
	}
	return errors.Join(cleanupErr, promoteErr)
}

func (a nodeRuntimeStateApplyModule) runtimeOwnsDefaultOutbound(tag string) bool {
	c := a.controller
	if c == nil || c.obm == nil || tag == "" {
		return false
	}
	defaultHandler := c.obm.GetDefaultHandler()
	return defaultHandler != nil && defaultHandler.Tag() == tag
}

func (a nodeRuntimeStateApplyModule) promoteManagedDefaultOutbound(removedTag string) error {
	c := a.controller
	if c == nil || c.obm == nil || removedTag == "" {
		return nil
	}
	if c.obm.GetDefaultHandler() != nil {
		return nil
	}
	ctx := a.operationContext()
	for _, candidate := range managedDefaultCandidateTags(c.obm, removedTag) {
		handler := c.obm.GetHandler(candidate)
		// A registered outbound whose controller already removed its inbound is
		// shutting down or failed. Promoting it would resurrect a closed node
		// (lifecycle cleanup removes the inbound before the runtime).
		if handler == nil || !c.managedInboundLive(candidate) {
			continue
		}
		// outbound.Manager has no setter for the default handler. Removing and
		// re-adding a handler is the only public way to make an already
		// registered handler the default: AddHandler assigns the default only
		// while it is nil.
		if err := c.obm.RemoveHandler(ctx, candidate); err != nil {
			return fmt.Errorf("remove replacement outbound %s: %w", candidate, err)
		}
		if err := c.obm.AddHandler(ctx, handler); err != nil {
			if restoreErr := c.obm.AddHandler(ctx, handler); restoreErr != nil {
				return errors.Join(
					fmt.Errorf("promote outbound %s as default: %w", candidate, err),
					fmt.Errorf("restore outbound %s: %w", candidate, restoreErr),
				)
			}
			return fmt.Errorf("promote outbound %s as default: %w", candidate, err)
		}
		if !c.managedInboundLive(candidate) {
			// The candidate's controller finished closing between the liveness
			// check and the re-add. Remove it again rather than resurrect it.
			if err := c.obm.RemoveHandler(ctx, candidate); err != nil {
				return fmt.Errorf("remove outbound %s after its controller closed: %w", candidate, err)
			}
			continue
		}
		return nil
	}
	return nil
}

// managedInboundLive reports whether the controller that owns tag still has its
// inbound registered. Lifecycle cleanup removes the inbound before the outbound,
// so an absent inbound marks a closing or already closed node.
func (c *Controller) managedInboundLive(tag string) bool {
	if c == nil || c.ibm == nil || tag == "" {
		return false
	}
	handler, err := c.ibm.GetHandler(context.Background(), tag)
	return err == nil && handler != nil
}

// managedDefaultCandidateTags returns deterministic candidates for default
// ownership. Only wrappers owned by a controller qualify; handlers loaded from
// custom outbound configuration are excluded.
func managedDefaultCandidateTags(manager outbound.Manager, removedTag string) []string {
	var tags []string
	for _, handler := range manager.ListHandlers(context.Background()) {
		if handler == nil || handler.Tag() == "" || handler.Tag() == removedTag {
			continue
		}
		if _, ok := handler.(managedDataPathHandler); !ok {
			continue
		}
		tags = append(tags, handler.Tag())
	}
	sort.Strings(tags)
	return tags
}

func (a nodeRuntimeStateApplyModule) restoreRuntimeAfterFailedApplySnapshot(snapshot *api.NodeSnapshot, tag string, users *[]api.UserInfo, config *Config) error {
	if snapshot == nil || tag == "" {
		return nil
	}
	if err := a.hooks.runtime.addTagForSnapshot(snapshot, tag, config); err != nil {
		return err
	}
	if users == nil {
		return nil
	}
	if _, err := a.hooks.runtime.addUsersForSnapshot(users, snapshot, tag, config); err != nil {
		if cleanupErr := a.cleanupRuntimeTagSnapshot(snapshot, tag); cleanupErr != nil {
			return errors.Join(err, fmt.Errorf("cleanup restored runtime after user restore failure: %w", cleanupErr))
		}
		return err
	}
	return nil
}

func (a nodeRuntimeStateApplyModule) rollbackNodeCertificateApply(
	candidateSnapshot *api.NodeSnapshot,
	candidateTag string,
	appliedSnapshot *api.NodeSnapshot,
	appliedTag string,
	appliedUsers *[]api.UserInfo,
	appliedConfig *Config,
	appliedLimiterSnapshot *limiter.InboundLimiterStateSnapshot,
	appliedRuleTag string,
	appliedRules []api.DetectRule,
	restoreRules bool,
) error {
	var rollbackErrs []error
	if err := a.cleanupRuntimeTagSnapshot(candidateSnapshot, candidateTag); err != nil {
		rollbackErrs = append(rollbackErrs, fmt.Errorf("cleanup candidate runtime: %w", err))
	}
	if candidateTag != "" {
		if err := a.hooks.limiter.deleteInbound(candidateTag); err != nil {
			rollbackErrs = append(rollbackErrs, fmt.Errorf("cleanup candidate limiter: %w", err))
		}
	}
	if err := a.restoreRuntimeAfterFailedApplySnapshot(appliedSnapshot, appliedTag, appliedUsers, appliedConfig); err != nil {
		rollbackErrs = append(rollbackErrs, fmt.Errorf("restore last-known-good runtime: %w", err))
	}
	if appliedTag != "" {
		if err := a.hooks.limiter.restoreInbound(appliedTag, appliedLimiterSnapshot); err != nil {
			rollbackErrs = append(rollbackErrs, fmt.Errorf("restore last-known-good limiter: %w", err))
		}
	}
	if restoreRules {
		if candidateTag != "" {
			if err := a.hooks.updateRuleForApply(candidateTag, nil); err != nil {
				rollbackErrs = append(rollbackErrs, fmt.Errorf("clear candidate rules: %w", err))
			}
		}
		if appliedRuleTag != "" {
			if err := a.hooks.updateRuleForApply(appliedRuleTag, appliedRules); err != nil {
				rollbackErrs = append(rollbackErrs, fmt.Errorf("restore last-known-good rules: %w", err))
			} else {
				a.controller.setAppliedRuleState(appliedRuleTag, appliedRules)
			}
		}
	}
	return errors.Join(rollbackErrs...)
}

func (a nodeRuntimeStateApplyModule) replaceCertificateRuntime(
	snapshot *api.NodeSnapshot,
	tag string,
	users *[]api.UserInfo,
	appliedConfig *Config,
	candidateConfig *Config,
	renewal preparedCertificateRenewal,
) error {
	if err := a.cleanupRuntimeTagSnapshot(snapshot, tag); err != nil {
		rollbackErr := renewal.Rollback()
		restoreErr := a.restoreRuntimeAfterFailedApplySnapshot(snapshot, tag, users, appliedConfig)
		joined := []error{err, rollbackErr}
		if restoreErr != nil {
			joined = append(joined, fmt.Errorf("restore last-known-good certificate runtime: %w", restoreErr))
		}
		return errors.Join(joined...)
	}

	fail := func(primary error) error {
		cleanupErr := a.cleanupRuntimeTagSnapshot(snapshot, tag)
		rollbackErr := renewal.Rollback()
		restoreErr := a.restoreRuntimeAfterFailedApplySnapshot(snapshot, tag, users, appliedConfig)
		var joined []error
		joined = append(joined, primary)
		if cleanupErr != nil {
			joined = append(joined, fmt.Errorf("cleanup candidate certificate runtime: %w", cleanupErr))
		}
		if rollbackErr != nil {
			joined = append(joined, fmt.Errorf("rollback candidate certificate: %w", rollbackErr))
		}
		if restoreErr != nil {
			joined = append(joined, fmt.Errorf("restore last-known-good certificate runtime: %w", restoreErr))
		}
		return errors.Join(joined...)
	}

	if err := a.hooks.runtime.addTagForSnapshot(snapshot, tag, candidateConfig); err != nil {
		return fail(err)
	}
	if users != nil {
		if _, err := a.hooks.runtime.addUsersForSnapshot(users, snapshot, tag, candidateConfig); err != nil {
			return fail(err)
		}
	}
	if err := renewal.Commit(); err != nil {
		return fail(err)
	}
	return nil
}

func (a nodeRuntimeStateApplyModule) cleanupRuntimeTagViaController(nodeInfo *api.NodeInfo, tag string) error {
	if a.controller == nil {
		return nil
	}
	var cleanupErrs []error
	if err := ignoreNoClue(a.controller.removeInboundContext(a.operationContext(), tag)); err != nil {
		cleanupErrs = append(cleanupErrs, fmt.Errorf("remove inbound %s: %w", tag, err))
	}
	if err := ignoreNoClue(a.controller.removeOutboundContext(a.operationContext(), tag)); err != nil {
		cleanupErrs = append(cleanupErrs, fmt.Errorf("remove outbound %s: %w", tag, err))
	}
	return errors.Join(cleanupErrs...)
}

func (c *Controller) updateLimiterGlobalDevices(tag string, devices map[int][]string) error {
	if c == nil || c.dispatcher == nil || c.dispatcher.Limiter == nil {
		return nil
	}
	return c.dispatcher.Limiter.UpdateGlobalDevices(tag, devices)
}

func (c *Controller) clearLimiterGlobalDevices(tag string) error {
	if c == nil || c.dispatcher == nil || c.dispatcher.Limiter == nil {
		return nil
	}
	return c.dispatcher.Limiter.ClearGlobalDevices(tag)
}

func (c *Controller) applyGlobalDevices(tag string, apply globalDeviceApply) error {
	if apply.Clear {
		return c.clearLimiterGlobalDevices(tag)
	}
	return c.updateLimiterGlobalDevices(tag, apply.Devices)
}

func (c *Controller) snapshotInboundLimiter(tag string) (*limiter.InboundLimiterStateSnapshot, error) {
	if c == nil || c.dispatcher == nil || c.dispatcher.Limiter == nil {
		return nil, nil
	}
	return c.dispatcher.Limiter.SnapshotInboundLimiterState(tag)
}

func (c *Controller) restoreInboundLimiter(tag string, snapshot *limiter.InboundLimiterStateSnapshot) error {
	if c == nil || c.dispatcher == nil || c.dispatcher.Limiter == nil || snapshot == nil {
		return nil
	}
	return c.dispatcher.Limiter.RestoreInboundLimiterState(tag, snapshot)
}

func (c *Controller) resolveSyncApplyHooks(contexts ...context.Context) syncApplyHooks {
	ctx := context.Background()
	if len(contexts) > 0 && contexts[0] != nil {
		ctx = contexts[0]
	}
	hooks := c.syncApplyHooks
	if hooks.runtime.cleanupTag == nil && hooks.runtime.cleanupTagSnapshot == nil {
		hooks.runtime.cleanupTagSnapshot = func(_ *api.NodeSnapshot, tag string) error {
			return nodeRuntimeStateApplyModule{controller: c, ctx: ctx}.cleanupRuntimeTagViaController(nil, tag)
		}
	}
	if hooks.runtime.addTag == nil && hooks.runtime.addTagSnapshot == nil {
		hooks.runtime.addTagSnapshot = func(snapshot *api.NodeSnapshot, tag string, config *Config) error {
			return c.addNewTagWithSnapshotConfigContext(ctx, snapshot, tag, config)
		}
	}
	if hooks.runtime.addUsers == nil && hooks.runtime.addUsersSnapshot == nil {
		hooks.runtime.addUsersSnapshot = func(users *[]api.UserInfo, snapshot *api.NodeSnapshot, tag string, config *Config) (int, error) {
			return c.addNewUserWithSnapshotConfigContext(ctx, users, snapshot, tag, config)
		}
	}
	if hooks.runtime.removeUsers == nil {
		hooks.runtime.removeUsers = func(users []string, tag string) error {
			return c.removeUsersContext(ctx, users, tag)
		}
	}
	if hooks.limiter.addInbound == nil {
		hooks.limiter.addInbound = c.AddInboundLimiter
	}
	if hooks.limiter.deleteInbound == nil {
		hooks.limiter.deleteInbound = c.DeleteInboundLimiter
	}
	if hooks.limiter.replaceInbound == nil {
		hooks.limiter.replaceInbound = c.replaceInboundLimiterUsers
	}
	if hooks.limiter.applyInboundUserDiff == nil {
		hooks.limiter.applyInboundUserDiff = c.applyInboundLimiterUserDiff
	}
	if hooks.limiter.snapshotInbound == nil {
		hooks.limiter.snapshotInbound = c.snapshotInboundLimiter
	}
	if hooks.limiter.restoreInbound == nil {
		hooks.limiter.restoreInbound = c.restoreInboundLimiter
	}
	if hooks.limiter.applyGlobalDevices == nil {
		hooks.limiter.applyGlobalDevices = c.applyGlobalDevices
	}
	if hooks.updateRule == nil {
		hooks.updateRule = c.UpdateRule
	}
	if hooks.retireRuleTag == nil {
		hooks.retireRuleTag = c.retireRuleTag
	}
	return hooks
}

func detectRuleListsEqual(current, next []api.DetectRule) bool {
	if len(current) != len(next) {
		return false
	}
	for i := range current {
		if current[i].ID != next[i].ID {
			return false
		}
		currentPattern := ""
		nextPattern := ""
		if current[i].Pattern != nil {
			currentPattern = current[i].Pattern.String()
		}
		if next[i].Pattern != nil {
			nextPattern = next[i].Pattern.String()
		}
		if currentPattern != nextPattern {
			return false
		}
	}
	return true
}

func clonePanelCertConfig(certConfig *api.XrayRCertConfig) *api.XrayRCertConfig {
	if certConfig == nil {
		return nil
	}
	return &api.XrayRCertConfig{
		CertMode:    certConfig.CertMode,
		CertDomain:  certConfig.CertDomain,
		CertFile:    certConfig.CertFile,
		KeyFile:     certConfig.KeyFile,
		CertContent: certConfig.CertContent,
		KeyContent:  certConfig.KeyContent,
		Provider:    certConfig.Provider,
		Email:       certConfig.Email,
		DNSEnv:      cloneStringMap(certConfig.DNSEnv),
	}
}
