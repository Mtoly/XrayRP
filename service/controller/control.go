package controller

import (
	"context"
	"fmt"

	log "github.com/sirupsen/logrus"
	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/inbound"
	"github.com/xtls/xray-core/features/outbound"
	"github.com/xtls/xray-core/features/policy"
	"github.com/xtls/xray-core/features/stats"
	"github.com/xtls/xray-core/proxy"
	"github.com/xtls/xray-core/transport"

	"github.com/Mtoly/XrayRP/api"
	"github.com/Mtoly/XrayRP/common/limiter"
)

func (c *Controller) removeInboundContext(ctx context.Context, tag string) error {
	err := c.ibm.RemoveHandler(ctx, tag)
	return err
}

// dataPathWrapper wraps outbound.Handler to enforce device limit, user/node speed limit,
// audit rules and ensure userland path is used for stats.
type dataPathWrapper struct {
	outbound.Handler
	pm          policy.Manager
	sm          stats.Manager
	limiter     *limiter.Limiter
	routePolicy routingPolicyValue
	logger      *log.Entry
	// ruleMgr provides audit detection
	ruleMgr interface {
		Detect(tag string, destination string, email string, srcIP string) bool
		DetectUID(tag string, destination string, uid int, srcIP string) bool
	}
	// tag identifies this node/inbound tag for limiter and rules
	tag string
	// activeLinks closes the forwarding links of users removed by a committed sync
	activeLinks *activeLinks
	// obm allows us to look up the correct outbound handler by tag, so we can
	// enforce "same node in, same node out" routing without touching xray-core
	// dispatcher internals.
	obm outbound.Manager
}

// Tag returns the outbound tag. This MUST match the inbound tag to ensure
// correct routing (same NodeID in, same NodeID out).
func (w *dataPathWrapper) Tag() string {
	return w.tag
}

func (w *dataPathWrapper) isManagedDataPathWrapper() {}

func (w *dataPathWrapper) selectDispatch(ctx context.Context) runtimeDispatchDecision {
	return runtimeRoutingSelector{
		baseTag:        w.tag,
		baseHandler:    w.Handler,
		currentWrapper: w,
		routePolicy:    w.routePolicy,
		obm:            w.obm,
	}.selectDispatch(ctx)
}

func (w *dataPathWrapper) selectDispatchHandler(ctx context.Context) (outbound.Handler, error) {
	decision := w.selectDispatch(ctx)
	if decision.rejectReason != "" {
		return nil, fmt.Errorf("%s", decision.rejectReason)
	}
	if decision.handler == nil {
		return nil, fmt.Errorf("outbound policy selection returned no handler")
	}
	return decision.handler, nil
}

func (w *dataPathWrapper) Dispatch(ctx context.Context, link *transport.Link) {
	// Force userland path to keep stats/limit in effect
	if sess := session.InboundFromContext(ctx); sess != nil {
		sess.CanSpliceCopy = 3
	}

	decision := w.selectDispatch(ctx)
	if decision.rejectReason != "" || decision.handler == nil {
		if w.logger != nil {
			w.logger.WithField("reason", decision.rejectReason).Warn("Outbound dispatch rejected")
		}
		common.Close(link.Writer)
		common.Interrupt(link.Reader)
		return
	}
	if decision.managedHandoff {
		decision.handler.Dispatch(ctx, link)
		return
	}

	if sess := session.InboundFromContext(ctx); sess != nil && sess.User != nil {
		email := sess.User.Email
		if email != "" {
			if sess.Source.Address == nil || !sess.Source.Address.Family().IsIP() {
				if w.logger != nil {
					w.logger.Warn("Device admission rejected non-IP source address")
				}
				common.Close(link.Writer)
				common.Interrupt(link.Reader)
				return
			}
			if !w.activeLinks.track(w.tag, email, link, sess.Conn) {
				if w.logger != nil {
					w.logger.WithField("user_tag", email).Info("Rejected forwarding for a user removed by the applied list")
				}
				common.Close(link.Writer)
				common.Interrupt(link.Reader)
				return
			}
			defer w.activeLinks.untrack(w.tag, email, link)

			srcIP := sess.Source.Address.IP().String()
			nodeTag := w.tag

			// Rule check (single pass - dispatcher no longer duplicates this).
			if w.ruleMgr != nil {
				var destStr string
				if outs := session.OutboundsFromContext(ctx); len(outs) > 0 {
					destStr = outs[len(outs)-1].Target.String()
				}
				if destStr != "" {
					rejected := false
					if uid, valid := auditUIDFromUserTag(nodeTag, email); valid {
						rejected = w.ruleMgr.DetectUID(nodeTag, destStr, uid, srcIP)
					} else {
						rejected = w.ruleMgr.Detect(nodeTag, destStr, email, srcIP)
					}
					if rejected {
						common.Close(link.Writer)
						common.Interrupt(link.Reader)
						return
					}
				}
			}

			// Device limit and rate limit are owned by the active node wrapper.
			if w.limiter != nil {
				reader, writer, reject := w.limiter.AdmitContext(ctx, nodeTag, email, srcIP, link.Reader, link.Writer)
				if reject {
					common.Close(link.Writer)
					common.Interrupt(link.Reader)
					return
				}
				link.Reader = reader
				link.Writer = writer
			}
		}
	}

	decision.handler.Dispatch(ctx, link)
}

func (c *Controller) removeOutboundContext(ctx context.Context, tag string) error {
	err := c.obm.RemoveHandler(ctx, tag)
	c.activeLinks.clear(tag)
	return err
}

func (c *Controller) addInboundContext(ctx context.Context, config *core.InboundHandlerConfig) error {
	rawHandler, err := core.CreateObject(c.server, config)
	if err != nil {
		return err
	}
	handler, ok := rawHandler.(inbound.Handler)
	if !ok {
		return fmt.Errorf("not an InboundHandler: %s", err)
	}
	if err := c.ibm.AddHandler(ctx, handler); err != nil {
		return err
	}
	return nil
}

func (c *Controller) addOutboundContext(ctx context.Context, config *core.OutboundHandlerConfig, tag string, routePolicy routingPolicyValue) error {
	rawHandler, err := core.CreateObject(c.server, config)
	if err != nil {
		return err
	}
	handler, ok := rawHandler.(outbound.Handler)
	if !ok {
		return fmt.Errorf("not an InboundHandler: %s", err)
	}
	wrapper := &dataPathWrapper{
		Handler:     handler,
		pm:          c.pm,
		sm:          c.stm,
		limiter:     c.dispatcher.Limiter,
		ruleMgr:     c.dispatcher.RuleManager,
		tag:         tag,
		activeLinks: c.activeLinks,
		obm:         c.obm,
		routePolicy: routePolicy.clone(),
		logger:      c.logger.WithField("outbound_tag", tag),
	}
	log.Infof("Adding outbound handler: configTag=%s handlerTag=%s wrapperTag=%s controllerTag=%s", config.Tag, handler.Tag(), wrapper.Tag(), tag)
	if err := c.obm.AddHandler(ctx, wrapper); err != nil {
		return err
	}
	return nil
}

func (c *Controller) addUsersContext(ctx context.Context, users []*protocol.User, tag string) (int, error) {
	handler, err := c.ibm.GetHandler(ctx, tag)
	if err != nil {
		return 0, fmt.Errorf("no such inbound tag: %s", err)
	}
	inboundInstance, ok := handler.(proxy.GetInbound)
	if !ok {
		return 0, fmt.Errorf("handler %s has not implemented proxy.GetInbound", tag)
	}

	userManager, ok := inboundInstance.GetInbound().(proxy.UserManager)
	if !ok {
		return 0, fmt.Errorf("handler %s has not implemented proxy.UserManager", tag)
	}
	for index, item := range users {
		mUser, err := item.ToMemoryUser()
		if err != nil {
			return index, err
		}
		err = userManager.AddUser(ctx, mUser)
		if err != nil {
			return index, err
		}
		// Pre-register per-user traffic counters so core can increment them (downlink/uplink)
		uName := "user>>>" + mUser.Email + ">>>traffic>>>uplink"
		dName := "user>>>" + mUser.Email + ">>>traffic>>>downlink"
		if _, _ = c.stm.GetOrRegisterCounter(uName); true {
			// no-op
		}
		if _, _ = c.stm.GetOrRegisterCounter(dName); true {
			// no-op
		}
	}
	return len(users), nil
}

func (c *Controller) removeUsersContext(ctx context.Context, users []string, tag string) error {
	handler, err := c.ibm.GetHandler(ctx, tag)
	if err != nil {
		return fmt.Errorf("no such inbound tag: %s", err)
	}
	inboundInstance, ok := handler.(proxy.GetInbound)
	if !ok {
		return fmt.Errorf("handler %s is not implement proxy.GetInbound", tag)
	}

	userManager, ok := inboundInstance.GetInbound().(proxy.UserManager)
	if !ok {
		return fmt.Errorf("handler %s is not implement proxy.UserManager", err)
	}
	for _, email := range users {
		err = userManager.RemoveUser(ctx, email)
		if err != nil {
			return err
		}
	}
	return nil
}

func (c *Controller) getTraffic(email string) (up int64, down int64, upCounter stats.Counter, downCounter stats.Counter) {
	// Use pre-known prefixes/suffixes to reduce string allocation.
	// The stats manager lookups are the expensive part — avoid calling Value() twice.
	const prefix = "user>>>"
	const upSuffix = ">>>traffic>>>uplink"
	const downSuffix = ">>>traffic>>>downlink"
	upCounter = c.stm.GetCounter(prefix + email + upSuffix)
	downCounter = c.stm.GetCounter(prefix + email + downSuffix)
	if upCounter != nil {
		if up = upCounter.Value(); up == 0 {
			upCounter = nil
		}
	}
	if downCounter != nil {
		if down = downCounter.Value(); down == 0 {
			downCounter = nil
		}
	}
	return
}

type reportedCounter struct {
	counter stats.Counter
	value   int64
}

// subtractReportedTraffic removes only the reported amount. Traffic added while
// the report request was in flight stays in the counter for the next report.
func subtractReportedTraffic(counters []reportedCounter) {
	for _, reported := range counters {
		reported.counter.Add(-reported.value)
	}
}

func (c *Controller) AddInboundLimiter(tag string, nodeSpeedLimit uint64, userList *[]api.UserInfo, globalDeviceLimitConfig *limiter.GlobalDeviceLimitConfig) error {
	globalDeviceLimitConfig = cloneGlobalDeviceLimitConfig(globalDeviceLimitConfig)
	if globalDeviceLimitConfig != nil {
		globalDeviceLimitConfig.PanelType = c.panelType
		globalDeviceLimitConfig.APIHost = c.apiClient.Describe().APIHost
		globalDeviceLimitConfig.RuntimeOwner = fmt.Sprintf("controller:%p", c)
	}
	err := c.dispatcher.Limiter.AddInboundLimiter(tag, nodeSpeedLimit, c.runtimeLimiterUsers(tag, userList), globalDeviceLimitConfig)
	return err
}

func (c *Controller) UpdateInboundLimiter(tag string, updatedUserList *[]api.UserInfo) error {
	err := c.dispatcher.Limiter.UpdateInboundLimiter(tag, c.runtimeLimiterUsers(tag, updatedUserList))
	return err
}

func (c *Controller) replaceInboundLimiterUsers(tag string, userList *[]api.UserInfo) error {
	err := c.dispatcher.Limiter.ReplaceInboundUsers(tag, c.runtimeLimiterUsers(tag, userList))
	return err
}

func (c *Controller) applyInboundLimiterUserDiff(tag string, added, updated, deleted []api.UserInfo) error {
	return c.dispatcher.Limiter.ApplyInboundUserDiff(tag,
		*c.runtimeLimiterUsers(tag, &added),
		*c.runtimeLimiterUsers(tag, &updated),
		*c.runtimeLimiterUsers(tag, &deleted))
}

// runtimeLimiterUsers returns an owned view whose keys match the opaque user
// tags installed in Xray. Panel emails can contain UUIDs, passwords, or other
// credentials and must never become runtime identifiers or loggable stats keys.
func (c *Controller) runtimeLimiterUsers(tag string, users *[]api.UserInfo) *[]api.UserInfo {
	if users == nil {
		return nil
	}
	result := cloneSlice(*users)
	for index := range result {
		result[index].Email = c.buildUserTagFrom(result[index], tag)
	}
	return &result
}

func (c *Controller) DeleteInboundLimiter(tag string) error {
	err := c.dispatcher.Limiter.DeleteInboundLimiter(tag)
	return err
}

func (c *Controller) GetOnlineDevice(tag string) (*[]api.OnlineUser, error) {
	return c.dispatcher.Limiter.GetOnlineDevice(tag)
}

func (c *Controller) SyncAliveList(tag string, aliveList map[int][]string) error {
	err := c.dispatcher.Limiter.SyncAliveList(tag, aliveList)
	return err
}

func (c *Controller) SyncAliveSnapshot(tag string, snapshot *api.AliveSnapshot, reportedIPs map[int][]string) error {
	return c.dispatcher.Limiter.SyncAliveSnapshot(tag, snapshot, reportedIPs)
}

func (c *Controller) UpdateRule(tag string, newRuleList []api.DetectRule) error {
	err := c.dispatcher.RuleManager.UpdateRule(tag, newRuleList)
	return err
}

func (c *Controller) GetDetectResult(tag string) (*[]api.DetectResult, error) {
	return c.dispatcher.RuleManager.GetDetectResult(tag)
}

func (c *Controller) retireRuleTag(oldTag, replacementTag string) {
	c.dispatcher.RuleManager.RetireTag(oldTag, replacementTag)
}
