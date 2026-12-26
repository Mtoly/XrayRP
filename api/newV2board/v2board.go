package newV2board

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	log "github.com/sirupsen/logrus"

	"github.com/go-resty/resty/v2"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/infra/conf"

	"github.com/Mtoly/XrayRP/api"
	"github.com/Mtoly/XrayRP/api/internal/panelhttp"
	"github.com/Mtoly/XrayRP/api/internal/panelrules"
)

// APIClient create an api client to the panel.
type APIClient struct {
	client                  *resty.Client
	httpPolicy              panelhttp.Policy
	timeout                 time.Duration
	APIHost                 string
	NodeID                  int
	MachineID               int
	Key                     string
	NodeType                string
	EnableVless             bool
	VlessFlow               string
	SpeedLimit              float64
	DeviceLimit             int
	LocalRuleList           []api.DetectRule
	resp                    atomic.Value
	eTags                   panelhttp.ETagState
	xboardReportUnsupported atomic.Bool
}

// New create an api instance
func New(apiConfig *api.Config) *APIClient {
	timeout := time.Duration(apiConfig.Timeout) * time.Second
	client, httpPolicy := panelhttp.NewClient(panelhttp.ClientConfig{
		BaseURL:        apiConfig.APIHost,
		TimeoutSeconds: apiConfig.Timeout,
		Credentials:    []string{apiConfig.Key},
	})

	nodeType := panelNodeType(apiConfig.NodeType, apiConfig.EnableVless)
	// Create Key for each requests
	queryParams := map[string]string{
		"node_id": strconv.Itoa(apiConfig.NodeID),
		"token":   apiConfig.Key,
	}
	if apiConfig.MachineID > 0 {
		queryParams["machine_id"] = strconv.Itoa(apiConfig.MachineID)
	} else {
		queryParams["node_type"] = nodeType
	}
	client.SetQueryParams(queryParams)
	// Read local rule list
	localRuleList, diagnostics := panelrules.Load(apiConfig.RuleListPath)
	for _, diagnostic := range diagnostics {
		log.Print(diagnostic)
	}
	apiClient := &APIClient{
		client:        client,
		httpPolicy:    httpPolicy,
		timeout:       timeout,
		NodeID:        apiConfig.NodeID,
		MachineID:     apiConfig.MachineID,
		Key:           apiConfig.Key,
		APIHost:       apiConfig.APIHost,
		NodeType:      apiConfig.NodeType,
		EnableVless:   apiConfig.EnableVless,
		VlessFlow:     apiConfig.VlessFlow,
		SpeedLimit:    apiConfig.SpeedLimit,
		DeviceLimit:   apiConfig.DeviceLimit,
		LocalRuleList: localRuleList,
	}
	return apiClient
}

func panelNodeType(nodeType string, enableVless bool) string {
	if nodeType == "V2ray" && enableVless {
		return "vless"
	}
	return strings.ToLower(nodeType)
}

func (c *APIClient) wsConfig() *api.WSConfig {
	if c == nil {
		return nil
	}

	return &api.WSConfig{
		APIHost:   c.APIHost,
		NodeID:    c.NodeID,
		MachineID: c.MachineID,
		Key:       c.Key,
		NodeType:  panelNodeType(c.NodeType, c.EnableVless),
	}
}

// Describe return a description of the client
func (c *APIClient) Describe() api.ClientInfo {
	return api.ClientInfo{APIHost: c.APIHost, NodeID: c.NodeID, Key: "", NodeType: c.NodeType}
}

// GetXrayRCertConfig returns the optional certificate config if present in the UniProxy payload.
func (c *APIClient) GetXrayRCertConfig() (*api.XrayRCertConfig, error) {
	return c.GetXrayRCertConfigContext(context.Background())
}

func (c *APIClient) GetXrayRCertConfigContext(ctx context.Context) (*api.XrayRCertConfig, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if snapshot, ok := c.cachedUniProxySnapshot(); ok {
		if cert := certConfigFromUniProxySnapshot(snapshot); cert != nil {
			return cert, nil
		}
	}

	snapshot, err := c.fetchUniProxySnapshotContext(ctx, false)
	if err != nil {
		return nil, err
	}
	return certConfigFromUniProxySnapshot(snapshot), ctx.Err()
}

// Debug set the client debug for client
func (c *APIClient) Debug() {
	c.client.SetDebug(true)
}

func (c *APIClient) assembleURL(path string) string {
	return c.APIHost + path
}

// GetNodeInfo will pull NodeInfo Config from panel
func (c *APIClient) GetNodeInfo() (nodeInfo *api.NodeInfo, err error) {
	return c.GetNodeInfoContext(context.Background())
}

func (c *APIClient) GetNodeInfoContext(ctx context.Context) (nodeInfo *api.NodeInfo, err error) {
	server, err := c.fetchUniProxySnapshotContext(ctx, true)
	if err != nil {
		return nil, err
	}

	if server.ServerPort == 0 {
		return nil, fmt.Errorf("server port must > 0")
	}

	nodeInfo, err = c.nodeInfoFromUniProxySnapshot(server)
	if err != nil {
		return nil, fmt.Errorf("parse node info failed: %v", err)
	}

	return nodeInfo, nil
}

func (c *APIClient) userPath() string {
	if c != nil && c.MachineID > 0 {
		return "/api/v2/server/user"
	}
	return "/api/v1/server/UniProxy/user"
}

// GetUserList will pull user form panel
func (c *APIClient) GetUserList() (UserList *[]api.UserInfo, err error) {
	return c.GetUserListContext(context.Background())
}

func (c *APIClient) GetUserListContext(ctx context.Context) (UserList *[]api.UserInfo, err error) {
	userList, commit, err := c.getUserListContext(ctx)
	if err != nil {
		return nil, err
	}
	if commit != nil {
		commit()
	}
	return userList, nil
}

// GetUserListContextWithCommit returns the fetched list together with a
// callback that publishes the matching users ETag. The callback is valid for
// this response only; callers that do not apply the list simply do not call it.
func (c *APIClient) GetUserListContextWithCommit(ctx context.Context) (*[]api.UserInfo, func(), error) {
	return c.getUserListContext(ctx)
}

func (c *APIClient) getUserListContext(ctx context.Context) (*[]api.UserInfo, func(), error) {
	var users []*user
	path := c.userPath()

	nodeType := strings.ToLower(strings.TrimSpace(c.NodeType))
	switch nodeType {
	case "v2ray", "vmess", "vless", "trojan", "shadowsocks", "hysteria2", "hysteria", "tuic", "anytls", "socks", "http":
		break
	default:
		return nil, nil, fmt.Errorf("unsupported node type: %s", c.NodeType)
	}

	res, err := c.client.R().
		SetContext(ctx).
		SetHeader("If-None-Match", c.eTags.Get("users")).
		ForceContentType("application/json").
		Get(path)
	if err := c.httpPolicy.CheckResponse(res, path, err); err != nil {
		return nil, nil, err
	}

	// Etag identifier for a specific version of a resource. StatusCode = 304 means no changed
	if res.StatusCode() == 304 {
		return nil, nil, api.ErrUserNotModified
	}
	candidateETag := res.Header().Get("Etag")

	usersResp, err := c.parseResponse(res, path, err)
	if err != nil {
		return nil, nil, err
	}
	usersJSON, ok, err := usersResp.field("users")
	if err != nil {
		return nil, nil, fmt.Errorf("decode user list failed: %w", err)
	}
	if !ok {
		usersJSON = json.RawMessage("null")
	}
	if err := json.Unmarshal(usersJSON, &users); err != nil {
		return nil, nil, fmt.Errorf("decode user list failed: %w", err)
	}
	if users == nil {
		return nil, nil, fmt.Errorf("users is null")
	}
	if len(users) == 0 && res.StatusCode() != http.StatusOK {
		return nil, nil, fmt.Errorf("users is empty for status %d", res.StatusCode())
	}

	userList := make([]api.UserInfo, len(users))
	for i := 0; i < len(users); i++ {
		if users[i] == nil {
			return nil, nil, fmt.Errorf("decode user list failed: user at index %d is null", i)
		}
		u := api.UserInfo{
			UID:  users[i].Id,
			UUID: users[i].Uuid,
		}

		// Support 1.7.1 speed limit
		if c.SpeedLimit > 0 {
			u.SpeedLimit = uint64(c.SpeedLimit * 1000000 / 8)
		} else {
			u.SpeedLimit = uint64(users[i].SpeedLimit * 1000000 / 8)
		}

		if users[i].DeviceLimit > 0 {
			u.DeviceLimit = users[i].DeviceLimit
		} else {
			u.DeviceLimit = c.DeviceLimit
		}
		u.Email = u.UUID + "@v2board.user"
		if nodeType == "shadowsocks" {
			u.Passwd = u.UUID
		}
		userList[i] = u
	}

	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	return &userList, func() {
		if candidateETag == "" {
			c.eTags.Remove("users")
			return
		}
		c.eTags.Publish("users", candidateETag)
	}, nil
}

func (c *APIClient) aliveListPath() string {
	if c != nil && c.MachineID > 0 {
		return "/api/v2/server/alivelist"
	}
	return "/api/v1/server/UniProxy/alivelist"
}

// GetAliveList implements the API interface
func (c *APIClient) GetAliveList() (aliveList map[int][]string, err error) {
	return c.GetAliveListContext(context.Background())
}

func (c *APIClient) GetAliveListContext(ctx context.Context) (aliveList map[int][]string, err error) {
	snapshot, err := c.GetAliveSnapshotContext(ctx)
	if err != nil || snapshot == nil {
		return nil, err
	}
	// IP-only callers require a complete snapshot, never a partial projection
	// that would treat count-only users as offline.
	if len(snapshot.Counts) > 0 {
		return nil, nil
	}
	return snapshot.IPs, nil
}

func (c *APIClient) GetAliveSnapshot() (*api.AliveSnapshot, error) {
	return c.GetAliveSnapshotContext(context.Background())
}

func (c *APIClient) GetAliveSnapshotContext(ctx context.Context) (*api.AliveSnapshot, error) {
	path := c.aliveListPath()

	res, err := c.client.R().
		SetContext(ctx).
		ForceContentType("application/json").
		Get(path)

	aliveResp, err := c.parseResponse(res, path, err)
	if err != nil {
		return nil, err
	}

	alive, ok, err := aliveResp.field("alive")
	if err != nil {
		return nil, fmt.Errorf("parse alive list from %s: %w", c.assembleURL(path), err)
	}
	if !ok {
		return nil, nil
	}
	var aliveMap map[string]json.RawMessage
	if trimmed := strings.TrimSpace(string(alive)); len(trimmed) == 0 || trimmed[0] != '{' {
		return nil, fmt.Errorf("parse alive list from %s: alive must be an object", c.assembleURL(path))
	}
	if err := json.Unmarshal(alive, &aliveMap); err != nil {
		return nil, fmt.Errorf("parse alive list from %s: alive must be an object", c.assembleURL(path))
	}

	aliveData := &api.AliveSnapshot{IPs: make(map[int][]string)}
	for uidStr, ips := range aliveMap {
		uidInt, err := strconv.Atoi(uidStr)
		if err != nil || uidInt <= 0 {
			return nil, fmt.Errorf("parse alive list from %s: invalid uid %q", c.assembleURL(path), uidStr)
		}
		trimmed := strings.TrimSpace(string(ips))
		if len(trimmed) > 0 && trimmed[0] >= '0' && trimmed[0] <= '9' {
			var count int
			if err := json.Unmarshal(ips, &count); err != nil {
				return nil, fmt.Errorf("parse alive list from %s: uid %d count must be a non-negative integer", c.assembleURL(path), uidInt)
			}
			if aliveData.Counts == nil {
				aliveData.Counts = make(map[int]int)
			}
			aliveData.Counts[uidInt] = count
			continue
		}
		var ipList []json.RawMessage
		if len(trimmed) == 0 || trimmed[0] != '[' {
			return nil, fmt.Errorf("parse alive list from %s: uid %d IPs must be an array", c.assembleURL(path), uidInt)
		}
		if err := json.Unmarshal(ips, &ipList); err != nil {
			return nil, fmt.Errorf("parse alive list from %s: uid %d IPs must be an array", c.assembleURL(path), uidInt)
		}
		strIPs := make([]string, 0, len(ipList))
		for index, ip := range ipList {
			var ipStr string
			if err := json.Unmarshal(ip, &ipStr); err != nil {
				return nil, fmt.Errorf("parse alive list from %s: uid %d IP %d must be a string", c.assembleURL(path), uidInt, index)
			}
			if host, _, found := strings.Cut(ipStr, "_"); found {
				ipStr = host
			}
			strIPs = append(strIPs, ipStr)
		}
		aliveData.IPs[uidInt] = strIPs
	}

	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return aliveData, nil
}

// GetNodeRule implements the API interface
func (c *APIClient) GetNodeRule() (*[]api.DetectRule, error) {
	return c.GetNodeRuleContext(context.Background())
}

func (c *APIClient) GetNodeRuleContext(ctx context.Context) (*[]api.DetectRule, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	snapshot, ok := c.cachedUniProxySnapshot()
	if !ok {
		return nil, fmt.Errorf("UniProxy snapshot unavailable before GetNodeRule")
	}
	return rulesFromUniProxySnapshot(snapshot, c.LocalRuleList)
}

// ReportIllegal implements the API interface
func (c *APIClient) ReportIllegal(detectResultList *[]api.DetectResult) error {
	return c.ReportIllegalContext(context.Background(), detectResultList)
}

func (c *APIClient) ReportIllegalContext(ctx context.Context, detectResultList *[]api.DetectResult) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return api.ErrUnsupportedPanelFeature
}

// parseTrojanNodeSnapshotResponse parse the response for the given nodeInfo format
func (c *APIClient) parseTrojanNodeSnapshotResponse(s *serverConfig) (*api.NodeSnapshot, error) {
	var (
		host        string
		header      json.RawMessage
		serviceName string
	)

	transportProtocol := "tcp"
	if s.Network != "" {
		transportProtocol = s.Network
	}

	switch s.Network {
	case "ws":
		if s.NetworkSettings.Headers != nil {
			extractedHost, err := transportHeaderHost(s.NetworkSettings.Headers)
			if err != nil {
				return nil, err
			}
			host = extractedHost
		}
	case "tcp", "":
		if s.NetworkSettings.Header != nil {
			if httpHeader, err := s.NetworkSettings.Header.MarshalJSON(); err != nil {
				return nil, err
			} else {
				header = httpHeader
			}
		}
	case "grpc":
		serviceName = s.NetworkSettings.ServiceName
	case "httpupgrade":
		if s.NetworkSettings.Headers != nil {
			extractedHost, err := transportHeaderHost(s.NetworkSettings.Headers)
			if err != nil {
				return nil, err
			}
			host = extractedHost
		}
		if s.NetworkSettings.Host != "" {
			host = s.NetworkSettings.Host
		}
	case "xhttp", "splithttp":
		if s.NetworkSettings.Host != "" {
			host = s.NetworkSettings.Host
		}
	}

	if host == "" {
		host = s.Host
	}

	// Create GeneralNodeInfo
	nodeInfo := &api.NodeSnapshot{
		NodeType:          c.NodeType,
		NodeID:            c.NodeID,
		Port:              uint32(s.ServerPort),
		TransportProtocol: transportProtocol,
		EnableTLS:         true,
		Host:              host,
		ServiceName:       serviceName,
		Path:              s.NetworkSettings.Path,
		Header:            header,
	}

	// XHTTP bypass CDN fields for Trojan (same as V2ray/VLESS)
	if transportProtocol == "xhttp" || transportProtocol == "splithttp" {
		nodeInfo.XHTTPMode = s.NetworkSettings.Mode
		nodeInfo.XHTTPExtra = s.NetworkSettings.Extra
		nodeInfo.XPaddingBytes = s.NetworkSettings.XPaddingBytes
		nodeInfo.XPaddingObfsMode = s.NetworkSettings.XPaddingObfsMode
		nodeInfo.XPaddingKey = s.NetworkSettings.XPaddingKey
		nodeInfo.XPaddingHeader = s.NetworkSettings.XPaddingHeader
		nodeInfo.XPaddingPlacement = s.NetworkSettings.XPaddingPlacement
		nodeInfo.XPaddingMethod = s.NetworkSettings.XPaddingMethod
		nodeInfo.UplinkHTTPMethod = s.NetworkSettings.UplinkHTTPMethod
		nodeInfo.SessionPlacement = s.NetworkSettings.SessionPlacement
		nodeInfo.SessionKey = s.NetworkSettings.SessionKey
		nodeInfo.SeqPlacement = s.NetworkSettings.SeqPlacement
		nodeInfo.SeqKey = s.NetworkSettings.SeqKey
		nodeInfo.UplinkDataPlacement = s.NetworkSettings.UplinkDataPlacement
		nodeInfo.UplinkDataKey = s.NetworkSettings.UplinkDataKey
		nodeInfo.UplinkChunkSize = s.NetworkSettings.UplinkChunkSize
		nodeInfo.NoGRPCHeader = s.NetworkSettings.NoGRPCHeader
		nodeInfo.NoSSEHeader = s.NetworkSettings.NoSSEHeader
	}

	return nodeInfo, nil
}

// parseSSNodeResponse parse the response for the given nodeInfo format
func (c *APIClient) parseSSNodeSnapshotResponse(s *serverConfig) (*api.NodeSnapshot, error) {
	var header json.RawMessage
	var (
		nodeType          = c.NodeType
		transportProtocol = "tcp"
		enableTLS         bool
		path              string
		host              string
		serviceName       string
		port              = uint32(s.ServerPort)
	)

	plugin := strings.ToLower(strings.TrimSpace(s.Plugin))
	if plugin != "" && plugin != "none" {
		switch plugin {
		case "v2ray-plugin", "xray-plugin":
			nodeType = "Shadowsocks-Plugin"
			transportProtocol, enableTLS, host, path, serviceName = parseSSPluginOpts(plugin, s.PluginOpts)
			if port <= 1 {
				return nil, fmt.Errorf("Shadowsocks-Plugin listen port must bigger than 1")
			}
			port--
		case "obfs-local", "simple-obfs":
			mode, obfsHost, obfsPath := parseSimpleObfsOpts(s.PluginOpts)
			if mode == "" || mode == "http" {
				path = obfsPath
				if path == "" {
					path = "/"
				}
				var err error
				header, err = marshalHTTPObfsHeader(path)
				if err != nil {
					return nil, err
				}
				host = obfsHost
			} else if mode == "tls" {
				return nil, fmt.Errorf("simple-obfs tls mode is not supported")
			} else {
				return nil, fmt.Errorf("unsupported simple-obfs mode: %s", mode)
			}
		default:
			return nil, fmt.Errorf("unsupported shadowsocks plugin: %s", plugin)
		}
	}

	if s.Obfs == "http" {
		path = "/"
		if p := s.ObfsSettings.Path; p != "" {
			if strings.HasPrefix(p, "/") {
				path = p
			} else {
				path += p
			}
		}
		var err error
		header, err = marshalHTTPObfsHeader(path)
		if err != nil {
			return nil, err
		}
		if host == "" {
			host = s.ObfsSettings.Host
		}
	}
	// Create GeneralNodeInfo
	nodeInfo := &api.NodeSnapshot{
		NodeType:          nodeType,
		NodeID:            c.NodeID,
		Port:              port,
		TransportProtocol: transportProtocol,
		CypherMethod:      s.Cipher,
		ServerKey:         s.ServerKey, // shadowsocks2022 share key
		EnableTLS:         enableTLS,
		Path:              path,
		Host:              host,
		ServiceName:       serviceName,
		Header:            header,
	}
	return nodeInfo, nil
}

// parseV2rayNodeResponse parse the response for the given nodeInfo format
func (c *APIClient) parseV2rayNodeSnapshotResponse(s *serverConfig) (*api.NodeSnapshot, error) {
	var (
		host          string
		header        json.RawMessage
		enableTLS     bool
		enableREALITY bool
		dest          string
		xVer          uint64
	)

	if s.VlessTlsSettings.Dest != "" {
		dest = s.VlessTlsSettings.Dest
	} else {
		dest = s.VlessTlsSettings.Sni
	}
	if s.VlessTlsSettings.XVer != 0 {
		xVer = s.VlessTlsSettings.XVer
	} else {
		xVer = 0
	}

	realityConfig := api.REALITYConfig{
		Dest:             dest + ":" + s.VlessTlsSettings.ServerPort,
		ProxyProtocolVer: xVer,
		ServerNames:      []string{s.VlessTlsSettings.Sni},
		PrivateKey:       s.VlessTlsSettings.PrivateKey,
		ShortIds:         []string{s.VlessTlsSettings.ShortId},
	}

	// For backward compatibility with old V2board which used network_settings (snake_case)
	// for VLESS, copy VlessNetworkSettings fields into NetworkSettings only if populated.
	// Xboard and newer panels always use networkSettings (camelCase) for all protocols.
	if c.EnableVless {
		if s.VlessNetworkSettings.Path != "" || s.VlessNetworkSettings.Host != "" ||
			s.VlessNetworkSettings.ServiceName != "" || s.VlessNetworkSettings.Headers != nil ||
			s.VlessNetworkSettings.Header != nil {
			s.NetworkSettings.Path = s.VlessNetworkSettings.Path
			s.NetworkSettings.Host = s.VlessNetworkSettings.Host
			s.NetworkSettings.Headers = s.VlessNetworkSettings.Headers
			s.NetworkSettings.ServiceName = s.VlessNetworkSettings.ServiceName
			s.NetworkSettings.Header = s.VlessNetworkSettings.Header
		}
	}

	switch s.Network {
	case "ws":
		if s.NetworkSettings.Headers != nil {
			extractedHost, err := transportHeaderHost(s.NetworkSettings.Headers)
			if err != nil {
				return nil, err
			}
			host = extractedHost
		}
	case "tcp":
		if s.NetworkSettings.Header != nil {
			if httpHeader, err := s.NetworkSettings.Header.MarshalJSON(); err != nil {
				return nil, err
			} else {
				header = httpHeader
			}
		}
	case "httpupgrade", "splithttp":
		if s.NetworkSettings.Headers != nil {
			extractedHost, err := transportHeaderHost(s.NetworkSettings.Headers)
			if err != nil {
				return nil, err
			}
			host = extractedHost
		}
		if s.NetworkSettings.Host != "" {
			host = s.NetworkSettings.Host
		}
	}

	switch s.Tls {
	case 0:
		enableTLS = false
		enableREALITY = false
	case 1:
		enableTLS = true
		enableREALITY = false
	case 2:
		enableTLS = true
		enableREALITY = true
	}

	// Create GeneralNodeInfo
	nodeInfo := &api.NodeSnapshot{
		NodeType:          c.NodeType,
		NodeID:            c.NodeID,
		Port:              uint32(s.ServerPort),
		AlterID:           0,
		TransportProtocol: s.Network,
		EnableTLS:         enableTLS,
		Path:              s.NetworkSettings.Path,
		Host:              host,
		EnableVless:       c.EnableVless,
		VlessFlow:         s.VlessFlow,
		VlessDecryption:   s.VlessDecryption,
		ServiceName:       s.NetworkSettings.ServiceName,
		Header:            header,
		EnableREALITY:     enableREALITY,
		REALITYConfig:     &realityConfig,
		// XHTTP bypass CDN fields
		XHTTPMode:           s.NetworkSettings.Mode,
		XHTTPExtra:          s.NetworkSettings.Extra,
		XPaddingBytes:       s.NetworkSettings.XPaddingBytes,
		XPaddingObfsMode:    s.NetworkSettings.XPaddingObfsMode,
		XPaddingKey:         s.NetworkSettings.XPaddingKey,
		XPaddingHeader:      s.NetworkSettings.XPaddingHeader,
		XPaddingPlacement:   s.NetworkSettings.XPaddingPlacement,
		XPaddingMethod:      s.NetworkSettings.XPaddingMethod,
		UplinkHTTPMethod:    s.NetworkSettings.UplinkHTTPMethod,
		SessionPlacement:    s.NetworkSettings.SessionPlacement,
		SessionKey:          s.NetworkSettings.SessionKey,
		SeqPlacement:        s.NetworkSettings.SeqPlacement,
		SeqKey:              s.NetworkSettings.SeqKey,
		UplinkDataPlacement: s.NetworkSettings.UplinkDataPlacement,
		UplinkDataKey:       s.NetworkSettings.UplinkDataKey,
		UplinkChunkSize:     s.NetworkSettings.UplinkChunkSize,
		NoGRPCHeader:        s.NetworkSettings.NoGRPCHeader,
		NoSSEHeader:         s.NetworkSettings.NoSSEHeader,
	}
	return nodeInfo, nil
}

// parseHysteria2NodeSnapshotResponse parse the response for Hysteria2 nodes.
func (c *APIClient) parseHysteria2NodeSnapshotResponse(s *serverConfig) (*api.NodeSnapshot, error) {
	if s == nil {
		return nil, fmt.Errorf("server config is nil")
	}
	if s.Version != 0 && s.Version != 2 {
		return nil, fmt.Errorf("unsupported hysteria version: %d, only v2 is supported", s.Version)
	}

	hy := &api.Hysteria2Config{
		Obfs:                  s.Obfs,
		ObfsPassword:          s.ObfsPassword,
		UpMbps:                s.UpMbps,
		DownMbps:              s.DownMbps,
		IgnoreClientBandwidth: s.IgnoreClientBandwidth,
		PortHopEnabled:        s.PortHopEnabled,
		PortHopPorts:          s.PortHopPorts,
	}
	if hy.Obfs == "" {
		hy.Obfs = "none"
	}

	sni := s.ServerName
	if sni == "" {
		sni = s.Host
	}

	nodeInfo := &api.NodeSnapshot{
		NodeType:        "Hysteria2",
		NodeID:          c.NodeID,
		Port:            uint32(s.ServerPort),
		Host:            s.Host,
		SNI:             sni,
		EnableTLS:       true,
		Hysteria2Config: hy,
	}
	return nodeInfo, nil
}

// parseTuicNodeSnapshotResponse parse the response for TUIC nodes.
func (c *APIClient) parseTuicNodeSnapshotResponse(s *serverConfig) (*api.NodeSnapshot, error) {
	if s == nil {
		return nil, fmt.Errorf("server config is nil")
	}

	sni := s.ServerName
	if sni == "" {
		sni = s.Host
	}

	nodeInfo := &api.NodeSnapshot{
		NodeType:  "Tuic",
		NodeID:    c.NodeID,
		Port:      uint32(s.ServerPort),
		Host:      s.Host,
		SNI:       sni,
		EnableTLS: true,
		TuicConfig: &api.TuicConfig{
			CongestionControl: s.CongestionControl,
			ZeroRTTHandshake:  s.ZeroRTTHandshake,
			Heartbeat:         parseHeartbeatSeconds(s.Heartbeat),
			AuthTimeout:       parseHeartbeatSeconds(s.AuthTimeout),
		},
	}
	return nodeInfo, nil
}

// parseAnyTLSNodeSnapshotResponse parse the response for AnyTLS nodes.
func (c *APIClient) parseAnyTLSNodeSnapshotResponse(s *serverConfig) (*api.NodeSnapshot, error) {
	if s == nil {
		return nil, fmt.Errorf("server config is nil")
	}

	sni := s.ServerName
	if sni == "" {
		sni = s.Host
	}

	nodeInfo := &api.NodeSnapshot{
		NodeType:     "AnyTLS",
		NodeID:       c.NodeID,
		Port:         uint32(s.ServerPort),
		Host:         s.Host,
		SNI:          sni,
		EnableTLS:    true,
		AnyTLSConfig: &api.AnyTLSConfig{PaddingScheme: s.PaddingScheme},
	}
	return nodeInfo, nil
}

// parseSocksNodeSnapshotResponse parse the response for Socks proxy nodes.
func (c *APIClient) parseSocksNodeSnapshotResponse(s *serverConfig) (*api.NodeSnapshot, error) {
	if s == nil {
		return nil, fmt.Errorf("server config is nil")
	}

	nodeInfo := &api.NodeSnapshot{
		NodeType:          "Socks",
		NodeID:            c.NodeID,
		Port:              uint32(s.ServerPort),
		TransportProtocol: "tcp",
	}
	return nodeInfo, nil
}

// parseHTTPNodeSnapshotResponse parse the response for HTTP proxy nodes.
func (c *APIClient) parseHTTPNodeSnapshotResponse(s *serverConfig) (*api.NodeSnapshot, error) {
	if s == nil {
		return nil, fmt.Errorf("server config is nil")
	}

	enableTLS := s.Tls == 1

	nodeInfo := &api.NodeSnapshot{
		NodeType:          "HTTP",
		NodeID:            c.NodeID,
		Port:              uint32(s.ServerPort),
		TransportProtocol: "tcp",
		EnableTLS:         enableTLS,
	}
	return nodeInfo, nil
}

func materializeNodeInfo(snapshot *api.NodeSnapshot, err error) (*api.NodeInfo, error) {
	if err != nil {
		return nil, err
	}
	return snapshot.ToNodeInfo(), nil
}

func (c *APIClient) parseSSNodeResponse(s *serverConfig) (*api.NodeInfo, error) {
	return materializeNodeInfo(c.parseSSNodeSnapshotResponse(s))
}

func (c *APIClient) parseV2rayNodeResponse(s *serverConfig) (*api.NodeInfo, error) {
	return materializeNodeInfo(c.parseV2rayNodeSnapshotResponse(s))
}

func parseHeartbeatSeconds(value string) int {
	if value == "" {
		return 0
	}
	if d, err := time.ParseDuration(value); err == nil {
		return int(d.Seconds())
	}
	if v, err := strconv.Atoi(value); err == nil {
		return v
	}
	return 0
}

func parseSSPluginOpts(plugin, opts string) (transport string, enableTLS bool, host, path, serviceName string) {
	transport = "tcp"
	if plugin == "v2ray-plugin" || plugin == "xray-plugin" {
		transport = "ws"
	}

	for _, raw := range strings.Split(opts, ";") {
		item := strings.TrimSpace(raw)
		if item == "" {
			continue
		}
		key, val, found := strings.Cut(item, "=")
		key = strings.ToLower(strings.TrimSpace(key))
		val = strings.TrimSpace(val)
		if !found {
			if key == "tls" {
				enableTLS = true
			}
			continue
		}
		switch key {
		case "mode":
			mode := strings.ToLower(val)
			switch mode {
			case "websocket", "ws":
				transport = "ws"
			case "grpc":
				transport = "grpc"
			}
		case "tls":
			if val == "1" || strings.EqualFold(val, "true") {
				enableTLS = true
			}
		case "host":
			host = val
		case "path":
			path = val
		case "servicename", "service":
			serviceName = val
		}
	}

	return transport, enableTLS, host, path, serviceName
}

func parseSimpleObfsOpts(opts string) (mode, host, path string) {
	for _, raw := range strings.Split(opts, ";") {
		item := strings.TrimSpace(raw)
		if item == "" {
			continue
		}
		key, val, found := strings.Cut(item, "=")
		key = strings.ToLower(strings.TrimSpace(key))
		val = strings.TrimSpace(val)
		if !found {
			continue
		}
		switch key {
		case "obfs", "mode":
			mode = strings.ToLower(val)
		case "obfs-host", "host":
			host = val
		case "obfs-uri", "uri", "path":
			path = val
		}
	}

	return mode, host, path
}

func (s *serverConfig) parseDNSConfig() (nameServerList []*conf.NameServerConfig) {
	for i := range s.Routes {
		if s.Routes[i].Action == "dns" {
			nameServerList = append(nameServerList, &conf.NameServerConfig{
				Address: &conf.Address{Address: net.ParseAddress(s.Routes[i].ActionValue)},
				Domains: s.Routes[i].Match,
			})
		}
	}

	return
}

func (s *serverConfig) parseNormalizedDNSConfig() (nameServerList []*api.NameServerSnapshot) {
	for i := range s.Routes {
		if s.Routes[i].Action == "dns" {
			nameServerList = append(nameServerList, &api.NameServerSnapshot{
				Address: s.Routes[i].ActionValue,
				Domains: append([]string{}, s.Routes[i].Match...),
			})
		}
	}
	return
}

func attachRoutePolicy(s *serverConfig, snapshot *api.NodeSnapshot) {
	if s == nil || snapshot == nil {
		return
	}
	policy, err := s.BuildRoutePolicy()
	if err != nil {
		log.Printf("BuildRoutePolicy failed: %v", err)
		return
	}
	snapshot.RoutePolicy = policy
}
