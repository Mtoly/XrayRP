package controller

import (
	"github.com/Mtoly/XrayRP/common/limiter"
	"github.com/Mtoly/XrayRP/common/mylego"
)

type Config struct {
	ListenIP string `mapstructure:"ListenIP"`
	SendIP   string `mapstructure:"SendIP"`
	// FreedomAllowIPs lists destination CIDRs that managed
	// freedom outbounds may dial despite core's default
	// final-rule blocking.
	FreedomAllowIPs           []string                         `mapstructure:"FreedomAllowIPs"`
	UpdatePeriodic            int                              `mapstructure:"UpdatePeriodic"`
	CertConfig                *mylego.CertConfig               `mapstructure:"CertConfig"`
	EnableDNS                 bool                             `mapstructure:"EnableDNS"`
	DNSType                   string                           `mapstructure:"DNSType"`
	DisableUploadTraffic      bool                             `mapstructure:"DisableUploadTraffic"`
	DisableGetRule            bool                             `mapstructure:"DisableGetRule"`
	EnableProxyProtocol       bool                             `mapstructure:"EnableProxyProtocol"`
	TrustedXForwardedFor      []string                         `mapstructure:"TrustedXForwardedFor"`
	EnableFallback            bool                             `mapstructure:"EnableFallback"`
	DisableIVCheck            bool                             `mapstructure:"DisableIVCheck"`
	DisableSniffing           bool                             `mapstructure:"DisableSniffing"`
	AutoSpeedLimitConfig      *AutoSpeedLimitConfig            `mapstructure:"AutoSpeedLimitConfig"`
	GlobalDeviceLimitConfig   *limiter.GlobalDeviceLimitConfig `mapstructure:"GlobalDeviceLimitConfig"`
	FallBackConfigs           []*FallBackConfig                `mapstructure:"FallBackConfigs"`
	DisableLocalREALITYConfig bool                             `mapstructure:"DisableLocalREALITYConfig"`
	EnableREALITY             bool                             `mapstructure:"EnableREALITY"`
	REALITYConfigs            *REALITYConfig                   `mapstructure:"REALITYConfigs"`
	WebSocketConfig           *WebSocketConfig                 `mapstructure:"WebSocketConfig"`
	ShowErrorDetails          bool                             `mapstructure:"-"`
	GlobalPanelType           string                           `mapstructure:"-"`

	// localCertConfig is the locally declared certificate basis that panel
	// snapshots merge over. It stays private so callers cannot rewrite it.
	localCertConfig *mylego.CertConfig
	// localCertCaptured records that localCertConfig holds the declared basis.
	// It distinguishes a captured nil basis from one that was never captured.
	localCertCaptured bool
}

func (config *Config) ValidateGlobalDeviceLimit() error {
	if config == nil {
		return nil
	}
	return limiter.ValidateGlobalDeviceLimitConfig(config.GlobalDeviceLimitConfig, len(config.TrustedXForwardedFor) > 0)
}

type WebSocketConfig struct {
	Enable            bool   `mapstructure:"Enable"`
	Endpoint          string `mapstructure:"Endpoint"`
	HeartbeatInterval int    `mapstructure:"HeartbeatInterval"`
	ReconnectBackoff  int    `mapstructure:"ReconnectBackoff"`
	ResyncOnReconnect bool   `mapstructure:"ResyncOnReconnect"`
}

type AutoSpeedLimitConfig struct {
	Limit         int `mapstructure:"Limit"` // mbps
	WarnTimes     int `mapstructure:"WarnTimes"`
	LimitSpeed    int `mapstructure:"LimitSpeed"`    // mbps
	LimitDuration int `mapstructure:"LimitDuration"` // minute
}

type FallBackConfig struct {
	SNI              string `mapstructure:"SNI"`
	Alpn             string `mapstructure:"Alpn"`
	Path             string `mapstructure:"Path"`
	Dest             string `mapstructure:"Dest"`
	ProxyProtocolVer uint64 `mapstructure:"ProxyProtocolVer"`
}

type REALITYConfig struct {
	Show             bool     `mapstructure:"Show"`
	Dest             string   `mapstructure:"Dest"`
	ProxyProtocolVer uint64   `mapstructure:"ProxyProtocolVer"`
	ServerNames      []string `mapstructure:"ServerNames"`
	PrivateKey       string   `mapstructure:"PrivateKey"`
	MinClientVer     string   `mapstructure:"MinClientVer"`
	MaxClientVer     string   `mapstructure:"MaxClientVer"`
	MaxTimeDiff      uint64   `mapstructure:"MaxTimeDiff"`
	ShortIds         []string `mapstructure:"ShortIds"`
}
