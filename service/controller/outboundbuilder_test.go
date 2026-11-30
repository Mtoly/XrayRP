package controller

import (
	"bytes"
	"net/netip"
	"strings"
	"testing"

	"github.com/xtls/xray-core/proxy/freedom"
)

func TestFocusedOutboundBuilderPreservesDokodemoRedirect(t *testing.T) {
	outbound, err := buildOutbound(&Config{SendIP: "0.0.0.0"}, outboundNodeView{
		nodeType: "dokodemo-door",
		port:     8444,
	}, "dokodemo-test")
	if err != nil {
		t.Fatal(err)
	}

	settings, err := outbound.ProxySettings.GetInstance()
	if err != nil {
		t.Fatal(err)
	}
	freedomConfig := settings.(*freedom.Config)
	if freedomConfig.DestinationOverride == nil || freedomConfig.DestinationOverride.Server == nil {
		t.Fatalf("expected dokodemo redirect, got %#v", freedomConfig.DestinationOverride)
	}
	if got := freedomConfig.DestinationOverride.Server.Port; got != 8443 {
		t.Fatalf("redirect port = %d, want 8443", got)
	}
}

func TestBuildOutboundFreedomAllowIPsEmptyProducesNoFinalRules(t *testing.T) {
	cases := []struct {
		name string
		ips  []string
	}{
		{name: "nil", ips: nil},
		{name: "empty_non_nil", ips: []string{}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			outbound, err := buildOutbound(&Config{
				SendIP:          "0.0.0.0",
				FreedomAllowIPs: tc.ips,
			}, outboundNodeView{
				nodeType: "Vless",
				port:     443,
			}, "vless-test")
			if err != nil {
				t.Fatalf("buildOutbound() error = %v", err)
			}

			settings, err := outbound.ProxySettings.GetInstance()
			if err != nil {
				t.Fatalf("ProxySettings.GetInstance() error = %v", err)
			}
			freedomConfig := settings.(*freedom.Config)
			if len(freedomConfig.FinalRules) != 0 {
				t.Fatalf("FinalRules count = %d, want 0 (%#v)", len(freedomConfig.FinalRules), freedomConfig.FinalRules)
			}
		})
	}
}

func TestBuildOutboundFreedomAllowIPsValidCIDRs(t *testing.T) {
	cases := []struct {
		name  string
		cidrs []string
	}{
		{
			name:  "ipv4_cidr",
			cidrs: []string{"198.18.0.0/15"},
		},
		{
			name:  "ipv6_cidr",
			cidrs: []string{"64:ff9b:1:e912::/64"},
		},
		{
			name:  "mixed_ipv4_and_ipv6",
			cidrs: []string{"198.18.0.0/15", "64:ff9b:1:e912::/64"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			outbound, err := buildOutbound(&Config{
				SendIP:          "0.0.0.0",
				FreedomAllowIPs: tc.cidrs,
			}, outboundNodeView{
				nodeType: "Vless",
				port:     443,
			}, "vless-test")
			if err != nil {
				t.Fatalf("buildOutbound() error = %v", err)
			}

			settings, err := outbound.ProxySettings.GetInstance()
			if err != nil {
				t.Fatalf("ProxySettings.GetInstance() error = %v", err)
			}
			freedomConfig := settings.(*freedom.Config)
			if len(freedomConfig.FinalRules) != 1 {
				t.Fatalf("FinalRules count = %d, want 1", len(freedomConfig.FinalRules))
			}

			rule := freedomConfig.FinalRules[0]
			if rule.Action != freedom.RuleAction_Allow {
				t.Fatalf("FinalRules[0].Action = %v, want %v", rule.Action, freedom.RuleAction_Allow)
			}
			if len(rule.Ip) != len(tc.cidrs) {
				t.Fatalf("FinalRules[0].Ip count = %d, want %d", len(rule.Ip), len(tc.cidrs))
			}

			for i, rawCIDR := range tc.cidrs {
				wantPrefix := netip.MustParsePrefix(rawCIDR)
				wantAddrBytes := wantPrefix.Addr().AsSlice()

				custom := rule.Ip[i].GetCustom()
				if custom == nil {
					t.Fatalf("FinalRules[0].Ip[%d] is not a custom CIDR rule: %#v", i, rule.Ip[i])
				}
				if custom.ReverseMatch {
					t.Fatalf("FinalRules[0].Ip[%d].ReverseMatch = true, want false", i)
				}
				if custom.Cidr == nil {
					t.Fatalf("FinalRules[0].Ip[%d].Cidr is nil", i)
				}
				if !bytes.Equal(custom.Cidr.Ip, wantAddrBytes) {
					t.Fatalf("FinalRules[0].Ip[%d].Cidr.Ip = %x, want %x", i, custom.Cidr.Ip, wantAddrBytes)
				}
				if custom.Cidr.Prefix != uint32(wantPrefix.Bits()) {
					t.Fatalf("FinalRules[0].Ip[%d].Cidr.Prefix = %d, want %d", i, custom.Cidr.Prefix, wantPrefix.Bits())
				}
			}
		})
	}
}

func TestBuildOutboundFreedomAllowIPsRejectsInvalidInputs(t *testing.T) {
	cases := []struct {
		name      string
		cidrs     []string
		wantIndex string
	}{
		{name: "ipv4_mask_overflow", cidrs: []string{"198.18.0.0/33"}, wantIndex: "FreedomAllowIPs[0]"},
		{name: "ipv6_mask_overflow", cidrs: []string{"64:ff9b:1::/129"}, wantIndex: "FreedomAllowIPs[0]"},
		{name: "empty_string", cidrs: []string{""}, wantIndex: "FreedomAllowIPs[0]"},
		{name: "invalid_string", cidrs: []string{"not-a-cidr"}, wantIndex: "FreedomAllowIPs[0]"},
		{name: "valid_and_invalid_mixed", cidrs: []string{"198.18.0.0/15", "not-a-cidr"}, wantIndex: "FreedomAllowIPs[1]"},
		{name: "reverse_match_rule", cidrs: []string{"!198.18.0.0/15"}, wantIndex: "FreedomAllowIPs[0]"},
		{name: "geoip_rule", cidrs: []string{"geoip:private"}, wantIndex: "FreedomAllowIPs[0]"},
		{name: "ext_rule", cidrs: []string{"ext:geoip.dat:private"}, wantIndex: "FreedomAllowIPs[0]"},
		{name: "ext_ip_rule", cidrs: []string{"ext-ip:geoip.dat:private"}, wantIndex: "FreedomAllowIPs[0]"},
		{name: "bare_ipv4_without_mask", cidrs: []string{"198.18.0.1"}, wantIndex: "FreedomAllowIPs[0]"},
		{name: "bare_ipv6_without_mask", cidrs: []string{"64:ff9b:1::1"}, wantIndex: "FreedomAllowIPs[0]"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			outbound, err := buildOutbound(&Config{
				SendIP:          "0.0.0.0",
				FreedomAllowIPs: tc.cidrs,
			}, outboundNodeView{
				nodeType: "Vless",
				port:     443,
			}, "vless-test")
			if err == nil {
				t.Fatalf("buildOutbound(%v) succeeded with %#v, want error", tc.cidrs, outbound)
			}
			if !strings.Contains(err.Error(), tc.wantIndex) {
				t.Fatalf("buildOutbound(%v) error = %q, want substring %q", tc.cidrs, err.Error(), tc.wantIndex)
			}
		})
	}
}
