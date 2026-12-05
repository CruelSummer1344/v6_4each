package firewall

import (
	"context"
	"log/slog"
	"net/netip"
	"sync"

	"v6_4each/internal/core"
	"v6_4each/internal/obs"
)

// StubFirewallProvider implements core.FirewallProvider safely as an observable baseline
// while GLM completes full Win32 COM HNetCfg.FwPolicy2 + NetConnectionProfile Private automation.
type StubFirewallProvider struct {
	log   *slog.Logger
	mu    sync.RWMutex
	rules []string
}

func NewStubFirewallProvider(hub *obs.Hub) *StubFirewallProvider {
	return &StubFirewallProvider{
		log: hub.Component("firewall"),
	}
}

func (f *StubFirewallProvider) EnsureProtected(_ context.Context) error {
	f.log.Warn("firewall stub active: verify Windows Firewall profiles are enabled before exposing IPv6 ports")
	return nil
}

func (f *StubFirewallProvider) ConfigureVirtualNIC(_ context.Context, ifAlias string, allowUDPPorts []uint16) error {
	f.mu.Lock()
	f.rules = append(f.rules, "v6_4Each_VNIC_Private_"+ifAlias)
	f.mu.Unlock()
	f.log.Info("firewall virtual nic policy recorded (stub)", "if_alias", ifAlias, "udp_ports", allowUDPPorts)
	return nil
}

func (f *StubFirewallProvider) SyncPeerWhitelist(_ context.Context, localUDPPort uint16, peerV6s []netip.Addr) error {
	f.log.Info("firewall peer whitelist synced (stub)", "port", localUDPPort, "peers", len(peerV6s))
	return nil
}

func (f *StubFirewallProvider) Cleanup(_ context.Context) error {
	f.mu.Lock()
	f.rules = nil
	f.mu.Unlock()
	f.log.Info("firewall cleanup complete")
	return nil
}

func (f *StubFirewallProvider) Status(_ context.Context) (core.FirewallStatus, error) {
	f.mu.RLock()
	defer f.mu.RUnlock()
	rules := append([]string(nil), f.rules...)
	return core.FirewallStatus{
		VNICCategory: "Private(pending-COM)",
		ActiveRules:  rules,
	}, nil
}
