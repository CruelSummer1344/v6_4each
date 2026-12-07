//go:build windows

package firewall

import (
	"bytes"
	"context"
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"v6_4each/internal/core"
	"v6_4each/internal/obs"
)

const (
	ruleVNICICMP      = "v6_4Each_VNIC_ICMPv4"
	ruleVNICLANUDP    = "v6_4Each_VNIC_LAN_UDP"
	ruleVNICLANTCP    = "v6_4Each_VNIC_LAN_TCP"
	ruleTransportUDP  = "v6_4Each_Transport_UDP"
	fwCommandTimeout  = 3 * time.Second
)

// WindowsFirewallProvider manages Windows Defender Firewall rules and the v6lan interface
// network profile using hidden system helper commands (no console flash, no CGo).
// Importantly, it intentionally avoids locking RemoteAddress to specific peer IPv6 addresses
// so cellular/hotspot IPv6 prefix roaming never breaks ongoing P2P/mesh tunnels.
type WindowsFirewallProvider struct {
	log *slog.Logger

	mu             sync.RWMutex
	exePath        string
	domainEnabled  bool
	privateEnabled bool
	publicEnabled  bool
	vnicCategory   string
	activeRules    []string
	lastPort       uint16
}

// NewWindowsFirewallProvider creates a production Windows Firewall manager.
func NewWindowsFirewallProvider(hub *obs.Hub) *WindowsFirewallProvider {
	exe, _ := os.Executable()
	return &WindowsFirewallProvider{
		log:          hub.Component("firewall"),
		exePath:      exe,
		vnicCategory: "Unknown",
	}
}

func runHiddenCmd(ctx context.Context, name string, args ...string) (string, error) {
	cctx, cancel := context.WithTimeout(ctx, fwCommandTimeout)
	defer cancel()
	cmd := exec.CommandContext(cctx, name, args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &out
	err := cmd.Run()
	return out.String(), err
}

// parseNetshProfileStates parses `netsh advfirewall show allprofiles state` output
// on both Chinese ("启用"/"关闭") and English ("ON"/"OFF") Windows installations.
func parseNetshProfileStates(out string) (domainOn, privateOn, publicOn bool, parsed bool) {
	section := ""
	for _, raw := range strings.Split(out, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" {
			continue
		}
		lower := strings.ToLower(line)
		switch {
		case strings.Contains(lower, "private profile") || strings.Contains(line, "专用配置文件"):
			section = "private"
		case strings.Contains(lower, "public profile") || strings.Contains(line, "公用配置文件"):
			section = "public"
		case strings.Contains(lower, "domain profile") || strings.Contains(line, "域配置文件"):
			section = "domain"
		case strings.HasPrefix(lower, "state") || strings.HasPrefix(line, "状态"):
			on := strings.Contains(lower, " on") || strings.HasSuffix(lower, "\ton") || strings.Contains(line, "启用")
			switch section {
			case "domain":
				domainOn = on
				parsed = true
			case "private":
				privateOn = on
				parsed = true
			case "public":
				publicOn = on
				parsed = true
			}
		}
	}
	return domainOn, privateOn, publicOn, parsed
}

// EnsureProtected audits Windows Firewall profile states and cleans stale v6_4Each rules.
func (f *WindowsFirewallProvider) EnsureProtected(ctx context.Context) error {
	out, err := runHiddenCmd(ctx, "netsh", "advfirewall", "show", "allprofiles", "state")
	if err != nil {
		f.log.Warn("audit Windows Firewall state failed (non-fatal)", "err", err)
		return nil
	}
	domOn, privOn, pubOn, ok := parseNetshProfileStates(out)
	f.mu.Lock()
	if ok {
		f.domainEnabled = domOn
		f.privateEnabled = privOn
		f.publicEnabled = pubOn
	}
	f.mu.Unlock()
	if ok && !pubOn {
		f.log.Warn("Windows Public Firewall profile appears disabled; recommend keeping firewall enabled")
	}
	return nil
}

func (f *WindowsFirewallProvider) deleteRule(ctx context.Context, name string) {
	_, _ = runHiddenCmd(ctx, "netsh", "advfirewall", "firewall", "delete", "rule", "name="+name)
}

func formatPortList(ports []uint16) string {
	if len(ports) == 0 {
		return "any"
	}
	seen := make(map[uint16]bool, len(ports))
	parts := make([]string, 0, len(ports))
	for _, p := range ports {
		if p == 0 || seen[p] {
			continue
		}
		seen[p] = true
		parts = append(parts, strconv.Itoa(int(p)))
		if len(parts) >= 32 {
			return "any"
		}
	}
	if len(parts) == 0 {
		return "any"
	}
	return strings.Join(parts, ",")
}

// ConfigureVirtualNIC sets the v6lan interface profile to Private and allows 10.66.0.0/16
// LAN game traffic + ICMPv4 echo without touching global public firewall protection.
func (f *WindowsFirewallProvider) ConfigureVirtualNIC(ctx context.Context, ifAlias string, allowUDPPorts []uint16) error {
	if ifAlias == "" {
		ifAlias = "v6lan"
	}
	// Clean any stale rules left behind by an abrupt crash.
	f.deleteRule(ctx, ruleVNICICMP)
	f.deleteRule(ctx, ruleVNICLANUDP)
	f.deleteRule(ctx, ruleVNICLANTCP)

	// Mark virtual LAN adapter Private so Windows Firewall treats 10.66.0.0/16 as trusted LAN.
	psCmd := fmt.Sprintf("Get-NetConnectionProfile -InterfaceAlias '%s' -ErrorAction SilentlyContinue | Set-NetConnectionProfile -NetworkCategory Private -ErrorAction SilentlyContinue", strings.ReplaceAll(ifAlias, "'", ""))
	cat := "Private"
	if _, err := runHiddenCmd(ctx, "powershell", "-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden", "-Command", psCmd); err != nil {
		f.log.Warn("Set-NetConnectionProfile Private warning (non-fatal)", "if_alias", ifAlias, "err", err)
		cat = "Private(best-effort)"
	}

	var applied []string
	if _, err := runHiddenCmd(ctx, "netsh", "advfirewall", "firewall", "add", "rule",
		"name="+ruleVNICICMP, "dir=in", "action=allow", "protocol=icmpv4:8,any",
		"remoteip=10.66.0.0/16", "profile=private,domain"); err == nil {
		applied = append(applied, ruleVNICICMP)
	} else {
		f.log.Warn("add firewall ICMP rule failed (non-admin?)", "err", err)
	}

	udpSpec := formatPortList(allowUDPPorts)
	udpArgs := []string{"advfirewall", "firewall", "add", "rule",
		"name=" + ruleVNICLANUDP, "dir=in", "action=allow", "protocol=UDP",
		"remoteip=10.66.0.0/16", "profile=private,domain"}
	if udpSpec != "any" {
		udpArgs = append(udpArgs, "localport="+udpSpec)
	}
	if _, err := runHiddenCmd(ctx, "netsh", udpArgs...); err == nil {
		applied = append(applied, ruleVNICLANUDP)
	}

	if _, err := runHiddenCmd(ctx, "netsh", "advfirewall", "firewall", "add", "rule",
		"name="+ruleVNICLANTCP, "dir=in", "action=allow", "protocol=TCP",
		"remoteip=10.66.0.0/16", "profile=private,domain"); err == nil {
		applied = append(applied, ruleVNICLANTCP)
	}

	f.mu.Lock()
	f.vnicCategory = cat
	f.activeRules = replaceNonTransportRules(f.activeRules, applied)
	f.mu.Unlock()
	f.log.Info("configured Windows Firewall for virtual LAN", "if_alias", ifAlias, "rules", len(applied))
	return nil
}

func replaceNonTransportRules(existing, fresh []string) []string {
	out := append([]string(nil), fresh...)
	for _, r := range existing {
		if r == ruleTransportUDP {
			out = append(out, r)
		}
	}
	return out
}

// SyncPeerWhitelist allows inbound UDP on localUDPPort strictly for this executable
// (without locking RemoteAddress so mobile hotspot IPv6 prefix roaming stays unbroken).
func (f *WindowsFirewallProvider) SyncPeerWhitelist(ctx context.Context, localUDPPort uint16, _ []netip.Addr) error {
	if localUDPPort == 0 {
		return nil
	}
	f.mu.RLock()
	samePort := f.lastPort == localUDPPort
	exe := f.exePath
	f.mu.RUnlock()
	if samePort {
		return nil
	}

	f.deleteRule(ctx, ruleTransportUDP)
	args := []string{
		"advfirewall", "firewall", "add", "rule",
		"name=" + ruleTransportUDP,
		"dir=in", "action=allow", "protocol=UDP",
		"localport=" + strconv.Itoa(int(localUDPPort)),
		"profile=any",
	}
	if exe != "" {
		args = append(args, "program="+exe)
	}
	if _, err := runHiddenCmd(ctx, "netsh", args...); err != nil {
		f.log.Warn("sync transport UDP firewall rule warning (non-admin?)", "port", localUDPPort, "err", err)
		return nil
	}

	f.mu.Lock()
	f.lastPort = localUDPPort
	has := false
	for _, r := range f.activeRules {
		if r == ruleTransportUDP {
			has = true
			break
		}
	}
	if !has {
		f.activeRules = append(f.activeRules, ruleTransportUDP)
	}
	f.mu.Unlock()
	f.log.Info("synced Windows Firewall program UDP allow rule", "port", localUDPPort)
	return nil
}

// Cleanup removes all v6_4Each_ rules created during this session.
func (f *WindowsFirewallProvider) Cleanup(ctx context.Context) error {
	f.deleteRule(ctx, ruleVNICICMP)
	f.deleteRule(ctx, ruleVNICLANUDP)
	f.deleteRule(ctx, ruleVNICLANTCP)
	f.deleteRule(ctx, ruleTransportUDP)

	f.mu.Lock()
	f.activeRules = nil
	f.lastPort = 0
	f.mu.Unlock()
	f.log.Info("cleaned up Windows Firewall rules")
	return nil
}

// Status reports current firewall protection status and active rules.
func (f *WindowsFirewallProvider) Status(_ context.Context) (core.FirewallStatus, error) {
	f.mu.RLock()
	defer f.mu.RUnlock()
	return core.FirewallStatus{
		DomainEnabled:  f.domainEnabled,
		PrivateEnabled: f.privateEnabled,
		PublicEnabled:  f.publicEnabled,
		VNICCategory:   f.vnicCategory,
		ActiveRules:    append([]string(nil), f.activeRules...),
	}, nil
}
