//go:build !windows && !darwin

package main

import (
	"errors"
	"os"
	"os/exec"

	"v6_4each/internal/core"
	"v6_4each/internal/firewall"
	"v6_4each/internal/obs"
	"v6_4each/internal/probe"
	"v6_4each/internal/vnic"
	"v6_4each/internal/watcher"
)

func newPlatformProbe(hub *obs.Hub) core.AddressProbe {
	return probe.NewGenericProbe(hub)
}

func newPlatformNIC(_ *obs.Hub) core.VirtualNIC {
	return vnic.NewMockNIC()
}

func newPlatformFirewall(hub *obs.Hub) core.FirewallProvider {
	return firewall.NewStubFirewallProvider(hub)
}

func newPlatformWatcher(hub *obs.Hub, prb core.AddressProbe) core.NetWatcher {
	return watcher.NewPollingNetWatcher(hub, prb)
}

func openAppWindow(url string) {
	_ = exec.Command("xdg-open", url).Start()
}

func platformAttachConsole(_ string) {}

func platformIsElevated() bool {
	return os.Geteuid() == 0
}

func platformRelaunchElevated(_ []string) error {
	return errors.New("automatic privilege elevation is not supported on this platform")
}

func platformShowError(_, _ string) {}

func platformAcquireUIInstance(_ string, _ bool) (platformInstanceGuard, bool, error) {
	return noopInstanceGuard{}, false, nil
}

func platformStartDesktopWindow(_ string, _ bool, _ func()) (platformDesktopWindow, bool) {
	return nil, false
}

func platformStartTray(_ platformTrayCallbacks) platformTray {
	return nil
}
