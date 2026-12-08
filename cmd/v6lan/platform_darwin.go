//go:build darwin

package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"

	"v6_4each/internal/core"
	"v6_4each/internal/firewall"
	"v6_4each/internal/obs"
	"v6_4each/internal/probe"
	"v6_4each/internal/vnic"
	"v6_4each/internal/watcher"
)

type darwinPlatform struct{}

var _ platformHost = darwinPlatform{}

func currentPlatform() platformHost { return darwinPlatform{} }

func (darwinPlatform) NewProbe(hub *obs.Hub) core.AddressProbe {
	return probe.NewDarwinProbe(hub)
}

func (darwinPlatform) NewNIC(hub *obs.Hub) core.VirtualNIC {
	return vnic.NewUtunNIC(hub)
}

func (darwinPlatform) NewFirewall(hub *obs.Hub) core.FirewallProvider {
	return firewall.NewStubFirewallProvider(hub)
}

func (darwinPlatform) NewWatcher(hub *obs.Hub, prb core.AddressProbe) core.NetWatcher {
	return watcher.NewPollingNetWatcher(hub, prb)
}

func (darwinPlatform) AttachConsole(string) {}

func (darwinPlatform) IsElevated() bool { return os.Geteuid() == 0 }

func (darwinPlatform) RelaunchElevated(args []string) error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	if resolved, err := filepath.EvalSymlinks(exe); err == nil {
		exe = resolved
	}
	kept := make([]string, 0, len(args)+1)
	for _, a := range normalizeUIArgs(args) {
		if a == "-no-elevate" || strings.HasPrefix(a, "-psn_") {
			continue
		}
		kept = append(kept, a)
	}
	kept = append(kept, "-no-elevate")

	var shell string
	if app := appBundlePath(exe); app != "" {
		parts := []string{"open", "-n", shellQuote(app), "--args"}
		for _, a := range kept {
			parts = append(parts, shellQuote(a))
		}
		shell = strings.Join(parts, " ")
	} else {
		parts := []string{shellQuote(exe)}
		for _, a := range kept {
			parts = append(parts, shellQuote(a))
		}
		shell = strings.Join(parts, " ")
	}
	cmd := exec.Command("osascript", "-e", "do shell script "+appleQuote(shell)+" with administrator privileges")
	out, err := cmd.CombinedOutput()
	if err != nil {
		msg := strings.TrimSpace(string(out))
		if msg == "" {
			return err
		}
		return fmt.Errorf("%w: %s", err, msg)
	}
	return nil
}

func normalizeUIArgs(args []string) []string {
	if len(args) == 0 || strings.HasPrefix(args[0], "-") {
		return append([]string{"ui"}, args...)
	}
	return append([]string(nil), args...)
}

func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

func appleQuote(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, `"`, `\"`)
	return `"` + s + `"`
}

type darwinInstanceGuard struct{ f *os.File }

func (darwinPlatform) AcquireUIInstance(statePath string, autoOpen bool) (platformInstanceGuard, bool, error) {
	dir := filepath.Dir(statePath)
	if dir == "" || dir == "." {
		dir = os.TempDir()
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return noopInstanceGuard{}, false, err
	}
	f, err := os.OpenFile(filepath.Join(dir, "ui.lock"), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return noopInstanceGuard{}, false, err
	}
	if err := unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		b, _ := io.ReadAll(f)
		_ = f.Close()
		if autoOpen {
			activateExistingApp(strings.TrimSpace(string(b)))
		}
		return noopInstanceGuard{}, true, nil
	}
	return &darwinInstanceGuard{f: f}, false, nil
}

func (g *darwinInstanceGuard) WriteURL(url string) {
	if g == nil || g.f == nil {
		return
	}
	_ = g.f.Truncate(0)
	_, _ = g.f.Seek(0, io.SeekStart)
	_, _ = io.WriteString(g.f, url)
	_ = g.f.Sync()
}

func (g *darwinInstanceGuard) Release() {
	if g == nil || g.f == nil {
		return
	}
	_ = unix.Flock(int(g.f.Fd()), unix.LOCK_UN)
	_ = g.f.Close()
	g.f = nil
}

func activateExistingApp(url string) {
	exe, err := os.Executable()
	if err == nil {
		if app := appBundlePath(exe); app != "" {
			_ = exec.Command("open", "-a", app).Run()
			return
		}
	}
	if url != "" {
		_ = exec.Command("open", url).Start()
	}
}

func (darwinPlatform) OpenAppWindow(url string) {
	_ = exec.Command("open", url).Start()
}

type darwinDesktop struct{}

func (darwinDesktop) ShowAndFocus() { focusNativeWindow() }

func (darwinDesktop) Close() { stopNativeWindow() }

func (darwinPlatform) StartDesktopWindow(url string, _ bool, onClose func()) (platformDesktopWindow, bool) {
	w := darwinDesktop{}
	activeDesktop = w
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	go func() {
		<-ctx.Done()
		stopNativeWindow()
	}()
	runNativeWindow(url, nil)
	stop()
	if onClose != nil {
		onClose()
	}
	return w, true
}

func (darwinPlatform) StartTray(platformTrayCallbacks) platformTray { return nil }

func (darwinPlatform) ShowError(title, body string) {
	cmd := exec.Command("osascript", "-e", "display alert "+appleQuote(title)+" message "+appleQuote(body))
	if err := cmd.Run(); err != nil {
		fmt.Fprintf(os.Stderr, "%s: %s\n", title, body)
	}
}
