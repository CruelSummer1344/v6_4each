package main

import (
	"os"
	"path/filepath"

	"v6_4each/internal/core"
	"v6_4each/internal/obs"
)

// platformHost is the single canonical OS-abstraction contract for v6_4Each.
// Every target platform (Windows, macOS, Linux) adapts to this interface via
// its own platform_<os>.go returning currentPlatform() — cmd/v6lan/main.go
// stays 100% OS-agnostic and never imports platform-specific drivers or APIs.
type platformHost interface {
	// Core engine drivers
	NewProbe(hub *obs.Hub) core.AddressProbe
	NewNIC(hub *obs.Hub) core.VirtualNIC
	NewFirewall(hub *obs.Hub) core.FirewallProvider
	NewWatcher(hub *obs.Hub, prb core.AddressProbe) core.NetWatcher

	// Process & privilege lifecycle
	AttachConsole(sub string)
	IsElevated() bool
	RelaunchElevated(args []string) error
	AcquireUIInstance(statePath string, autoOpen bool) (platformInstanceGuard, bool, error)

	// Desktop UI & shell integration
	OpenAppWindow(url string)
	StartDesktopWindow(url string, hideToTray bool, onFatalClose func()) (platformDesktopWindow, bool)
	StartTray(cb platformTrayCallbacks) platformTray
	ShowError(title, body string)
}

// platformInstanceGuard abstracts single-instance GUI locking across OS backends.
type platformInstanceGuard interface {
	WriteURL(url string)
	Release()
}

// platformDesktopWindow abstracts native embedded WebView windows (e.g. WebView2 on Windows, WKWebView on macOS).
type platformDesktopWindow interface {
	ShowAndFocus()
	Close()
}

// platformTray abstracts OS system tray / menu-bar icons.
type platformTray interface {
	Close()
}

// platformTrayCallbacks provides OS-agnostic actions wired into the platform tray/menu-bar.
type platformTrayCallbacks struct {
	OpenPanel    func()
	IsRunning    func() bool
	ToggleEngine func()
	GetJoinCode  func() string
	Quit         func()
}

type noopInstanceGuard struct{}

func (noopInstanceGuard) WriteURL(string) {}
func (noopInstanceGuard) Release()        {}

func exeDir() string {
	exe, err := os.Executable()
	if err != nil {
		return "."
	}
	return filepath.Dir(exe)
}

func exeLogDir() string {
	return filepath.Join(exeDir(), "logs")
}

func uiProfileDir() string {
	if dir, err := os.UserConfigDir(); err == nil && dir != "" {
		return filepath.Join(dir, "v6_4Each", "ui_profile")
	}
	return filepath.Join(exeDir(), "ui_profile")
}
