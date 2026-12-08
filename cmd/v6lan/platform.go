package main

import (
	"os"
	"path/filepath"
)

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
