//go:build windows

package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/sys/windows"
)

type uiInstanceRecord struct {
	PID       int       `json:"pid"`
	URL       string    `json:"url"`
	StartedAt time.Time `json:"started_at"`
}

type uiInstanceGuard struct {
	mutex    windows.Handle
	infoPath string
}

func instanceInfoPath(statePath string) string {
	dir := filepath.Dir(statePath)
	if dir == "" || dir == "." {
		if cfgDir, err := os.UserConfigDir(); err == nil && cfgDir != "" {
			dir = filepath.Join(cfgDir, "v6_4Each")
		} else {
			dir = "."
		}
	}
	return filepath.Join(dir, "ui_instance.json")
}

func instanceMutexName(statePath string) string {
	clean := strings.ToLower(filepath.Clean(statePath))
	sum := sha256.Sum256([]byte("v6_4Each/ui/" + clean))
	return "Local\\v6_4Each_UI_" + hex.EncodeToString(sum[:4])
}

// acquireUIInstance ensures only one GUI instance owns the same statePath.
// If another live instance is already running, it wakes/opens that instance's WebUI
// and returns (nil, true, nil) so the duplicate process can exit cleanly.
func acquireUIInstance(statePath string, autoOpen bool) (*uiInstanceGuard, bool, error) {
	namePtr, err := windows.UTF16PtrFromString(instanceMutexName(statePath))
	if err != nil {
		return nil, false, err
	}
	h, err := windows.CreateMutex(nil, false, namePtr)
	if h == 0 {
		return nil, false, err
	}
	infoPath := instanceInfoPath(statePath)

	if errors.Is(err, windows.ERROR_ALREADY_EXISTS) {
		_ = windows.CloseHandle(h)
		if rec, ok := readUIInstanceRecord(infoPath); ok && rec.URL != "" {
			if pingExistingUI(rec.URL) {
				focusedNative := focusExistingUI(rec.URL)
				if autoOpen && !focusedNative {
					currentPlatform().OpenAppWindow(rec.URL)
				}
				return nil, true, nil
			}
		}
		if autoOpen {
			showMessageBox(
				"v6_4Each 已在运行",
				"检测到另一个 v6_4Each 实例正在运行，请查看右下角系统托盘图标；如果无响应请在任务管理器结束旧的 v6lan.exe 后重试。",
				mbOK|mbIconWarning,
			)
		}
		return nil, true, nil
	}

	return &uiInstanceGuard{mutex: h, infoPath: infoPath}, false, nil
}

func (g *uiInstanceGuard) WriteURL(url string) {
	if g == nil || g.infoPath == "" || url == "" {
		return
	}
	_ = os.MkdirAll(filepath.Dir(g.infoPath), 0o755)
	b, err := json.MarshalIndent(uiInstanceRecord{
		PID:       os.Getpid(),
		URL:       url,
		StartedAt: time.Now(),
	}, "", "  ")
	if err != nil {
		return
	}
	tmp := fmt.Sprintf("%s.%d.tmp", g.infoPath, os.Getpid())
	if os.WriteFile(tmp, b, 0o600) == nil {
		_ = os.Rename(tmp, g.infoPath)
	}
}

func (g *uiInstanceGuard) Release() {
	if g == nil {
		return
	}
	if g.infoPath != "" {
		_ = os.Remove(g.infoPath)
	}
	if g.mutex != 0 {
		_ = windows.CloseHandle(g.mutex)
		g.mutex = 0
	}
}

func readUIInstanceRecord(path string) (uiInstanceRecord, bool) {
	b, err := os.ReadFile(path)
	if err != nil {
		return uiInstanceRecord{}, false
	}
	var rec uiInstanceRecord
	if err := json.Unmarshal(b, &rec); err != nil {
		return uiInstanceRecord{}, false
	}
	return rec, true
}

func pingExistingUI(baseURL string) bool {
	cli := &http.Client{Timeout: 800 * time.Millisecond}
	resp, err := cli.Get(strings.TrimRight(baseURL, "/") + "/api/status")
	if err != nil {
		return false
	}
	_ = resp.Body.Close()
	return resp.StatusCode == http.StatusOK
}

func focusExistingUI(baseURL string) bool {
	cli := &http.Client{Timeout: 800 * time.Millisecond}
	resp, err := cli.Post(strings.TrimRight(baseURL, "/")+"/api/ui/focus", "application/json", nil)
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	var body struct {
		FocusedNative bool `json:"focused_native"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&body)
	return body.FocusedNative
}
