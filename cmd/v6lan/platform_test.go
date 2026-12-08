//go:build darwin

package main

import (
	"path/filepath"
	"strings"
	"testing"
)

func TestAppBundlePath(t *testing.T) {
	got := appBundlePath("/Applications/v6_4Each.app/Contents/MacOS/v6lan")
	if got != "/Applications/v6_4Each.app" {
		t.Fatalf("bundle path = %q", got)
	}
	if appBundlePath("/Users/me/src/v6lan") != "" {
		t.Fatal("a loose binary is not a bundle")
	}
}

func TestNormalizeUIArgs(t *testing.T) {
	got := normalizeUIArgs(nil)
	if len(got) != 1 || got[0] != "ui" {
		t.Fatalf("empty args = %#v", got)
	}
	got = normalizeUIArgs([]string{"probe", "-port", "0"})
	if len(got) != 3 || got[0] != "probe" {
		t.Fatalf("subcommand args = %#v", got)
	}
}

func TestPrepareElevatedArgsKeepsUserState(t *testing.T) {
	got := prepareElevatedArgs([]string{"-psn_0_123"}, "/Users/me/Library/Application Support/v6_4Each/v6lan_state.json")
	want := []string{"ui", "-no-elevate", "-state", "/Users/me/Library/Application Support/v6_4Each/v6lan_state.json"}
	if len(got) != len(want) {
		t.Fatalf("args = %#v", got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("args = %#v", got)
		}
	}
	again := prepareElevatedArgs([]string{"ui", "-state", "/tmp/custom.json"}, "/Users/me/state.json")
	if countState(again) != 1 {
		t.Fatalf("state flag duplicated: %#v", again)
	}
}

func countState(args []string) int {
	n := 0
	for _, a := range args {
		if a == "-state" || strings.HasPrefix(a, "-state=") {
			n++
		}
	}
	return n
}

func TestHelperFileTrusted(t *testing.T) {
	if !helperFileTrusted(0, 0o755, true) {
		t.Fatal("root-owned, not group-writable, same bytes")
	}
	if helperFileTrusted(501, 0o755, true) {
		t.Fatal("a user-owned binary must not be trusted")
	}
	if helperFileTrusted(0, 0o775, true) {
		t.Fatal("a group-writable binary must not be trusted")
	}
	if helperFileTrusted(0, 0o755, false) {
		t.Fatal("a different binary must not be trusted")
	}
}

func TestPrivilegedInstallScript(t *testing.T) {
	script := privilegedInstallScript("/Applications/v6_4Each.app/Contents/MacOS/v6lan", "/tmp/Info.plist")
	if !strings.Contains(script, privilegedHelperBin) || !strings.Contains(script, "NOPASSWD:") {
		t.Fatalf("script missing the helper rule:\n%s", script)
	}
	if strings.Contains(script, "NOPASSWD: ALL") {
		t.Fatal("sudoers must name the helper only")
	}
	if !strings.Contains(script, "visudo -cf") || !strings.Contains(script, "rm -f") {
		t.Fatal("a rejected sudoers file must be removed")
	}
}

func TestWritableDir(t *testing.T) {
	if !writableDir(filepath.Join(t.TempDir(), "logs")) {
		t.Fatal("a fresh directory should be writable")
	}
}
