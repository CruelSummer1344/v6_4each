//go:build darwin

package main

import (
	"path/filepath"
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

func TestWritableDir(t *testing.T) {
	if !writableDir(filepath.Join(t.TempDir(), "logs")) {
		t.Fatal("a fresh directory should be writable")
	}
}
