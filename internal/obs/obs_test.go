package obs

import (
	"bytes"
	"log/slog"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestFlightRecorderAndTap(t *testing.T) {
	dir := t.TempDir()
	var console bytes.Buffer
	hub, err := NewHub(Config{
		LogDir:       dir,
		MaxFileBytes: 4096,
		ConsoleOut:   &console,
		MinLevel:     slog.LevelDebug,
		RingCapacity: 5,
	})
	if err != nil {
		t.Fatalf("NewHub: %v", err)
	}
	defer hub.Close()

	ch, unsub := hub.Recorder.Subscribe(16)
	defer unsub()

	log := hub.Component("probe")
	for i := 0; i < 8; i++ {
		log.Info("probe tick", "iter", i)
	}
	hub.Tap.SetTrace(true, true)
	hub.Tap.RecordDiscovery("TAP-OUT", "cs16_p47", "10.66.0.2:63572", "255.255.255.255:27015", "fanned_out", "", []byte{0xff, 0xff, 0xff, 0xff, 0x54}, 3)

	snap := hub.Recorder.Snapshot(0)
	if len(snap) != 5 {
		t.Fatalf("expected ring capacity 5, got %d", len(snap))
	}
	if snap[len(snap)-1].Level != LevelTap {
		t.Fatalf("expected last event TAP, got %s", snap[len(snap)-1].Level)
	}
	if hub.Tap.Snapshot().CapturedOut != 1 {
		t.Fatalf("expected CapturedOut=1")
	}

	select {
	case <-ch:
	case <-time.After(time.Second):
		t.Fatal("expected live subscription event")
	}

	diagPath, err := hub.ExportDiagnosticFile(dir, 10, map[string]DiagnosticContributor{
		"test": func() any { return map[string]string{"status": "ok"} },
	})
	if err != nil {
		t.Fatalf("ExportDiagnosticFile: %v", err)
	}
	if _, err := os.Stat(diagPath); err != nil {
		t.Fatalf("missing diagnostic file %s: %v", diagPath, err)
	}
	matches, _ := filepath.Glob(filepath.Join(dir, "v6lan-*.jsonl"))
	if len(matches) == 0 {
		t.Fatal("expected JSONL log file")
	}
}
