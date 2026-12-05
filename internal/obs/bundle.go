package obs

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"time"
)

// DiagnosticContributor supplies point-in-time module state for one-click diagnostic exports.
type DiagnosticContributor func() any

// DiagnosticBundle is the self-contained JSON snapshot exported for remote troubleshooting.
type DiagnosticBundle struct {
	GeneratedAt time.Time      `json:"generated_at"`
	Platform    string         `json:"platform"`
	GoVersion   string         `json:"go_version"`
	Counters    TapCounters    `json:"counters"`
	Sections    map[string]any `json:"sections"`
	Events      []Record       `json:"recent_events"`
}

// BuildDiagnosticBundle assembles a snapshot from registered module contributors and the FlightRecorder.
func (h *Hub) BuildDiagnosticBundle(eventLimit int, contributors map[string]DiagnosticContributor) DiagnosticBundle {
	sections := make(map[string]any, len(contributors))
	for k, fn := range contributors {
		if fn != nil {
			sections[k] = fn()
		}
	}
	var counters TapCounters
	if h.Tap != nil {
		counters = h.Tap.Snapshot()
	}
	return DiagnosticBundle{
		GeneratedAt: time.Now(),
		Platform:    runtime.GOOS + "/" + runtime.GOARCH,
		GoVersion:   runtime.Version(),
		Counters:    counters,
		Sections:    sections,
		Events:      h.Recorder.Snapshot(eventLimit),
	}
}

// ExportDiagnosticFile writes the assembled DiagnosticBundle to disk and returns its path.
func (h *Hub) ExportDiagnosticFile(outDir string, eventLimit int, contributors map[string]DiagnosticContributor) (string, error) {
	if outDir == "" {
		outDir = h.logDir
	}
	if outDir == "" {
		outDir = "."
	}
	if err := os.MkdirAll(outDir, 0o755); err != nil {
		return "", err
	}
	bundle := h.BuildDiagnosticBundle(eventLimit, contributors)
	data, err := json.MarshalIndent(bundle, "", "  ")
	if err != nil {
		return "", err
	}
	path := filepath.Join(outDir, fmt.Sprintf("v6lan-diag-%s.json", time.Now().Format("20060102-150405")))
	if err := os.WriteFile(path, data, 0o644); err != nil {
		return "", err
	}
	h.Component("obs").Info("exported diagnostic bundle", "path", path, "events", len(bundle.Events))
	return path, nil
}
