package obs

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// Config controls multi-sink structured logging behavior.
type Config struct {
	LogDir       string
	MaxFileBytes int64
	ConsoleOut   io.Writer
	MinLevel     slog.Level
	RingCapacity int
}

// Hub owns the global FlightRecorder, slog.Logger, PacketTap, and rotating JSONL sink.
type Hub struct {
	Recorder *FlightRecorder
	Tap      *PacketTap
	Root     *slog.Logger

	mu           sync.Mutex
	file         *os.File
	fileSize     int64
	logDir       string
	maxFileBytes int64
	console      io.Writer
	minLevel     slog.Level
}

// NewHub initializes ubiquitous observability with memory ring buffer, optional rotating JSONL log file, and console output.
func NewHub(cfg Config) (*Hub, error) {
	if cfg.MaxFileBytes <= 0 {
		cfg.MaxFileBytes = 10 * 1024 * 1024
	}
	fr := NewFlightRecorder(cfg.RingCapacity)
	h := &Hub{
		Recorder:     fr,
		logDir:       cfg.LogDir,
		maxFileBytes: cfg.MaxFileBytes,
		console:      cfg.ConsoleOut,
		minLevel:     cfg.MinLevel,
	}
	if cfg.LogDir != "" {
		if err := os.MkdirAll(cfg.LogDir, 0o755); err != nil {
			return nil, fmt.Errorf("create log dir: %w", err)
		}
		if err := h.rotateLocked(); err != nil {
			return nil, err
		}
	}
	h.Root = slog.New(&multiHandler{hub: h})
	h.Tap = NewPacketTap(h)
	return h, nil
}

// Component returns a component-scoped slog.Logger so every log line carries its module boundary.
func (h *Hub) Component(name string) *slog.Logger {
	return h.Root.With("component", name)
}

// Close flushes and closes the underlying log file if open.
func (h *Hub) Close() error {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.file != nil {
		err := h.file.Close()
		h.file = nil
		return err
	}
	return nil
}

func (h *Hub) rotateLocked() error {
	if h.file != nil {
		_ = h.file.Close()
		h.file = nil
	}
	name := fmt.Sprintf("v6lan-%s.jsonl", time.Now().Format("20060102-150405"))
	path := filepath.Join(h.logDir, name)
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		return fmt.Errorf("open log file %s: %w", path, err)
	}
	info, err := f.Stat()
	if err == nil {
		h.fileSize = info.Size()
	} else {
		h.fileSize = 0
	}
	h.file = f
	return nil
}

func (h *Hub) emit(rec Record) {
	stored := h.Recorder.Push(rec)

	lineBytes, err := json.Marshal(stored)
	if err == nil {
		lineBytes = append(lineBytes, '\n')
		h.mu.Lock()
		if h.file != nil {
			if h.fileSize+int64(len(lineBytes)) > h.maxFileBytes {
				_ = h.rotateLocked()
			}
			if h.file != nil {
				n, _ := h.file.Write(lineBytes)
				h.fileSize += int64(n)
			}
		}
		if h.console != nil {
			comp := stored.Component
			if comp == "" {
				comp = "core"
			}
			attrText := ""
			if len(stored.Attrs) > 0 {
				if b, e := json.Marshal(stored.Attrs); e == nil {
					attrText = " " + string(b)
				}
			}
			_, _ = fmt.Fprintf(h.console, "%s [%-5s] [%-9s] %s%s\n",
				stored.Timestamp.Format("15:04:05.000"), stored.Level, comp, stored.Message, attrText)
		}
		h.mu.Unlock()
	}
}

type multiHandler struct {
	hub   *Hub
	attrs []slog.Attr
	group string
}

func (m *multiHandler) Enabled(_ context.Context, lvl slog.Level) bool {
	return lvl >= m.hub.minLevel
}

func (m *multiHandler) Handle(_ context.Context, r slog.Record) error {
	attrs := make(map[string]any, len(m.attrs)+r.NumAttrs())
	comp := ""
	applyAttr := func(a slog.Attr) bool {
		if a.Equal(slog.Attr{}) {
			return true
		}
		key := a.Key
		if m.group != "" && key != "component" {
			key = m.group + "." + key
		}
		val := a.Value.Resolve().Any()
		if key == "component" {
			if s, ok := val.(string); ok {
				comp = s
				return true
			}
		}
		attrs[key] = val
		return true
	}
	for _, a := range m.attrs {
		applyAttr(a)
	}
	r.Attrs(applyAttr)

	lvl := LevelInfo
	switch {
	case r.Level < slog.LevelInfo:
		lvl = LevelDebug
	case r.Level >= slog.LevelError:
		lvl = LevelError
	case r.Level >= slog.LevelWarn:
		lvl = LevelWarn
	}
	if len(attrs) == 0 {
		attrs = nil
	}
	m.hub.emit(Record{
		Timestamp: r.Time,
		Level:     lvl,
		Component: comp,
		Message:   r.Message,
		Attrs:     attrs,
	})
	return nil
}

func (m *multiHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	merged := make([]slog.Attr, 0, len(m.attrs)+len(attrs))
	merged = append(merged, m.attrs...)
	merged = append(merged, attrs...)
	return &multiHandler{hub: m.hub, attrs: merged, group: m.group}
}

func (m *multiHandler) WithGroup(name string) slog.Handler {
	if name == "" {
		return m
	}
	grp := name
	if m.group != "" {
		grp = m.group + "." + name
	}
	return &multiHandler{hub: m.hub, attrs: m.attrs, group: grp}
}
