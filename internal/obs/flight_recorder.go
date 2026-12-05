package obs

import (
	"sync"
	"time"
)

// EventLevel classifies log and flight-recorder severity.
type EventLevel string

const (
	LevelDebug EventLevel = "DEBUG"
	LevelInfo  EventLevel = "INFO"
	LevelWarn  EventLevel = "WARN"
	LevelError EventLevel = "ERROR"
	LevelTap   EventLevel = "TAP"
)

// Record represents a single structured observability event retained in memory and streamed to UI.
type Record struct {
	Seq       uint64         `json:"seq"`
	Timestamp time.Time      `json:"ts"`
	Level     EventLevel     `json:"level"`
	Component string         `json:"component"`
	Message   string         `json:"msg"`
	Attrs     map[string]any `json:"attrs,omitempty"`
}

// FlightRecorder is a bounded, thread-safe in-memory ring buffer so high-rate packet/state
// telemetry never stalls the game data path on disk I/O.
type FlightRecorder struct {
	mu       sync.RWMutex
	buf      []Record
	head     int
	count    int
	nextSeq  uint64
	subs     map[uint64]chan Record
	nextSub  uint64
}

// NewFlightRecorder creates a ring buffer with the given entry capacity (defaults to 20000).
func NewFlightRecorder(capacity int) *FlightRecorder {
	if capacity <= 0 {
		capacity = 20000
	}
	return &FlightRecorder{
		buf:  make([]Record, capacity),
		subs: make(map[uint64]chan Record),
	}
}

// Push inserts a record into the ring buffer and broadcasts non-blockingly to live subscribers.
func (fr *FlightRecorder) Push(rec Record) Record {
	fr.mu.Lock()
	fr.nextSeq++
	rec.Seq = fr.nextSeq
	if rec.Timestamp.IsZero() {
		rec.Timestamp = time.Now()
	}
	capN := len(fr.buf)
	idx := (fr.head + fr.count) % capN
	if fr.count == capN {
		fr.head = (fr.head + 1) % capN
	} else {
		fr.count++
	}
	fr.buf[idx] = rec

	for _, ch := range fr.subs {
		select {
		case ch <- rec:
		default:
			// Drop oldest queued item for slow UI listeners; never stall packet loops.
			select {
			case <-ch:
			default:
			}
			select {
			case ch <- rec:
			default:
			}
		}
	}
	fr.mu.Unlock()
	return rec
}

// Snapshot returns up to `limit` most recent records in chronological order (0 returns all).
func (fr *FlightRecorder) Snapshot(limit int) []Record {
	fr.mu.RLock()
	defer fr.mu.RUnlock()

	n := fr.count
	if limit > 0 && limit < n {
		n = limit
	}
	if n == 0 {
		return nil
	}
	out := make([]Record, n)
	start := (fr.head + (fr.count - n)) % len(fr.buf)
	for i := 0; i < n; i++ {
		out[i] = fr.buf[(start+i)%len(fr.buf)]
	}
	return out
}

// Subscribe opens a buffered live event channel and returns an unsubscribe function.
func (fr *FlightRecorder) Subscribe(bufSize int) (<-chan Record, func()) {
	if bufSize <= 0 {
		bufSize = 256
	}
	ch := make(chan Record, bufSize)
	fr.mu.Lock()
	fr.nextSub++
	id := fr.nextSub
	fr.subs[id] = ch
	fr.mu.Unlock()

	return ch, func() {
		fr.mu.Lock()
		if c, ok := fr.subs[id]; ok {
			delete(fr.subs, id)
			close(c)
		}
		fr.mu.Unlock()
	}
}
