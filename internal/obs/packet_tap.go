package obs

import (
	"encoding/hex"
	"fmt"
	"sync/atomic"
	"time"
)

// TapCounters tracks lock-free packet and transport telemetry for UI and diagnostic export.
type TapCounters struct {
	CapturedOut          uint64 `json:"captured_out"`
	FannedOut            uint64 `json:"fanned_out"`
	InjectedIn           uint64 `json:"injected_in"`
	DroppedDedup         uint64 `json:"dropped_dedup"`
	DroppedNoPeer        uint64 `json:"dropped_no_peer"`
	UnicastTx            uint64 `json:"unicast_tx"`
	UnicastRx            uint64 `json:"unicast_rx"`
	FragmentsSent        uint64 `json:"fragments_sent"`
	FragmentsReassembled uint64 `json:"fragments_reassembled"`
	FragmentTimeouts     uint64 `json:"fragment_timeouts"`
	BytesTx              uint64 `json:"bytes_tx"`
	BytesRx              uint64 `json:"bytes_rx"`
}

// PacketTap audits whitelisted game discovery packets (6112, 27015-27020, 34987) and transport traffic.
type PacketTap struct {
	hub            *Hub
	hexEnabled     atomic.Bool
	traceEnabled   atomic.Bool
	capturedOut    atomic.Uint64
	fannedOut      atomic.Uint64
	injectedIn     atomic.Uint64
	droppedDedup   atomic.Uint64
	droppedNoPeer  atomic.Uint64
	unicastTx      atomic.Uint64
	unicastRx      atomic.Uint64
	fragsSent      atomic.Uint64
	fragsReasm     atomic.Uint64
	fragTimeouts   atomic.Uint64
	bytesTx        atomic.Uint64
	bytesRx        atomic.Uint64
}

// NewPacketTap constructs a PacketTap attached to the given observability Hub.
func NewPacketTap(hub *Hub) *PacketTap {
	pt := &PacketTap{hub: hub}
	pt.traceEnabled.Store(true)
	return pt
}

// SetTrace toggles per-discovery-packet structured logging.
func (pt *PacketTap) SetTrace(enabled, includeHex bool) {
	pt.traceEnabled.Store(enabled)
	pt.hexEnabled.Store(includeHex)
}

// RecordDiscovery logs a discovery broadcast capture, fanout, injection, or drop.
func (pt *PacketTap) RecordDiscovery(dir, gameID, src, dst, action, reason string, payload []byte, peerCount int) {
	switch dir {
	case "TAP-OUT":
		pt.capturedOut.Add(1)
	case "TAP-FANOUT":
		pt.fannedOut.Add(1)
	case "TAP-IN":
		pt.injectedIn.Add(1)
	case "TAP-DROP":
		if reason == "dedup" {
			pt.droppedDedup.Add(1)
		} else {
			pt.droppedNoPeer.Add(1)
		}
	}
	if !pt.traceEnabled.Load() || pt.hub == nil {
		return
	}
	attrs := map[string]any{
		"dir":    dir,
		"game":   gameID,
		"src":    src,
		"dst":    dst,
		"len":    len(payload),
		"action": action,
	}
	if peerCount > 0 {
		attrs["peers"] = peerCount
	}
	if reason != "" {
		attrs["reason"] = reason
	}
	if pt.hexEnabled.Load() && len(payload) > 0 {
		n := len(payload)
		if n > 32 {
			n = 32
		}
		attrs["hex_prefix"] = hex.EncodeToString(payload[:n])
	}
	pt.hub.emit(Record{
		Timestamp: time.Now(),
		Level:     LevelTap,
		Component: "packet_tap",
		Message:   fmt.Sprintf("[%s] %s %s -> %s (%dB) %s", dir, gameID, src, dst, len(payload), action),
		Attrs:     attrs,
	})
}

// AddUnicastTx increments unicast TX counters.
func (pt *PacketTap) AddUnicastTx(bytes uint64) {
	pt.unicastTx.Add(1)
	pt.bytesTx.Add(bytes)
}

// AddUnicastRx increments unicast RX counters.
func (pt *PacketTap) AddUnicastRx(bytes uint64) {
	pt.unicastRx.Add(1)
	pt.bytesRx.Add(bytes)
}

// AddFragmentSent records an outbound MTU fragment.
func (pt *PacketTap) AddFragmentSent() { pt.fragsSent.Add(1) }

// AddFragmentReassembled records a completed inbound packet reassembly.
func (pt *PacketTap) AddFragmentReassembled() { pt.fragsReasm.Add(1) }

// AddFragmentTimeout records an expired incomplete fragment buffer.
func (pt *PacketTap) AddFragmentTimeout() { pt.fragTimeouts.Add(1) }

// Snapshot returns a consistent atomic snapshot of all packet counters.
func (pt *PacketTap) Snapshot() TapCounters {
	return TapCounters{
		CapturedOut:          pt.capturedOut.Load(),
		FannedOut:            pt.fannedOut.Load(),
		InjectedIn:           pt.injectedIn.Load(),
		DroppedDedup:         pt.droppedDedup.Load(),
		DroppedNoPeer:        pt.droppedNoPeer.Load(),
		UnicastTx:            pt.unicastTx.Load(),
		UnicastRx:            pt.unicastRx.Load(),
		FragmentsSent:        pt.fragsSent.Load(),
		FragmentsReassembled: pt.fragsReasm.Load(),
		FragmentTimeouts:     pt.fragTimeouts.Load(),
		BytesTx:              pt.bytesTx.Load(),
		BytesRx:              pt.bytesRx.Load(),
	}
}
