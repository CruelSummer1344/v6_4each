package transport

import (
	"encoding/binary"
	"sync"
	"sync/atomic"
	"time"
)

const (
	// MaxInnerChunk keeps direct outer IPv6 UDP payload under 1280-byte IPv6 minimum MTU:
	// 1170 chunk + 5 fragHdr + 1 msgType + 40 wire/GCM + 40 IPv6 + 8 UDP = 1264 <= 1280.
	MaxInnerChunk = 1170
	// MaxRelayedInnerChunk keeps 1..3-hop peel-and-rewrap relayed packets under 1280-byte IPv6 MTU:
	// IPv6(40) + UDP(8) + Outer0x0E(50) + Inner0x01(24+1+5+1120+16=1166) = 1264 <= 1280.
	MaxRelayedInnerChunk = 1120
	maxTotalFrags        = 16
	fragSlotCap          = 128
	fragTTL              = 1200 * time.Millisecond
)

var globalMsgID atomic.Uint32

// ChunkPacket wraps an inner IPv4 packet (e.g., up to WinTun MTU 1500+) into 1 or more
// PMTU-1280 safe payloads using MaxInnerChunk.
func ChunkPacket(pkt []byte) [][]byte {
	return ChunkPacketWithLimit(pkt, MaxInnerChunk)
}

// ChunkPacketWithLimit splits pkt into 1 or more chunks of at most maxChunk bytes.
// Packets <= maxChunk carry only a 1-byte header (0x00).
func ChunkPacketWithLimit(pkt []byte, maxChunk int) [][]byte {
	if maxChunk <= 0 {
		maxChunk = MaxInnerChunk
	}
	if len(pkt) <= maxChunk {
		out := make([]byte, 1+len(pkt))
		out[0] = 0x00
		copy(out[1:], pkt)
		return [][]byte{out}
	}

	total := (len(pkt) + maxChunk - 1) / maxChunk
	if total > maxTotalFrags {
		return nil
	}
	msgID := uint16(globalMsgID.Add(1))
	chunks := make([][]byte, 0, total)
	for i := 0; i < total; i++ {
		start := i * maxChunk
		end := start + maxChunk
		if end > len(pkt) {
			end = len(pkt)
		}
		buf := make([]byte, 5+(end-start))
		buf[0] = 0x01
		binary.BigEndian.PutUint16(buf[1:3], msgID)
		buf[3] = byte(i)
		buf[4] = byte(total)
		copy(buf[5:], pkt[start:end])
		chunks = append(chunks, buf)
	}
	return chunks
}

type fragEntry struct {
	created time.Time
	total   int
	gotMask uint16
	parts   [maxTotalFrags][]byte
}

// Reassembler reconstructs fragmented MTU-1500 packets per peer.
type Reassembler struct {
	mu    sync.Mutex
	slots map[uint16]*fragEntry
}

// NewReassembler creates a bounded fragment reassembler.
func NewReassembler() *Reassembler {
	return &Reassembler{
		slots: make(map[uint16]*fragEntry),
	}
}

// Feed processes an unencrypted inner data payload. Returns (fullPacket, complete, timedOutDrops).
func (r *Reassembler) Feed(payload []byte) ([]byte, bool, int) {
	if len(payload) < 2 {
		return nil, false, 0
	}
	if payload[0] == 0x00 {
		out := make([]byte, len(payload)-1)
		copy(out, payload[1:])
		return out, true, 0
	}
	if payload[0] != 0x01 || len(payload) < 6 {
		return nil, false, 0
	}
	msgID := binary.BigEndian.Uint16(payload[1:3])
	idx := int(payload[3])
	total := int(payload[4])
	if total <= 1 || total > maxTotalFrags || idx >= total {
		return nil, false, 0
	}

	now := time.Now()
	r.mu.Lock()
	defer r.mu.Unlock()

	timedOut := 0
	for k, e := range r.slots {
		if now.Sub(e.created) > fragTTL {
			delete(r.slots, k)
			timedOut++
		}
	}

	e, ok := r.slots[msgID]
	if !ok {
		if len(r.slots) >= fragSlotCap {
			var oldestK uint16
			var oldestT time.Time
			first := true
			for k, v := range r.slots {
				if first || v.created.Before(oldestT) {
					oldestK = k
					oldestT = v.created
					first = false
				}
			}
			delete(r.slots, oldestK)
			timedOut++
		}
		e = &fragEntry{created: now, total: total}
		r.slots[msgID] = e
	}
	if e.total != total {
		delete(r.slots, msgID)
		return nil, false, timedOut
	}
	if e.parts[idx] == nil {
		part := make([]byte, len(payload)-5)
		copy(part, payload[5:])
		e.parts[idx] = part
		e.gotMask |= uint16(1) << idx
	}

	wantMask := uint16((1 << total) - 1)
	if e.gotMask != wantMask {
		return nil, false, timedOut
	}

	totalLen := 0
	for i := 0; i < total; i++ {
		totalLen += len(e.parts[i])
	}
	full := make([]byte, 0, totalLen)
	for i := 0; i < total; i++ {
		full = append(full, e.parts[i]...)
	}
	delete(r.slots, msgID)
	return full, true, timedOut
}
