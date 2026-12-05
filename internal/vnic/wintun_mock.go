package vnic

import (
	"context"
	"errors"
	"net/netip"
	"sync"

	"v6_4each/internal/core"
)

// MockNIC is an in-memory VirtualNIC used for unit tests and non-admin UI dry-run mode.
type MockNIC struct {
	mu     sync.RWMutex
	info   core.NICInfo
	inCh   chan []byte
	outCh  chan []byte
	closed bool
}

// NewMockNIC creates an in-memory VirtualNIC.
func NewMockNIC() *MockNIC {
	return &MockNIC{
		inCh:  make(chan []byte, 256),
		outCh: make(chan []byte, 256),
	}
}

func (m *MockNIC) Open(_ context.Context, alias string, localPrefix netip.Prefix, mtu int, metric int) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.inCh = make(chan []byte, 256)
	m.outCh = make(chan []byte, 256)
	m.info = core.NICInfo{
		Alias:  alias,
		Prefix: localPrefix,
		MTU:    mtu,
		Metric: metric,
		Mocked: true,
	}
	m.closed = false
	return nil
}

func (m *MockNIC) ReadPacket(buf []byte) (int, error) {
	m.mu.RLock()
	closed := m.closed
	ch := m.outCh
	m.mu.RUnlock()
	if closed || ch == nil {
		return 0, errors.New("mock nic closed")
	}
	pkt, ok := <-ch
	if !ok {
		return 0, errors.New("mock nic closed")
	}
	n := copy(buf, pkt)
	return n, nil
}

func (m *MockNIC) WritePacket(pkt []byte) error {
	m.mu.RLock()
	closed := m.closed
	ch := m.inCh
	m.mu.RUnlock()
	if closed || ch == nil {
		return errors.New("mock nic closed")
	}
	cp := make([]byte, len(pkt))
	copy(cp, pkt)
	select {
	case ch <- cp:
	default:
	}
	return nil
}

// InjectOutbound pushes a simulated outbound OS packet into ReadPacket (for tests).
func (m *MockNIC) InjectOutbound(pkt []byte) {
	m.mu.RLock()
	closed := m.closed
	ch := m.outCh
	m.mu.RUnlock()
	if closed || ch == nil {
		return
	}
	cp := make([]byte, len(pkt))
	copy(cp, pkt)
	ch <- cp
}

// DrainInbound reads a packet written via WritePacket (for tests).
func (m *MockNIC) DrainInbound() ([]byte, bool) {
	m.mu.RLock()
	ch := m.inCh
	m.mu.RUnlock()
	if ch == nil {
		return nil, false
	}
	select {
	case p := <-ch:
		return p, true
	default:
		return nil, false
	}
}

func (m *MockNIC) Info() core.NICInfo {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.info
}

func (m *MockNIC) Close() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.closed {
		m.closed = true
		if m.outCh != nil {
			close(m.outCh)
			m.outCh = nil
		}
	}
	return nil
}
