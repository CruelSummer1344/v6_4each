package signal

import (
	"bytes"
	"compress/zlib"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"strings"

	"v6_4each/internal/core"
)

const joinPrefix = "v6e://"

// CompactSignaler implements v6e:// compact peer descriptor encoding (including assigned /16 virtual IP).
// Full room HTTP/WS coordinator sync is scoped for extension without changing core.Signaler.
type CompactSignaler struct{}

func NewCompactSignaler() *CompactSignaler {
	return &CompactSignaler{}
}

func (s *CompactSignaler) EncodeJoinCode(desc core.PeerDescriptor) (string, error) {
	if (!desc.StableV6.IsValid() && len(desc.LANAddrs) == 0) || !desc.VirtualIP.IsValid() {
		return "", errors.New("stable_v6 (or lan_addrs) and virtual_ip are required in join code")
	}
	raw, err := json.Marshal(desc)
	if err != nil {
		return "", err
	}
	var buf bytes.Buffer
	zw, _ := zlib.NewWriterLevel(&buf, zlib.BestCompression)
	_, _ = zw.Write(raw)
	_ = zw.Close()
	return joinPrefix + base64.RawURLEncoding.EncodeToString(buf.Bytes()), nil
}

func (s *CompactSignaler) DecodeJoinCode(code string) (core.PeerDescriptor, error) {
	code = strings.TrimSpace(code)
	if !strings.HasPrefix(code, joinPrefix) {
		return core.PeerDescriptor{}, fmt.Errorf("invalid join code prefix; expected %s", joinPrefix)
	}
	payload := strings.TrimPrefix(code, joinPrefix)
	compressed, err := base64.RawURLEncoding.DecodeString(payload)
	if err != nil {
		return core.PeerDescriptor{}, fmt.Errorf("decode base64: %w", err)
	}
	zr, err := zlib.NewReader(bytes.NewReader(compressed))
	if err != nil {
		return core.PeerDescriptor{}, fmt.Errorf("zlib header: %w", err)
	}
	defer zr.Close()
	raw, err := io.ReadAll(io.LimitReader(zr, 8192))
	if err != nil {
		return core.PeerDescriptor{}, fmt.Errorf("zlib read: %w", err)
	}
	var desc core.PeerDescriptor
	if err := json.Unmarshal(raw, &desc); err != nil {
		return core.PeerDescriptor{}, fmt.Errorf("unmarshal descriptor: %w", err)
	}
	if (!desc.StableV6.IsValid() && len(desc.LANAddrs) == 0) || !desc.VirtualIP.IsValid() {
		return core.PeerDescriptor{}, errors.New("join code missing reachable endpoint (v6/lan) or virtual_ip")
	}
	return desc, nil
}

func (s *CompactSignaler) StartCoordinator(_ context.Context, _ netip.Addr, _ uint16, _ func([]core.PeerDescriptor)) error {
	// Left for GLM extension: IPv6 HTTP/WebSocket coordinator when an open-inbound peer hosts the room.
	return nil
}

func (s *CompactSignaler) StopCoordinator() error { return nil }
