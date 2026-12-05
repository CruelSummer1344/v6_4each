package diagtest

import (
	"context"
	"fmt"
	"log/slog"
	"net/netip"
	"testing"

	"v6_4each/internal/obs"
)

func TestServerAndProbeLoopback(t *testing.T) {
	hub, err := obs.NewHub(obs.Config{MinLevel: slog.LevelDebug})
	if err != nil {
		t.Fatal(err)
	}
	mgr := NewManager(hub)
	defer mgr.StopServer()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	st, err := mgr.StartServer(ctx, netip.IPv6Loopback(), 0, netip.Addr{})
	if err != nil {
		t.Fatalf("StartServer: %v", err)
	}
	if !st.Running || st.Port < safePortMin || st.TNCCommand == "" {
		t.Fatalf("unexpected test server status: %+v", st)
	}

	target := fmt.Sprintf("[::1]:%d", st.Port)
	rep, err := mgr.ProbeEndpoint(ctx, netip.IPv6Loopback(), target, 5)
	if err != nil {
		t.Fatalf("ProbeEndpoint: %v", err)
	}
	if !rep.TCPOK || !rep.TCPBannerOK {
		t.Fatalf("expected TCP banner pass, got %+v", rep)
	}
	if rep.UDPReceived != 5 || rep.UDPLossPct != 0 || rep.ObservedUDPEndpoint == "" {
		t.Fatalf("expected 5/5 UDP echo replies, got %+v", rep)
	}

	after := mgr.Status()
	if after.TCPHits == 0 || after.UDPHits < 5 {
		t.Fatalf("expected server hit counters > 0, got %+v", after)
	}
}
