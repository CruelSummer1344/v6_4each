//go:build windows

package vnic

import (
	"log/slog"
	"sync"
	"testing"

	"v6_4each/internal/obs"
)

func TestWinTunCloseWriteNoRace(t *testing.T) {
	hub, _ := obs.NewHub(obs.Config{MinLevel: slog.LevelError})
	nic := NewWinTunNIC(hub)

	// Hammer WritePacket, ReadPacket, Info, and Close concurrently under -race
	// to guarantee the RLock/Lock discipline never panics or races.
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			pkt := make([]byte, 64)
			for j := 0; j < 200; j++ {
				_ = nic.WritePacket(pkt)
				_ = nic.Info()
			}
		}()
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		for j := 0; j < 50; j++ {
			_ = nic.Close()
		}
	}()
	wg.Wait()
}
