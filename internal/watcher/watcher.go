package watcher

import (
	"context"
	"log/slog"
	"net/netip"
	"time"

	"v6_4each/internal/core"
	"v6_4each/internal/obs"
)

// PollingNetWatcher monitors stable IPv6 changes via AddressProbe until GLM upgrades to Win32 NotifyUnicastIpAddressChange.
type PollingNetWatcher struct {
	log   *slog.Logger
	probe core.AddressProbe
}

func NewPollingNetWatcher(hub *obs.Hub, probe core.AddressProbe) *PollingNetWatcher {
	return &PollingNetWatcher{
		log:   hub.Component("watcher"),
		probe: probe,
	}
}

func (w *PollingNetWatcher) Watch(ctx context.Context, initialV6 netip.Addr, onChange func(oldV6, newV6 netip.Addr)) error {
	cur := initialV6
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
			if w.probe == nil {
				continue
			}
			rep, err := w.probe.InspectLocal(ctx, 0)
			if err != nil || rep.StableV6 == "" {
				continue
			}
			next, err := netip.ParseAddr(rep.StableV6)
			if err != nil || !next.IsValid() || next == cur {
				continue
			}
			old := cur
			cur = next
			w.log.Warn("detected stable IPv6 change", "old", old.String(), "new", next.String())
			if onChange != nil {
				onChange(old, next)
			}
		}
	}
}
