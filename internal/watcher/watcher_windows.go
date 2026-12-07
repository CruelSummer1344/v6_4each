//go:build windows

package watcher

import (
	"context"
	"log/slog"
	"net/netip"
	"time"

	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"

	"v6_4each/internal/obs"
)

// WindowsNetWatcher monitors local IPv6 prefix changes via Win32 IP Helper
// NotifyUnicastIpAddressChange (zero outbound DNS/STUN traffic), debounced by 1s
// with a pure-local 15s fallback check.
type WindowsNetWatcher struct {
	log     *slog.Logger
	localV6 func() (netip.Addr, error)
}

// NewWindowsNetWatcher constructs an event-driven Windows IPv6 prefix watcher.
func NewWindowsNetWatcher(hub *obs.Hub, localV6 func() (netip.Addr, error)) *WindowsNetWatcher {
	return &WindowsNetWatcher{
		log:     hub.Component("watcher"),
		localV6: localV6,
	}
}

// Watch subscribes to Windows unicast IP address change notifications and invokes onChange
// whenever the preferred stable global IPv6 address changes (e.g. PPPoE redial / Wi-Fi roaming).
func (w *WindowsNetWatcher) Watch(ctx context.Context, initialV6 netip.Addr, onChange func(oldV6, newV6 netip.Addr)) error {
	if w.localV6 == nil {
		<-ctx.Done()
		return nil
	}
	cur := initialV6
	trigger := make(chan struct{}, 1)

	cb, err := winipcfg.RegisterUnicastAddressChangeCallback(func(_ winipcfg.MibNotificationType, addr *winipcfg.MibUnicastIPAddressRow) {
		if addr != nil && addr.Address.Family != windows.AF_INET6 {
			return
		}
		select {
		case trigger <- struct{}{}:
		default:
		}
	})
	if err != nil {
		w.log.Warn("RegisterUnicastAddressChangeCallback failed; falling back to pure-local 15s check", "err", err)
	} else {
		defer func() {
			_ = cb.Unregister()
		}()
	}

	fallback := time.NewTicker(15 * time.Second)
	defer fallback.Stop()

	var debounce *time.Timer
	var debounceCh <-chan time.Time

	check := func() {
		next, err := w.localV6()
		if err != nil || !next.IsValid() || !next.Is6() || next == cur {
			return
		}
		old := cur
		cur = next
		w.log.Warn("detected local stable IPv6 change (zero-outbound)", "old", old.String(), "new", next.String())
		if onChange != nil {
			onChange(old, next)
		}
	}

	for {
		select {
		case <-ctx.Done():
			if debounce != nil {
				debounce.Stop()
			}
			return nil
		case <-trigger:
			if debounce != nil {
				debounce.Stop()
			}
			debounce = time.NewTimer(1 * time.Second)
			debounceCh = debounce.C
		case <-debounceCh:
			debounceCh = nil
			check()
		case <-fallback.C:
			check()
		}
	}
}
