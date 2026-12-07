//go:build windows

package vnic

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"
	"golang.zx2c4.com/wintun"

	"v6_4each/internal/core"
	"v6_4each/internal/obs"
)

const defaultRingCapacity = 0x400000 // 4 MiB ring buffer

// WinTunNIC wraps the official signed WinTun driver + winipcfg IPv4/MTU/Metric setup.
type WinTunNIC struct {
	hub *obs.Hub
	log *slog.Logger

	mu       sync.RWMutex
	adapter  *wintun.Adapter
	session  wintun.Session
	waitEvt  windows.Handle
	info     core.NICInfo
	closed   bool
}

// NewWinTunNIC creates a Windows WinTun virtual NIC controller.
func NewWinTunNIC(hub *obs.Hub) *WinTunNIC {
	return &WinTunNIC{
		hub: hub,
		log: hub.Component("vnic.wintun"),
	}
}

func preloadWinTunDLL() error {
	candidates := []string{"wintun.dll", filepath.Join("drivers", "wintun.dll")}
	if exe, err := os.Executable(); err == nil {
		exeDir := filepath.Dir(exe)
		candidates = append([]string{
			filepath.Join(exeDir, "wintun.dll"),
			filepath.Join(exeDir, "drivers", "wintun.dll"),
		}, candidates...)
	}
	for _, p := range candidates {
		if _, err := os.Stat(p); err == nil {
			abs, _ := filepath.Abs(p)
			if h, loadErr := windows.LoadLibrary(abs); loadErr == nil && h != 0 {
				return nil
			}
		}
	}
	return nil
}

// Open creates or opens the WinTun adapter, configures /16 IPv4, MTU (>=1500), and interface metric.
func (w *WinTunNIC) Open(_ context.Context, alias string, localPrefix netip.Prefix, mtu int, metric int) error {
	if err := preloadWinTunDLL(); err != nil {
		return err
	}
	if mtu < 576 {
		mtu = 1500
	}
	adapter, err := wintun.CreateAdapter(alias, "v6_4Each", nil)
	if err != nil {
		msg := err.Error()
		isAccess := errors.Is(err, windows.ERROR_ACCESS_DENIED) || strings.Contains(msg, "Access is denied")
		isMissing := errors.Is(err, windows.ERROR_MOD_NOT_FOUND) || errors.Is(err, windows.ERROR_FILE_NOT_FOUND) || strings.Contains(msg, "could not be found")
		if !isAccess && !isMissing {
			// Recover from orphaned WinTun adapter left over by an unclean previous shutdown.
			if old, openErr := wintun.OpenAdapter(alias); openErr == nil && old != nil {
				w.log.Warn("closing orphaned WinTun adapter before recreate", "alias", alias)
				_ = old.Close()
				adapter, err = wintun.CreateAdapter(alias, "v6_4Each", nil)
			}
		}
	}
	if err != nil {
		msg := err.Error()
		if errors.Is(err, windows.ERROR_ACCESS_DENIED) || strings.Contains(msg, "Access is denied") {
			return fmt.Errorf("创建 WinTun 虚拟网卡被拒绝：请右键「以管理员身份运行」v6lan.exe；如果只是测试手机/PC 连通性，请点击界面「启用演练模式 (Dry-Run)」(%w)", err)
		}
		if errors.Is(err, windows.ERROR_MOD_NOT_FOUND) || errors.Is(err, windows.ERROR_FILE_NOT_FOUND) || strings.Contains(msg, "could not be found") {
			return fmt.Errorf("未找到 wintun.dll：请把官方 x64 wintun.dll 放到 v6lan.exe 同级目录；若暂不建虚拟网卡，可点击「启用演练模式 (Dry-Run)」先测连通性 (%w)", err)
		}
		return fmt.Errorf("wintun.CreateAdapter(%s) failed (requires Administrator & wintun.dll): %w", alias, err)
	}

	luid := winipcfg.LUID(adapter.LUID())
	if err := luid.SetIPAddressesForFamily(windows.AF_INET, []netip.Prefix{localPrefix}); err != nil {
		_ = adapter.Close()
		return fmt.Errorf("set IPv4 %s failed: %w", localPrefix, err)
	}

	if ipif, err := luid.IPInterface(windows.AF_INET); err == nil {
		ipif.NLMTU = uint32(mtu)
		ipif.UseAutomaticMetric = false
		ipif.Metric = uint32(metric)
		// Never add a default gateway on the virtual LAN; keep internet & voice on physical NIC.
		ipif.DisableDefaultRoutes = true
		if setErr := ipif.Set(); setErr != nil {
			w.log.Warn("set interface MTU/metric failed", "err", setErr)
		}
	} else {
		w.log.Warn("query IPInterface failed", "err", err)
	}

	session, err := adapter.StartSession(defaultRingCapacity)
	if err != nil {
		_ = adapter.Close()
		return fmt.Errorf("wintun.StartSession failed: %w", err)
	}

	w.mu.Lock()
	w.adapter = adapter
	w.session = session
	w.waitEvt = session.ReadWaitEvent()
	w.closed = false
	w.info = core.NICInfo{
		Alias:  alias,
		Prefix: localPrefix,
		MTU:    mtu,
		Metric: metric,
		Mocked: false,
	}
	w.mu.Unlock()

	w.log.Info("wintun adapter started", "alias", alias, "prefix", localPrefix.String(), "mtu", mtu, "metric", metric)
	return nil
}

// ReadPacket reads one raw IPv4 packet from the WinTun ring buffer, blocking cleanly on waitEvt.
func (w *WinTunNIC) ReadPacket(buf []byte) (int, error) {
	for {
		w.mu.RLock()
		if w.closed || w.adapter == nil {
			w.mu.RUnlock()
			return 0, errors.New("wintun closed")
		}
		pkt, err := w.session.ReceivePacket()
		if err == nil {
			n := copy(buf, pkt)
			w.session.ReleaseReceivePacket(pkt)
			w.mu.RUnlock()
			return n, nil
		}
		evt := w.waitEvt
		w.mu.RUnlock()

		if errors.Is(err, windows.ERROR_NO_MORE_ITEMS) {
			_, _ = windows.WaitForSingleObject(evt, 50)
			continue
		}
		return 0, err
	}
}

// WritePacket injects one IPv4 packet into the Windows IP stack via WinTun.
// Holds RLock across AllocateSendPacket -> copy -> SendPacket so Close() cannot call sess.End() mid-write.
func (w *WinTunNIC) WritePacket(pkt []byte) error {
	w.mu.RLock()
	defer w.mu.RUnlock()

	if w.closed || w.adapter == nil {
		return errors.New("wintun closed")
	}
	dst, err := w.session.AllocateSendPacket(len(pkt))
	if err != nil {
		return err
	}
	copy(dst, pkt)
	w.session.SendPacket(dst)
	return nil
}

// Info returns the active adapter configuration.
func (w *WinTunNIC) Info() core.NICInfo {
	w.mu.RLock()
	defer w.mu.RUnlock()
	return w.info
}

// Close stops the WinTun session and destroys the adapter cleanly.
func (w *WinTunNIC) Close() error {
	w.mu.Lock()
	if w.closed {
		w.mu.Unlock()
		return nil
	}
	w.closed = true
	sess := w.session
	adapter := w.adapter
	w.adapter = nil
	w.mu.Unlock()

	if adapter != nil {
		sess.End()
		return adapter.Close()
	}
	return nil
}
