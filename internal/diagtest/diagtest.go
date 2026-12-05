package diagtest

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"v6_4each/internal/obs"
)

const (
	pingMagic = "V6E_PING:"
	pongMagic = "V6E_PONG|"

	safePortMin = 32768
	safePortMax = 59999
)

// ServerStatus reports the live state of the built-in IPv6 TCP+UDP connectivity test server.
type ServerStatus struct {
	Running     bool      `json:"running"`
	ListenV6    string    `json:"listen_v6"`
	ListenVIP   string    `json:"listen_vip,omitempty"`
	ListenVIPOK bool      `json:"listen_vip_ok"`
	Port        uint16    `json:"port"`
	TCPHits     uint64    `json:"tcp_hits"`
	UDPHits     uint64    `json:"udp_hits"`
	LastClient  string    `json:"last_client,omitempty"`
	TNCCommand  string    `json:"tnc_command,omitempty"`
	VNCCommand  string    `json:"vip_tnc_command,omitempty"`
	StartedAt   time.Time `json:"started_at,omitempty"`
}

// ProbeReport summarizes an external TCP+UDP reachability and latency check against a peer test server.
type ProbeReport struct {
	Target              string   `json:"target"`
	Network             string   `json:"network"`
	TCPOK               bool     `json:"tcp_ok"`
	TCPRTTMs            float64  `json:"tcp_rtt_ms"`
	TCPBannerOK         bool     `json:"tcp_banner_ok"`
	TCPError            string   `json:"tcp_error,omitempty"`
	ObservedTCPEndpoint string   `json:"observed_tcp_endpoint,omitempty"`
	UDPSent             int      `json:"udp_sent"`
	UDPReceived         int      `json:"udp_received"`
	UDPLossPct          float64  `json:"udp_loss_pct"`
	UDPMinMs            float64  `json:"udp_min_ms"`
	UDPAvgMs            float64  `json:"udp_avg_ms"`
	UDPMaxMs            float64  `json:"udp_max_ms"`
	UDPJitterMs         float64  `json:"udp_jitter_ms"`
	ObservedUDPEndpoint string   `json:"observed_udp_endpoint,omitempty"`
	Verdict             string   `json:"verdict"`
	Suggestions         []string `json:"suggestions"`
	ProbedAt            time.Time `json:"probed_at"`
}

type tcpGreeting struct {
	OK         bool   `json:"ok"`
	Service    string `json:"service"`
	YourAddr   string `json:"your_addr"`
	ServerAddr string `json:"server_addr"`
	TS         string `json:"ts"`
}

// Manager hosts an opt-in, rate-limited dual-protocol (TCP+UDP) IPv6 connectivity test service
// compatible with Windows Test-NetConnection and the v6_4Each client endpoint probe.
type Manager struct {
	hub *obs.Hub
	log *slog.Logger

	mu          sync.RWMutex
	running     bool
	listenV6    string
	listenVIP   string
	listenVIPOK bool
	port        uint16
	lastClient  string
	startedAt   time.Time
	closers     []func() error
	tcpHits     atomic.Uint64
	udpHits     atomic.Uint64
	sem         chan struct{}
}

// NewManager creates a connectivity test server/client manager.
func NewManager(hub *obs.Hub) *Manager {
	return &Manager{
		hub: hub,
		log: hub.Component("diagtest"),
		sem: make(chan struct{}, 16),
	}
}

func isReservedOrNoisyPort(p uint16) bool {
	if p == 51820 || p == 51821 || p == 4500 || p == 3478 || p == 5353 {
		return true
	}
	if p == 500 || p == 1701 || p == 1723 || p == 1194 {
		return true
	}
	return false
}

func randomSafePort() uint16 {
	var b [2]byte
	_, _ = rand.Read(b[:])
	span := uint32(safePortMax - safePortMin + 1)
	for i := 0; i < 8; i++ {
		p := uint16(safePortMin + uint32(binary.BigEndian.Uint16(b[:]))%span)
		if !isReservedOrNoisyPort(p) {
			return p
		}
		_, _ = rand.Read(b[:])
	}
	return 43127
}

// StartServer starts TCP+UDP test listeners on bindV6:port (port 0 picks a random high port
// bound identically on both TCP6 and UDP6). If bindVIP is valid, also tries binding the virtual LAN IP.
func (m *Manager) StartServer(ctx context.Context, bindV6 netip.Addr, port uint16, bindVIP netip.Addr) (ServerStatus, error) {
	if !bindV6.IsValid() || !bindV6.Is6() {
		return ServerStatus{}, fmt.Errorf("需要有效的本地全局 IPv6 地址，当前: %v", bindV6)
	}
	_ = m.StopServer()

	attempts := 1
	if port == 0 {
		attempts = 16
	}

	var tcpLn *net.TCPListener
	var udpConn *net.UDPConn
	var chosenPort uint16
	var lastErr error

	for i := 0; i < attempts; i++ {
		cand := port
		if cand == 0 {
			cand = randomSafePort()
		}
		tcpAddr := &net.TCPAddr{IP: net.ParseIP(bindV6.String()), Port: int(cand)}
		ln, err := net.ListenTCP("tcp6", tcpAddr)
		if err != nil {
			lastErr = err
			continue
		}
		actualPort := uint16(ln.Addr().(*net.TCPAddr).Port)
		udpAddr := &net.UDPAddr{IP: net.ParseIP(bindV6.String()), Port: int(actualPort)}
		uc, err := net.ListenUDP("udp6", udpAddr)
		if err != nil {
			_ = ln.Close()
			lastErr = err
			continue
		}
		tcpLn = ln
		udpConn = uc
		chosenPort = actualPort
		break
	}
	if tcpLn == nil || udpConn == nil {
		return ServerStatus{}, fmt.Errorf("无法绑定 IPv6 测试服务端口: %w", lastErr)
	}

	closers := []func() error{tcpLn.Close, udpConn.Close}

	// Best-effort virtual LAN listener so peers inside 10.66.0.0/16 can also run Test-NetConnection 10.66.x.x -Port p.
	vipStr := ""
	vipOK := false
	if bindVIP.IsValid() && bindVIP.Is4() {
		vipStr = bindVIP.String()
		if vLn, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.ParseIP(vipStr), Port: int(chosenPort)}); err == nil {
			if vUC, err2 := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP(vipStr), Port: int(chosenPort)}); err2 == nil {
				vipOK = true
				closers = append(closers, vLn.Close, vUC.Close)
				go m.serveTCP(ctx, vLn)
				go m.serveUDP(ctx, vUC)
			} else {
				_ = vLn.Close()
			}
		}
	}

	m.tcpHits.Store(0)
	m.udpHits.Store(0)

	m.mu.Lock()
	m.running = true
	m.listenV6 = bindV6.String()
	m.listenVIP = vipStr
	m.listenVIPOK = vipOK
	m.port = chosenPort
	m.lastClient = ""
	m.startedAt = time.Now()
	m.closers = closers
	m.mu.Unlock()

	go m.serveTCP(ctx, tcpLn)
	go m.serveUDP(ctx, udpConn)

	m.log.Info("connectivity test server started",
		"bind_v6", bindV6.String(),
		"port", chosenPort,
		"bind_vip", vipStr,
		"vip_ok", vipOK,
	)
	return m.Status(), nil
}

// StopServer shuts down all active test listeners.
func (m *Manager) StopServer() error {
	m.mu.Lock()
	closers := m.closers
	wasRunning := m.running
	m.running = false
	m.closers = nil
	m.listenVIPOK = false
	m.port = 0
	m.mu.Unlock()

	for _, c := range closers {
		_ = c()
	}
	if wasRunning {
		m.log.Info("connectivity test server stopped")
	}
	return nil
}

// Status returns a snapshot of the test server state.
func (m *Manager) Status() ServerStatus {
	m.mu.RLock()
	defer m.mu.RUnlock()
	st := ServerStatus{
		Running:     m.running,
		ListenV6:    m.listenV6,
		ListenVIP:   m.listenVIP,
		ListenVIPOK: m.listenVIPOK,
		Port:        m.port,
		TCPHits:     m.tcpHits.Load(),
		UDPHits:     m.udpHits.Load(),
		LastClient:  m.lastClient,
		StartedAt:   m.startedAt,
	}
	if m.running && m.listenV6 != "" && m.port != 0 {
		st.TNCCommand = fmt.Sprintf("Test-NetConnection -ComputerName %s -Port %d", m.listenV6, m.port)
	}
	if m.running && m.listenVIPOK && m.listenVIP != "" && m.port != 0 {
		st.VNCCommand = fmt.Sprintf("Test-NetConnection -ComputerName %s -Port %d", m.listenVIP, m.port)
	}
	return st
}

func (m *Manager) serveTCP(ctx context.Context, ln *net.TCPListener) {
	for {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		select {
		case <-ctx.Done():
			_ = conn.Close()
			return
		case m.sem <- struct{}{}:
			go func(c net.Conn) {
				defer func() {
					<-m.sem
					_ = c.Close()
				}()
				m.handleTCPConn(c)
			}(conn)
		default:
			_ = conn.Close()
		}
	}
}

func (m *Manager) handleTCPConn(c net.Conn) {
	remote := c.RemoteAddr().String()
	m.tcpHits.Add(1)
	m.mu.Lock()
	m.lastClient = remote
	m.mu.Unlock()

	_ = c.SetDeadline(time.Now().Add(2 * time.Second))
	msg := tcpGreeting{
		OK:         true,
		Service:    "v6_4each-test",
		YourAddr:   remote,
		ServerAddr: c.LocalAddr().String(),
		TS:         time.Now().UTC().Format(time.RFC3339Nano),
	}
	line, _ := json.Marshal(msg)
	line = append(line, '\n')
	_, _ = c.Write(line)

	// Drain any optional single-line request briefly so interactive nc clients also read cleanly.
	_ = c.SetReadDeadline(time.Now().Add(250 * time.Millisecond))
	var buf [128]byte
	_, _ = c.Read(buf[:])
}

func (m *Manager) serveUDP(ctx context.Context, uc *net.UDPConn) {
	buf := make([]byte, 512)
	windowStart := time.Now()
	windowCount := 0
	for {
		if ctx.Err() != nil {
			return
		}
		n, remote, err := uc.ReadFromUDP(buf)
		if err != nil {
			return
		}
		now := time.Now()
		if now.Sub(windowStart) >= time.Second {
			windowStart = now
			windowCount = 0
		}
		windowCount++
		if windowCount > 120 {
			continue // Anti-amplification / anti-flood guard
		}
		if n == 0 || n > 256 {
			continue
		}
		text := string(buf[:n])
		if !strings.HasPrefix(text, pingMagic) {
			continue
		}
		nonce := strings.TrimSpace(strings.TrimPrefix(text, pingMagic))
		if len(nonce) == 0 || len(nonce) > 64 {
			continue
		}
		m.udpHits.Add(1)
		m.mu.Lock()
		m.lastClient = remote.String()
		m.mu.Unlock()
		resp := fmt.Sprintf("%s%s|%s", pongMagic, nonce, remote.String())
		_, _ = uc.WriteToUDP([]byte(resp), remote)
	}
}

// ProbeEndpoint runs a combined TCP + UDP Echo reachability and latency check against target ([v6]:port or v4:port).
func (m *Manager) ProbeEndpoint(ctx context.Context, localBindV6 netip.Addr, target string, count int) (ProbeReport, error) {
	target = strings.TrimSpace(target)
	if target == "" {
		return ProbeReport{}, errors.New("请输入要测试的目标地址，格式如 [2408:...]:38800 或 10.66.0.1:38800")
	}
	ap, err := netip.ParseAddrPort(target)
	if err != nil {
		return ProbeReport{}, fmt.Errorf("地址格式应为 [IPv6]:端口 或 IPv4:端口 (%w)", err)
	}
	if count <= 0 {
		count = 6
	}
	if count > 20 {
		count = 20
	}

	netType := "udp4"
	tcpNet := "tcp4"
	if ap.Addr().Is6() {
		netType = "udp6"
		tcpNet = "tcp6"
	}

	rep := ProbeReport{
		Target:   ap.String(),
		Network:  tcpNet + "+" + netType,
		UDPSent:  count,
		ProbedAt: time.Now(),
	}

	// 1. TCP reachability + JSON greeting inspection (equivalent to Test-NetConnection -Port)
	var tcpDialer net.Dialer
	tcpDialer.Timeout = 2500 * time.Millisecond
	if ap.Addr().Is6() && localBindV6.IsValid() && localBindV6.Is6() && !ap.Addr().IsLoopback() && !localBindV6.IsLoopback() {
		tcpDialer.LocalAddr = &net.TCPAddr{IP: net.ParseIP(localBindV6.String()), Port: 0}
	}
	t0 := time.Now()
	tConn, tcpErr := tcpDialer.DialContext(ctx, tcpNet, ap.String())
	if tcpErr != nil {
		rep.TCPError = tcpErr.Error()
	} else {
		rep.TCPOK = true
		rep.TCPRTTMs = float64(time.Since(t0).Microseconds()) / 1000.0
		_ = tConn.SetReadDeadline(time.Now().Add(600 * time.Millisecond))
		line, err := bufio.NewReader(tConn).ReadBytes('\n')
		if err == nil {
			var g tcpGreeting
			if json.Unmarshal(line, &g) == nil && g.OK {
				rep.TCPBannerOK = true
				rep.ObservedTCPEndpoint = g.YourAddr
			}
		}
		_ = tConn.Close()
	}

	// 2. UDP Echo burst
	var localUDP *net.UDPAddr
	if ap.Addr().Is6() && localBindV6.IsValid() && localBindV6.Is6() && !ap.Addr().IsLoopback() && !localBindV6.IsLoopback() {
		localUDP = &net.UDPAddr{IP: net.ParseIP(localBindV6.String()), Port: 0}
	}
	remoteUDP := &net.UDPAddr{IP: net.ParseIP(ap.Addr().String()), Port: int(ap.Port())}
	uc, err := net.DialUDP(netType, localUDP, remoteUDP)
	if err == nil {
		defer uc.Close()
		rtts := make([]float64, 0, count)
		buf := make([]byte, 512)
		for i := 0; i < count; i++ {
			if ctx.Err() != nil {
				break
			}
			var nb [6]byte
			_, _ = rand.Read(nb[:])
			nonce := hex.EncodeToString(nb[:])
			msg := pingMagic + nonce

			sendAt := time.Now()
			if _, werr := uc.Write([]byte(msg)); werr != nil {
				continue
			}
			_ = uc.SetReadDeadline(time.Now().Add(900 * time.Millisecond))
			for {
				rn, rerr := uc.Read(buf)
				if rerr != nil {
					break
				}
				txt := string(buf[:rn])
				if !strings.HasPrefix(txt, pongMagic) {
					continue
				}
				parts := strings.SplitN(strings.TrimPrefix(txt, pongMagic), "|", 2)
				if parts[0] != nonce {
					continue
				}
				rtts = append(rtts, float64(time.Since(sendAt).Microseconds())/1000.0)
				if len(parts) == 2 && rep.ObservedUDPEndpoint == "" {
					rep.ObservedUDPEndpoint = parts[1]
				}
				break
			}

			if i+1 < count && ctx.Err() == nil {
				time.Sleep(70 * time.Millisecond)
			}
		}

		rep.UDPReceived = len(rtts)
		rep.UDPLossPct = float64(rep.UDPSent-rep.UDPReceived) / float64(rep.UDPSent) * 100.0
		var sum, prev, jitterSum float64
		for i, r := range rtts {
			if i == 0 || r < rep.UDPMinMs {
				rep.UDPMinMs = r
			}
			if r > rep.UDPMaxMs {
				rep.UDPMaxMs = r
			}
			sum += r
			if i > 0 {
				jitterSum += math.Abs(r - prev)
			}
			prev = r
		}
		if len(rtts) > 0 {
			rep.UDPAvgMs = sum / float64(len(rtts))
		}
		if len(rtts) > 1 {
			rep.UDPJitterMs = jitterSum / float64(len(rtts)-1)
		}
	}

	switch {
	case rep.TCPOK && rep.UDPReceived > 0 && rep.UDPLossPct == 0:
		rep.Verdict = fmt.Sprintf("TCP + UDP 全通 ✓（TCP %.1fms · UDP 平均 %.1fms）", rep.TCPRTTMs, rep.UDPAvgMs)
		rep.Suggestions = []string{"目标入站开放、UDP 高位端口畅通，双方可直接 P2P 联机（若另一人 NAT 受限，该节点也可作为同房中继）。"}
	case rep.TCPOK && rep.UDPReceived > 0:
		rep.Verdict = fmt.Sprintf("TCP 通、UDP 存在丢包 %.0f%%（平均 %.1fms）", rep.UDPLossPct, rep.UDPAvgMs)
		rep.Suggestions = []string{"端到端可达，但当前网络存在 UDP 波动，建议改用有线网或靠近路由器。"}
	case rep.TCPOK && rep.UDPReceived == 0:
		rep.Verdict = fmt.Sprintf("TCP 可达 (%.1fms)，但 UDP 回声无响应", rep.TCPRTTMs)
		rep.Suggestions = []string{
			"若目标运行的是 v6_4Each 测试服务，请检查双方防火墙或运营商是否拦截了入站 UDP。",
			"若目标是普通外部 TCP 端口（无 UDP Echo 服务），TCP 成功即可证明 IPv6 路由可达。",
		}
	case !rep.TCPOK && rep.UDPReceived > 0:
		rep.Verdict = fmt.Sprintf("UDP 全通（%.1fms），TCP 端口不可达", rep.UDPAvgMs)
		rep.Suggestions = []string{"游戏走 UDP，满足联机前提；Test-NetConnection 仅测 TCP 所以可能显示失败，但游戏实际可通。"}
	default:
		rep.Verdict = "TCP 与 UDP 直连入站均受阻"
		rep.Suggestions = []string{
			"目标大概率位于开启入站拦截的光猫/路由器后（属于常见家用 IPv6 防火墙策略）。",
			"日常联机请勿仅靠单向连接：请双方在「联机大厅」交换 v6e:// 加入码，由引擎自动执行 SPI 同步双向打洞。",
		}
	}

	m.log.Info("probed external test endpoint",
		"target", rep.Target,
		"tcp_ok", rep.TCPOK,
		"udp_rx", rep.UDPReceived,
		"udp_sent", rep.UDPSent,
		"avg_ms", rep.UDPAvgMs,
	)
	return rep, nil
}
