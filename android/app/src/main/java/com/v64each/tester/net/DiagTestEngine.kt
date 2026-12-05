package com.v64each.tester.net

import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import kotlinx.serialization.Serializable
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import java.io.BufferedReader
import java.io.InputStreamReader
import java.net.Inet4Address
import java.net.Inet6Address
import java.net.InetSocketAddress
import java.net.StandardProtocolFamily
import java.nio.ByteBuffer
import java.nio.channels.DatagramChannel
import java.nio.channels.ServerSocketChannel
import java.nio.channels.SocketChannel
import java.security.SecureRandom
import java.time.Instant
import java.util.concurrent.atomic.AtomicLong

/** Live counters for the on-device test server (mirrors Go `diagtest.ServerStatus`). */
data class TestServerStatus(
    val running: Boolean = false,
    val listenV6: String = "",
    val port: Int = 0,
    val tcpHits: Long = 0,
    val udpHits: Long = 0,
    val lastClient: String = "",
) {
    val endpoint: String get() = if (running && port != 0) "[$listenV6]:$port" else ""
    val tncCommand: String get() = if (running && port != 0) "Test-NetConnection -ComputerName $listenV6 -Port $port" else ""
}

/** Plaintext TCP greeting written by Go `diagtest.handleTCPConn`. */
@Serializable
data class TcpGreeting(
    val ok: Boolean,
    val service: String,
    @kotlinx.serialization.SerialName("your_addr") val yourAddr: String,
    @kotlinx.serialization.SerialName("server_addr") val serverAddr: String,
    val ts: String,
)

/** Result of probing a remote TCP+UDP test endpoint (mirrors Go `diagtest.ProbeReport`). */
data class ProbeReport(
    val target: String,
    val tcpOk: Boolean,
    val tcpRttMs: Double,
    val tcpBannerOk: Boolean,
    val tcpError: String,
    val observedTcpEndpoint: String,
    val udpSent: Int,
    val udpReceived: Int,
    val udpLossPct: Double,
    val udpMinMs: Double,
    val udpAvgMs: Double,
    val udpMaxMs: Double,
    val udpJitterMs: Double,
    val observedUdpEndpoint: String,
    val verdict: String,
    val suggestions: List<String>,
)

/**
 * Mode A: TCP6 + UDP6 plaintext test server / client, wire-compatible with PC `v6lan test-server`
 * and `v6lan test-peer` (internal/diagtest/diagtest.go).
 *
 *   TCP: accept -> write one JSON line `{"ok":true,"service":"v6_4each-test","your_addr":..,"server_addr":..,"ts":RFC3339}\n`
 *   UDP: "V6E_PING:<hexNonce>"  ->  "V6E_PONG|<hexNonce>|<remoteIPPort>"
 */
class DiagTestEngine(private val scope: CoroutineScope) {
    private val json = Json { encodeDefaults = true }
    private val rng = SecureRandom()

    // Server state
    @Volatile private var tcpCh: ServerSocketChannel? = null
    @Volatile private var udpCh: DatagramChannel? = null
    private var acceptJob: Job? = null
    private var udpJob: Job? = null
    private val tcpHits = AtomicLong()
    private val udpHits = AtomicLong()
    @Volatile private var lastClient: String = ""
    @Volatile private var running: Boolean = false
    @Volatile private var listenV6: String = ""
    @Volatile private var boundPort: Int = 0

    fun status(): TestServerStatus = TestServerStatus(running, listenV6, boundPort, tcpHits.get(), udpHits.get(), lastClient)

    /**
     * Binds TCP6 + UDP6 on the same random safe high port bound explicitly to [bindV6].
     * Tries up to 16 ports (Go: attempts=16 when port==0). Returns status or throws.
     */
    fun startServer(bindV6: Inet6Address, preferredPort: Int = 0): TestServerStatus {
        stopServer()
        var lastErr: Exception? = null
        val attempts = if (preferredPort == 0) 16 else 1
        for (i in 0 until attempts) {
            val cand = if (preferredPort != 0) preferredPort else IPv6Inspector.randomSafePort()
            val tcp = ServerSocketChannel.open()
            val tErr = try { tcp.bind(InetSocketAddress(bindV6, cand)); null } catch (e: Exception) { try { tcp.close() } catch (_: Exception) {}; e }
            if (tErr != null) { lastErr = tErr; continue }
            val port = (tcp.localAddress as InetSocketAddress).port
            val udp = DatagramChannel.open(StandardProtocolFamily.INET6)
            val uErr = try { udp.bind(InetSocketAddress(bindV6, port)); udp.configureBlocking(true); null } catch (e: Exception) { try { udp.close() } catch (_: Exception) {}; try { tcp.close() } catch (_: Exception) {}; e }
            if (uErr != null) { lastErr = uErr; continue }
            tcp.configureBlocking(true)
            tcpCh = tcp; udpCh = udp
            listenV6 = bindV6.hostAddress?.substringBefore('%') ?: ""
            boundPort = port
            tcpHits.set(0); udpHits.set(0); lastClient = ""
            running = true
            acceptJob = scope.launch(Dispatchers.IO) { acceptLoop(tcp) }
            udpJob = scope.launch(Dispatchers.IO) { udpLoop(udp) }
            return status()
        }
        throw lastErr ?: IllegalStateException("cannot bind test server port")
    }

    fun stopServer() {
        running = false
        acceptJob?.cancel(); acceptJob = null
        udpJob?.cancel(); udpJob = null
        try { tcpCh?.close() } catch (_: Exception) {}
        try { udpCh?.close() } catch (_: Exception) {}
        tcpCh = null; udpCh = null
        boundPort = 0; listenV6 = ""
    }

    private suspend fun acceptLoop(tcp: ServerSocketChannel) {
        while (running && tcp.isOpen) {
            val client: SocketChannel = try { tcp.accept() } catch (e: Exception) { if (running) continue else break } ?: continue
            scope.launch(Dispatchers.IO) { handleTcp(client) }
        }
    }

    /** Writes the greeting line then drains for 250 ms (Go `handleTCPConn`). */
    private fun handleTcp(c: SocketChannel) {
        try {
            c.configureBlocking(true)
            c.socket().soTimeout = 2000
            val remote = c.remoteAddress as? InetSocketAddress
            tcpHits.incrementAndGet()
            lastClient = remote?.toString()?.removePrefix("/") ?: ""
            val g = TcpGreeting(
                ok = true, service = "v6_4each-test",
                yourAddr = fmtAddrPort(remote), serverAddr = fmtAddrPort(c.localAddress as? InetSocketAddress),
                ts = Instant.now().toString(),
            )
            c.write(ByteBuffer.wrap((json.encodeToString(g) + "\n").toByteArray(Charsets.UTF_8)))
            c.socket().soTimeout = 250
            try { c.read(ByteBuffer.allocate(128)) } catch (_: Exception) {}
        } catch (_: Exception) {
        } finally { try { c.close() } catch (_: Exception) {} }
    }

    /** Go `serveUDP`: rate-limited (120/s) echo with nonce validation. */
    private suspend fun udpLoop(udp: DatagramChannel) {
        val buf = ByteBuffer.allocate(512)
        var windowStart = System.currentTimeMillis()
        var windowCount = 0
        while (running && udp.isOpen) {
            buf.clear()
            val from = try { udp.receive(buf) as? InetSocketAddress } catch (e: Exception) { if (running) continue else break } ?: continue
            val now = System.currentTimeMillis()
            if (now - windowStart >= 1000) { windowStart = now; windowCount = 0 }
            windowCount++
            if (windowCount > 120) continue            // anti-amplification
            val n = buf.position()
            if (n == 0 || n > 256) continue
            val pkt = ByteArray(n)
            buf.flip(); buf.get(pkt)
            val text = String(pkt, Charsets.UTF_8)
            if (!text.startsWith(PING_MAGIC)) continue
            val nonce = text.removePrefix(PING_MAGIC).trim()
            if (nonce.isEmpty() || nonce.length > 64) continue
            udpHits.incrementAndGet()
            lastClient = fmtAddrPort(from)
            val resp = "$PONG_MAGIC$nonce|${fmtAddrPort(from)}"
            try { udp.send(ByteBuffer.wrap(resp.toByteArray(Charsets.UTF_8)), from) } catch (_: Exception) {}
        }
    }

    // ------------------------------------------------------------------
    // Client side: probe a remote test endpoint (Go `ProbeEndpoint`)
    // ------------------------------------------------------------------

    suspend fun probeEndpoint(localBindV6: Inet6Address?, target: String, count: Int = 10): ProbeReport = withContext(Dispatchers.IO) {
        val n = count.coerceIn(1, 20)
        val parsed = EndpointParse.parse(target)
            ?: return@withContext ProbeReport(target, false, 0.0, false, "地址格式应为 [IPv6]:端口", "", n, 0, 100.0, 0.0, 0.0, 0.0, 0.0, "", "地址无法解析", listOf("请输入如 [2408:...]:38800"))
        val isV6 = parsed.first is Inet6Address
        val rep = ProbeReport(target, false, 0.0, false, "", "", n, 0, 0.0, 0.0, 0.0, 0.0, 0.0, "", "", emptyList())

        // 1) TCP connect (2.5 s) + read greeting (600 ms) — equivalent to Test-NetConnection -Port
        var tcp = ProbeReport(target, false, 0.0, false, "", "", n, 0, 0.0, 0.0, 0.0, 0.0, 0.0, "", "", emptyList())
        val t0 = System.nanoTime()
        val ch = SocketChannel.open()
        try {
            if (isV6 && localBindV6 != null && !parsed.first.isLoopbackAddress) {
                ch.bind(InetSocketAddress(localBindV6, 0))
            }
            ch.configureBlocking(false)
            val connected = ch.connect(InetSocketAddress(parsed.first, parsed.second))
            if (!connected) {
                val deadline = System.currentTimeMillis() + 2500
                while (!ch.finishConnect()) {
                    if (System.currentTimeMillis() > deadline) throw java.net.SocketTimeoutException("connect timed out (2500ms)")
                    Thread.sleep(10)
                }
            }
            ch.configureBlocking(true)
            tcp = tcp.copy(tcpOk = true, tcpRttMs = (System.nanoTime() - t0) / 1_000_000.0)
            ch.socket().soTimeout = 600
            val reader = BufferedReader(InputStreamReader(java.nio.channels.Channels.newInputStream(ch), Charsets.UTF_8))
            val line = reader.readLine()
            if (line != null) {
                runCatching { json.decodeFromString<TcpGreeting>(line) }.getOrNull()?.let { g ->
                    if (g.ok) tcp = tcp.copy(tcpBannerOk = true, observedTcpEndpoint = g.yourAddr)
                }
            }
        } catch (e: Exception) {
            tcp = tcp.copy(tcpError = e.message ?: e.javaClass.simpleName)
        } finally { try { ch.close() } catch (_: Exception) {} }

        // 2) UDP echo burst (900 ms per probe, 70 ms gap)
        val rtts = ArrayList<Double>(n)
        var observedUdp = ""
        val uc = DatagramChannel.open(if (isV6) StandardProtocolFamily.INET6 else StandardProtocolFamily.INET)
        try {
            if (isV6 && localBindV6 != null && !parsed.first.isLoopbackAddress) uc.bind(InetSocketAddress(localBindV6, 0))
            uc.connect(InetSocketAddress(parsed.first, parsed.second))
            uc.configureBlocking(false)
            val buf = ByteBuffer.allocate(512)
            for (i in 0 until n) {
                val nb = ByteArray(6).also { rng.nextBytes(it) }
                val nonce = nb.joinToString("") { "%02x".format(it) }
                val msg = "$PING_MAGIC$nonce"
                val sendAt = System.nanoTime()
                uc.send(ByteBuffer.wrap(msg.toByteArray(Charsets.UTF_8)), null)
                val deadline = sendAt + 900 * 1_000_000L
                loop@ while (System.nanoTime() < deadline) {
                    buf.clear()
                    val got = uc.receive(buf)
                    if (got == null) { Thread.sleep(5); continue }
                    val rn = buf.position()
                    val rpkt = ByteArray(rn)
                    buf.flip(); buf.get(rpkt)
                    val txt = String(rpkt, Charsets.UTF_8)
                    if (!txt.startsWith(PONG_MAGIC)) continue
                    val parts = txt.removePrefix(PONG_MAGIC).split("|", limit = 2)
                    if (parts[0] != nonce) continue
                    rtts += (System.nanoTime() - sendAt) / 1_000_000.0
                    if (parts.size == 2 && observedUdp.isEmpty()) observedUdp = parts[1]
                    break@loop
                }
                if (i + 1 < n) Thread.sleep(70)
            }
        } catch (_: Exception) {
        } finally { try { uc.close() } catch (_: Exception) {} }

        var minMs = 0.0; var maxMs = 0.0; var sum = 0.0; var jit = 0.0; var prev = 0.0
        rtts.forEachIndexed { idx, r ->
            if (idx == 0 || r < minMs) minMs = r
            if (r > maxMs) maxMs = r
            sum += r
            if (idx > 0) jit += kotlin.math.abs(r - prev)
            prev = r
        }
        val avg = if (rtts.isNotEmpty()) sum / rtts.size else 0.0
        val jitter = if (rtts.size > 1) jit / (rtts.size - 1) else 0.0
        val loss = (n - rtts.size).toDouble() / n * 100.0

        val (verdict, sugg) = when {
            tcp.tcpOk && rtts.isNotEmpty() && loss == 0.0 ->
                "TCP + UDP 全通 ✓（TCP %.1fms · UDP 平均 %.1fms）".format(tcp.tcpRttMs, avg) to
                    listOf("目标入站开放、UDP 高位端口畅通，双方可直接 P2P 联机（若另一人 NAT 受限，该节点也可作为同房中继）。")
            tcp.tcpOk && rtts.isNotEmpty() ->
                "TCP 通、UDP 存在丢包 %.0f%%（平均 %.1fms）".format(loss, avg) to
                    listOf("端到端可达，但当前网络存在 UDP 波动，建议改用有线网或靠近路由器。")
            tcp.tcpOk ->
                "TCP 可达 (%.1fms)，但 UDP 回声无响应".format(tcp.tcpRttMs) to
                    listOf("若目标运行的是 v6_4Each 测试服务，请检查双方防火墙或运营商是否拦截了入站 UDP。", "若目标是普通外部 TCP 端口（无 UDP Echo 服务），TCP 成功即可证明 IPv6 路由可达。")
            rtts.isNotEmpty() ->
                "UDP 全通（%.1fms），TCP 端口不可达".format(avg) to
                    listOf("游戏走 UDP，满足联机前提；Test-NetConnection 仅测 TCP 所以可能显示失败，但游戏实际可通。")
            else ->
                "TCP 与 UDP 直连入站均受阻" to
                    listOf("目标大概率位于开启入站拦截的光猫/路由器后（属于常见家用 IPv6 防火墙策略）。", "单向主动入站被拦截，请改用「v6e 打洞」页进行 v6e:// 同步打洞测试。")
        }
        ProbeReport(target, tcp.tcpOk, tcp.tcpRttMs, tcp.tcpBannerOk, tcp.tcpError, tcp.observedTcpEndpoint,
            n, rtts.size, loss, minMs, avg, maxMs, jitter, observedUdp, verdict, sugg)
    }

    companion object {
        const val PING_MAGIC = "V6E_PING:"
        const val PONG_MAGIC = "V6E_PONG|"

        /** Formats an address the way Go `net.UDPAddr.String()` does: "[v6]:port" / "v4:port". */
        fun fmtAddrPort(sa: InetSocketAddress?): String {
            if (sa == null) return ""
            val a = sa.address
            return if (a is Inet6Address) "[${a.hostAddress?.substringBefore('%')}]:${sa.port}" else "${a.hostAddress}:${sa.port}"
        }
    }
}

/** Minimal "[v6]:port" / "v4:port" parser mirroring Go `netip.ParseAddrPort` acceptance. */
object EndpointParse {
    fun parse(s: String): Pair<java.net.InetAddress, Int>? {
        val t = s.trim()
        val (host, port) = if (t.startsWith("[")) {
            val c = t.indexOf(']'); if (c < 0) return null
            t.substring(1, c) to (if (t.length > c + 1 && t[c + 1] == ':') t.substring(c + 2) else return null)
        } else {
            val c = t.lastIndexOf(':'); if (c < 0) return null
            t.substring(0, c) to t.substring(c + 1)
        }
        val p = port.toIntOrNull() ?: return null
        if (p !in 1..65535) return null
        val a = try { java.net.InetAddress.getByName(host) } catch (e: Exception) { return null }
        return a to p
    }
}
