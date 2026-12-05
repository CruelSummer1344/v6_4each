package com.v64each.tester

import android.app.Application
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.net.Network
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import com.v64each.tester.net.DiagTestEngine
import com.v64each.tester.net.IPv6Inspector
import com.v64each.tester.net.LocalNetworkState
import com.v64each.tester.net.NetKind
import com.v64each.tester.net.ProbeReport
import com.v64each.tester.net.StunResult
import com.v64each.tester.net.TestServerStatus
import com.v64each.tester.wire.FrameCodec
import com.v64each.tester.wire.JoinCodeCodec
import com.v64each.tester.wire.JoinCodeException
import com.v64each.tester.wire.MatrixCell
import com.v64each.tester.wire.PeerDescriptor
import com.v64each.tester.wire.PeerState
import com.v64each.tester.wire.PingReport
import com.v64each.tester.wire.PunchListener
import com.v64each.tester.wire.PunchSession
import com.v64each.tester.wire.PunchTimings
import com.v64each.tester.wire.SessionCrypto
import com.v64each.tester.wire.UpsertResult
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import java.net.Inet6Address
import java.time.LocalTime
import java.time.format.DateTimeFormatter
import java.util.Base64
import java.util.concurrent.ConcurrentHashMap

data class LogLine(val time: String, val level: String, val tag: String, val msg: String)

data class UiState(
    val net: LocalNetworkState = LocalNetworkState.EMPTY,
    val probing: Boolean = false,
    val stun: StunResult? = null,
    val server: TestServerStatus = TestServerStatus(),
    val probeTarget: String = "",
    val probingRemote: Boolean = false,
    val probeReport: ProbeReport? = null,
    val nickname: String = "Android-5G",
    val vip: String = "10.66.0.2",
    val punchRunning: Boolean = false,
    val localJoinCode: String = "",
    val localEndpoint: String = "",
    val peerInput: String = "",
    val peers: List<PeerState> = emptyList(),
    val lastPing: PingReport? = null,
    val pinging: Boolean = false,
    val matrixRows: List<MatrixCell> = emptyList(),
    val matrixRunning: Boolean = false,
    val vipSuggest: String = "",
    val vipSuggestFrom: String = "",
    val vipSuggestReason: String = "",
    val logs: List<LogLine> = emptyList(),
    val logFilter: String = "ALL",
)

class MainViewModel(app: Application) : AndroidViewModel(app) {

    private val prefs = app.getSharedPreferences("v6tester_prefs", Context.MODE_PRIVATE)
    private val _state = MutableStateFlow(
        UiState(
            nickname = prefs.getString("nickname", "Android-5G") ?: "Android-5G",
            vip = prefs.getString("vip", "10.66.0.2") ?: "10.66.0.2",
        )
    )
    val state: StateFlow<UiState> = _state.asStateFlow()

    private val vmListener = object : PunchListener {
        override fun onLog(level: String, tag: String, message: String) = log(level, tag, message)
        override fun onPeerStateChanged(peer: PeerState) {
            peerSnapshots[peer.peerId] = peer
            publishPeers()
        }
        override fun onPunchAck(peerId: String, rttMs: Double, endpoint: String) {}
        override fun onPingReport(peerId: String, report: PingReport) { _state.update { it.copy(lastPing = report) } }
        override fun onVIPSuggested(suggestedVip: String, fromName: String, reason: String) {
            _state.update { it.copy(vipSuggest = suggestedVip, vipSuggestFrom = fromName, vipSuggestReason = reason) }
        }
        override fun onMatrixRows(rows: List<MatrixCell>) {
            _state.update { it.copy(matrixRows = rows) }
        }
    }

    private val diag = DiagTestEngine(viewModelScope)
    private val session = PunchSession(viewModelScope, vmListener)

    private var privKey: ByteArray
    private var pubKey: ByteArray
    private var localPeerId: String
    private var preferredPort: Int = prefs.getInt("last_port", 0)

    private val peerSnapshots = ConcurrentHashMap<String, PeerState>()
    private var netCallback: android.net.ConnectivityManager.NetworkCallback? = null
    private var selectedAddr: Inet6Address? = null
    private var stunPortPreserved: Boolean = false

    init {
        val loaded = loadOrCreateKeys()
        privKey = loaded.first
        pubKey = loaded.second
        // Mirror Go engine.go: PeerID = Base64RawURL(pubKey[0..8]).
        localPeerId = Base64.getUrlEncoder().withoutPadding().encodeToString(pubKey.copyOfRange(0, 8))

        log("INFO", "app", "v6Tester started; id=$localPeerId tag=${FrameCodec.peerTag(pubKey).joinToString("") { "%02x".format(it) }}")
        refreshNetwork()
        registerNetworkCallback()
    }

    private fun loadOrCreateKeys(): Pair<ByteArray, ByteArray> {
        val saved = prefs.getString("priv_key_b64", null)
        if (!saved.isNullOrBlank()) {
            try {
                val raw = Base64.getDecoder().decode(saved)
                if (raw.size == 32) {
                    return raw to SessionCrypto.publicFromPrivate(raw)
                }
            } catch (_: Exception) {}
        }
        val pair = SessionCrypto.generateKeyPair()
        prefs.edit().putString("priv_key_b64", Base64.getEncoder().encodeToString(pair.first)).apply()
        return pair
    }

    fun log(level: String, tag: String, msg: String) {
        val line = LogLine(DateTimeFormatter.ofPattern("HH:mm:ss.SSS").format(LocalTime.now()), level, tag, msg)
        _state.update { it.copy(logs = (it.logs + line).takeLast(600)) }
    }

    private fun publishPeers() {
        _state.update { it.copy(peers = peerSnapshots.values.sortedBy { p -> p.name }) }
    }

    fun setLogFilter(f: String) = _state.update { it.copy(logFilter = f) }
    fun clearLogs() = _state.update { it.copy(logs = emptyList()) }

    fun refreshNetwork() {
        val st = IPv6Inspector.enumerate(getApplication())
        selectedAddr = st.selected?.address
        _state.update { it.copy(net = st) }
        log("INFO", "net", "network=${st.kindLabel} iface=${st.selected?.interfaceName ?: "-"} v6=${st.selected?.text ?: "none"} carrier=${st.selected?.carrierHint ?: "-"}")
        if (st.kind == NetKind.WIFI) {
            log("WARN", "net", "当前正使用 Wi-Fi，如需真测异网防火墙穿透请关闭 Wi-Fi 改用 4G/5G 数据流量")
        }
        runStun()
    }

    fun runStun() {
        val addr = selectedAddr ?: run { _state.update { it.copy(stun = StunResult(false, "", false, false, 0.0, "无全局 IPv6 地址")) }; return }
        _state.update { it.copy(probing = true) }
        viewModelScope.launch(Dispatchers.IO) {
            val r = IPv6Inspector.stunProbe(addr)
            stunPortPreserved = r.portPreserved
            _state.update { it.copy(probing = false, stun = r) }
            if (r.ok) {
                log("INFO", "stun", "mapped=${r.mappedEndpoint} preserved=${r.portPreserved} sameAddr=${r.mappedMatchesLocalAddress} rtt=${"%.1f".format(r.rttMs)}ms")
            } else {
                log("WARN", "stun", "STUN failed: ${r.error}")
            }
        }
    }

    fun toggleTestServer() {
        if (_state.value.server.running) {
            diag.stopServer()
            _state.update { it.copy(server = diag.status()) }
            log("INFO", "diag", "test server stopped")
            return
        }
        val addr = selectedAddr ?: run { log("WARN", "diag", "无全局 IPv6 地址，无法开启测试服务"); return }
        viewModelScope.launch(Dispatchers.IO) {
            try {
                val st = diag.startServer(addr)
                _state.update { it.copy(server = st) }
                log("INFO", "diag", "test server started ${st.endpoint} (TCP6+UDP6)")
            } catch (e: Exception) {
                log("ERROR", "diag", "start test server failed: ${e.message}")
            }
        }
    }

    fun refreshServerStatus() { _state.update { it.copy(server = diag.status()) } }
    fun setProbeTarget(s: String) = _state.update { it.copy(probeTarget = s) }

    fun probeRemote() {
        val target = _state.value.probeTarget.trim()
        if (target.isEmpty()) { log("WARN", "diag", "请输入目标 [IPv6]:端口"); return }
        _state.update { it.copy(probingRemote = true) }
        viewModelScope.launch {
            val r = diag.probeEndpoint(selectedAddr, target, count = 10)
            _state.update { it.copy(probingRemote = false, probeReport = r) }
            log("INFO", "diag", "probe $target -> tcp=${r.tcpOk} udp=${r.udpReceived}/${r.udpSent} avg=${"%.1f".format(r.udpAvgMs)}ms :: ${r.verdict}")
        }
    }

    fun setNickname(s: String) {
        _state.update { it.copy(nickname = s) }
        prefs.edit().putString("nickname", s).apply()
    }

    fun setVip(s: String) {
        _state.update { it.copy(vip = s) }
        prefs.edit().putString("vip", s).apply()
    }

    fun setPeerInput(s: String) = _state.update { it.copy(peerInput = s) }

    fun resetIdentity() {
        session.stop()
        session.clearPeers()
        peerSnapshots.clear()
        val pair = SessionCrypto.generateKeyPair()
        privKey = pair.first
        pubKey = pair.second
        localPeerId = Base64.getUrlEncoder().withoutPadding().encodeToString(pubKey.copyOfRange(0, 8))
        preferredPort = 0
        prefs.edit()
            .putString("priv_key_b64", Base64.getEncoder().encodeToString(privKey))
            .putInt("last_port", 0)
            .apply()
        _state.update {
            it.copy(
                punchRunning = false,
                localJoinCode = "",
                localEndpoint = "",
                peers = emptyList(),
                matrixRows = emptyList(),
                vipSuggest = "",
            )
        }
        log("WARN", "app", "已重新生成身份密钥并清空缓存队友: id=$localPeerId")
    }

    fun togglePunch() {
        if (_state.value.punchRunning) {
            session.stop()
            _state.update { it.copy(punchRunning = false, localJoinCode = "") }
            log("INFO", "punch", "listener stopped")
            return
        }
        val st = _state.value.net
        val addr = st.selected?.address ?: run { log("WARN", "punch", "无全局 IPv6 地址（请关 Wi-Fi 用蜂窝流量并下拉刷新）"); return }
        if (st.kind == NetKind.WIFI) log("WARN", "punch", "当前是 Wi-Fi 同网，测的不是异网穿透；建议关 Wi-Fi 用 5G")
        viewModelScope.launch(Dispatchers.IO) {
            val port = session.start(addr, privKey, pubKey, localPeerId, _state.value.nickname, _state.value.vip, stunPortPreserved, preferredPort)
            if (port < 0) return@launch
            preferredPort = port
            prefs.edit().putInt("last_port", port).apply()
            val desc = buildDescriptor(port)
            val code = JoinCodeCodec.encode(desc)
            _state.update { it.copy(punchRunning = true, localJoinCode = code, localEndpoint = "[${addr.hostAddress?.substringBefore('%')}]:$port") }
            log("INFO", "punch", "listener ready [${desc.v6}]:$port vip=${desc.vip} in=${desc.`in`}")
        }
    }

    private fun buildDescriptor(port: Int) = PeerDescriptor(
        id = localPeerId,
        name = _state.value.nickname.ifBlank { "Android-5G" },
        pk = Base64.getEncoder().encodeToString(pubKey),
        v6 = selectedAddr?.hostAddress?.substringBefore('%') ?: "",
        p = port,
        vip = _state.value.vip.ifBlank { "10.66.0.2" },
        `in` = stunPortPreserved,
        room = "room-v6",
        role = "peer",
    )

    fun addPeer() {
        val code = _state.value.peerInput.trim()
        if (code.isEmpty()) { log("WARN", "punch", "请粘贴电脑端 v6e:// 加入码"); return }
        if (!_state.value.punchRunning) { log("WARN", "punch", "请先点击「启动端监听」生成本机加入码"); return }
        val desc = try {
            JoinCodeCodec.decode(code)
        } catch (e: JoinCodeException) {
            log("ERROR", "punch", "加入码解析失败: ${e.message}")
            return
        }
        when (val res = session.upsertPeer(desc)) {
            is UpsertResult.Ok -> {
                _state.update { it.copy(peerInput = "") }
                log("INFO", "punch", "开始向 ${desc.name} [${desc.v6}]:${desc.p} 发送 450ms SPI 打洞脉冲")
            }
            is UpsertResult.DuplicateVIP -> {
                log("WARN", "punch", res.message)
            }
        }
    }

    fun triggerPunch(peerId: String) {
        session.triggerPunch(peerId)
        log("INFO", "punch", "manual re-punch requested")
    }

    fun pingPeer(peerId: String) {
        if (_state.value.pinging) return
        _state.update { it.copy(pinging = true) }
        viewModelScope.launch {
            val r = session.pingPeer(peerId, 5)
            _state.update { it.copy(pinging = false) }
            if (r != null) log("PING", "punch", "5发测速 -> rx=${r.received}/${r.sent} avg=${"%.1f".format(r.avgMs)}ms :: ${r.verdict}")
        }
    }

    fun removePeer(peerId: String) {
        session.removePeer(peerId)
        peerSnapshots.remove(peerId)
        publishPeers()
        log("INFO", "punch", "已移除节点 $peerId")
    }

    fun runMatrix() {
        if (_state.value.matrixRunning) return
        if (!_state.value.punchRunning) { log("WARN", "mesh", "请先启动端监听再加入节点"); return }
        _state.update { it.copy(matrixRunning = true) }
        viewModelScope.launch {
            val rows = session.runMatrixLocal(4)
            _state.update { it.copy(matrixRunning = false, matrixRows = rows) }
            val ok = rows.count { it.ok }
            log("INFO", "mesh", "互通测试完成: $ok/${rows.size} 可达")
        }
    }

    fun reportMatrixToHost() {
        val rows = _state.value.matrixRows
        if (rows.isEmpty()) { log("WARN", "mesh", "先点「全员互通测试」生成数据"); return }
        val peers = session.peers()
        val host = peers.firstOrNull { it.role == "host" && it.routeMode != PunchTimings.MODE_UNREACHABLE }
            ?: peers.firstOrNull { it.routeMode != PunchTimings.MODE_UNREACHABLE }
        if (host == null) { log("WARN", "mesh", "没有可达的房主/节点可上报"); return }
        val ok = session.sendMatrixReport(host.peerId, rows)
        log(if (ok) "INFO" else "WARN", "mesh", if (ok) "已向房主 ${host.name} 上报 ${rows.size} 行互通数据" else "上报失败")
    }

    /** Zero-drop VIP change when already running: updates localVip in place and pushes self-PEX. */
    fun applyVIPSuggestion() {
        val sugg = _state.value.vipSuggest
        if (sugg.isBlank()) return
        prefs.edit().putString("vip", sugg).apply()
        if (_state.value.punchRunning) {
            val newDesc = session.updateLocalVip(sugg)
            val newCode = if (newDesc != null) JoinCodeCodec.encode(newDesc) else _state.value.localJoinCode
            _state.update { it.copy(vip = sugg, vipSuggest = "", localJoinCode = newCode) }
            log("INFO", "mesh", "已无缝切换虚拟 IP 为 $sugg 并自通告给房主（无需重贴加入码）")
        } else {
            _state.update { it.copy(vip = sugg, vipSuggest = "") }
            log("INFO", "mesh", "已设置虚拟 IP 为 $sugg")
        }
    }

    fun dismissVIPSuggestion() { _state.update { it.copy(vipSuggest = "") } }

    private fun registerNetworkCallback() {
        val ctx: Context = getApplication()
        netCallback = IPv6Inspector.watchNetworkChanges(ctx) { net: Network? ->
            if (net == null) { log("WARN", "net", "network lost"); return@watchNetworkChanges }
            viewModelScope.launch(Dispatchers.IO) {
                delay(600)
                val before = selectedAddr?.hostAddress
                val st = IPv6Inspector.enumerate(getApplication())
                val after = st.selected?.address
                _state.update { it.copy(net = st) }
                if (after != null && after.hostAddress != before) {
                    log("WARN", "net", "IPv6 changed: ${before ?: "-"} -> ${after.hostAddress}")
                    selectedAddr = after
                    runStun()
                    if (_state.value.punchRunning) {
                        if (session.rebind(after)) {
                            val port = session.localPort
                            preferredPort = port
                            val desc = buildDescriptor(port)
                            _state.update { it.copy(localJoinCode = JoinCodeCodec.encode(desc), localEndpoint = "[${desc.v6}]:$port") }
                        }
                    }
                }
            }
        }
    }

    override fun onCleared() {
        netCallback?.let { IPv6Inspector.unregister(getApplication(), it) }
        session.stop()
        diag.stopServer()
        super.onCleared()
    }

    fun copyToClipboard(label: String, text: String) {
        val cm = getApplication<Application>().getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
        cm.setPrimaryClip(ClipData.newPlainText(label, text))
        log("INFO", "ui", "copied $label to clipboard")
    }
}
