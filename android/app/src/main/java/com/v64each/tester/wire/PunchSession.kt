package com.v64each.tester.wire

import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import java.net.Inet6Address
import java.net.InetSocketAddress
import java.net.StandardProtocolFamily
import java.nio.ByteBuffer
import java.nio.channels.DatagramChannel
import java.security.SecureRandom
import java.util.Base64
import java.util.concurrent.ConcurrentHashMap

/**
 * Pure user-space SPI hole-punch peer mirroring Go `transport.PureIPv6Transport`.
 */
class PunchSession(
    private val scope: CoroutineScope,
    private val listener: PunchListener,
) {
    private val rng = SecureRandom()
    internal val table = PeerTable()
    private val pendingPings = ConcurrentHashMap<Long, PendingPing>()
    private val json = Json { ignoreUnknownKeys = true; encodeDefaults = false; explicitNulls = false }

    private class PendingPing(val sentAtNanos: Long, @Volatile var receivedAtNanos: Long = 0L)

    @Volatile private var localPriv: ByteArray? = null
    @Volatile private var localPub: ByteArray? = null
    @Volatile private var localTag: ByteArray? = null
    private var channel: DatagramChannel? = null
    private var readJob: Job? = null
    private var maintenanceJob: Job? = null
    private val socketLock = Any()

    @Volatile var localBindV6: Inet6Address? = null; private set
    @Volatile var localPort: Int = 0; private set
    @Volatile var localPeerId: String = ""; private set
    @Volatile var localVip: String = ""; private set
    @Volatile var localName: String = ""; private set
    @Volatile var localInboundOpen: Boolean = false; private set
    @Volatile var isRunning: Boolean = false; private set

    private fun log(level: String, msg: String) = listener.onLog(level, "punch", msg)

    fun start(
        bindAddr: Inet6Address,
        privKey: ByteArray,
        pubKey: ByteArray,
        peerId: String,
        name: String,
        vip: String,
        inboundOpen: Boolean,
        preferredPort: Int = 0,
    ): Int {
        synchronized(socketLock) {
            if (isRunning) return localPort
            val ch = try {
                DatagramChannel.open(StandardProtocolFamily.INET6).apply {
                    try {
                        bind(InetSocketAddress(bindAddr, preferredPort))
                    } catch (e: Exception) {
                        if (preferredPort != 0) {
                            bind(InetSocketAddress(bindAddr, 0))
                        } else {
                            throw e
                        }
                    }
                    configureBlocking(true)
                }
            } catch (e: Exception) {
                log("ERROR", "bind [${bindAddr.hostAddress}]:$preferredPort failed: ${e.message}")
                return -1
            }
            localBindV6 = bindAddr
            localPort = (ch.localAddress as InetSocketAddress).port
            localPeerId = peerId
            localVip = vip
            localName = name
            localInboundOpen = inboundOpen
            localPriv = privKey
            localPub = pubKey
            localTag = FrameCodec.peerTag(pubKey)
            channel = ch
            isRunning = true

            // Re-hydrate any cached peers cleanly across socket restarts.
            val now = System.currentTimeMillis()
            table.all.forEach { s ->
                s.routeMode = PunchTimings.MODE_UNKNOWN
                s.punchStartedAt = now
                s.pendingSelfPex = true
                sendPunch(s)
                listener.onPeerStateChanged(s.snapshot())
            }

            log("INFO", "socket bound [${bindAddr.hostAddress}]:$localPort tag=${PeerTable.tagHexOf(pubKey)}")
            readJob = scope.launch(Dispatchers.IO) { readLoop(ch) }
            maintenanceJob = scope.launch(Dispatchers.IO) { maintenanceLoop() }
            return localPort
        }
    }

    fun rebind(newAddr: Inet6Address): Boolean {
        synchronized(socketLock) {
            if (!isRunning) return false
            val old = channel ?: return false
            readJob?.cancel(); readJob = null
            maintenanceJob?.cancel(); maintenanceJob = null
            try { old.close() } catch (_: Exception) {}
            return try {
                val nch = DatagramChannel.open(StandardProtocolFamily.INET6).apply {
                    try {
                        bind(InetSocketAddress(newAddr, localPort))
                    } catch (_: Exception) {
                        bind(InetSocketAddress(newAddr, 0))
                    }
                    configureBlocking(true)
                }
                channel = nch
                localBindV6 = newAddr
                localPort = (nch.localAddress as InetSocketAddress).port
                readJob = scope.launch(Dispatchers.IO) { readLoop(nch) }
                maintenanceJob = scope.launch(Dispatchers.IO) { maintenanceLoop() }
                log("WARN", "roamed: rebound -> [${newAddr.hostAddress?.substringBefore('%')}]:$localPort; will re-punch all peers")
                table.all.forEach {
                    restartPunch(it)
                    it.pendingSelfPex = true
                    sendPunch(it)
                }
                true
            } catch (e: Exception) {
                log("ERROR", "rebind failed: ${e.message}")
                isRunning = false
                false
            }
        }
    }

    /**
     * Switches local virtual IP in-place without tearing down the UDP socket or dropping peer
     * sessions, and pushes a self-PEX announcement immediately so the host promotes our new VIP.
     */
    fun updateLocalVip(newVip: String): PeerDescriptor? {
        localVip = newVip.trim()
        val pub = localPub ?: return null
        val bindV6 = localBindV6 ?: return null
        if (!isRunning || localPort == 0) return null
        announceSelf()
        return buildSelfDescriptor(bindV6, pub)
    }

    fun announceSelf() {
        val now = System.currentTimeMillis()
        table.all.forEach { s ->
            s.pendingSelfPex = true
            sendPunch(s)
            if (s.routeMode != PunchTimings.MODE_UNKNOWN && s.routeMode != PunchTimings.MODE_UNREACHABLE) {
                sendPEX(s, now, forceSelf = true)
            }
        }
    }

    fun stop() {
        synchronized(socketLock) {
            if (!isRunning) return
            isRunning = false
            readJob?.cancel(); readJob = null
            maintenanceJob?.cancel(); maintenanceJob = null
            try { channel?.close() } catch (_: Exception) {}
            channel = null
            log("INFO", "socket closed")
        }
    }

    fun removePeer(peerId: String) = table.remove(peerId)
    fun clearPeers() = table.clear()

    fun upsertPeer(desc: PeerDescriptor): UpsertResult {
        val priv = localPriv ?: return UpsertResult.DuplicateVIP("端监听未启动，请先点击「启动端监听」")
        val addr = PeerTable.resolveV6Literal(desc.v6)
            ?: return UpsertResult.DuplicateVIP("无效的 IPv6 地址: ${desc.v6}")
        if (table.byId(desc.id) == null) {
            table.vipConflict(desc, localVip)?.let { msg ->
                log("WARN", msg)
                return UpsertResult.DuplicateVIP(msg)
            }
        }
        val s = table.upsert(desc, priv, localPeerId) { lvl, m -> log(lvl, m) }
            ?: return UpsertResult.DuplicateVIP("无法添加节点 ${desc.name}")
        s.endpoint = InetSocketAddress(addr, desc.p)
        if (s.routeMode == PunchTimings.MODE_UNREACHABLE) s.routeMode = PunchTimings.MODE_UNKNOWN
        log("INFO", "peer added ${desc.name} vip=${desc.vip} [${desc.v6}]:${desc.p} role=${desc.role} in=${desc.`in`}")
        sendPunch(s)
        listener.onPeerStateChanged(s.snapshot())
        return UpsertResult.Ok
    }

    fun triggerPunch(peerId: String) {
        table.byId(peerId)?.let { restartPunch(it); sendPunch(it) }
    }

    private fun restartPunch(s: PeerSession) {
        s.punchStartedAt = System.currentTimeMillis()
        if (s.routeMode == PunchTimings.MODE_UNREACHABLE) s.routeMode = PunchTimings.MODE_UNKNOWN
    }

    fun peers(): List<PeerState> = table.all.map { it.snapshot() }

    suspend fun runMatrixLocal(count: Int = 4): List<MatrixCell> =
        runMatrixTargets(table.all.map { it.desc.id }, count)

    suspend fun runMatrixTargets(targets: List<String>, count: Int): List<MatrixCell> {
        val n = count.coerceIn(1, 20)
        val filtered = targets.filter { it.isNotBlank() && it != localPeerId }
        val rows = ArrayList<MatrixCell>(filtered.size)
        for (t in filtered) {
            val s = table.byId(t)
            if (s == null) {
                rows += MatrixCell(to = t, sent = n, reason = "not_in_table")
                continue
            }
            val rep = pingPeer(t, n)
            if (rep == null) {
                rows += MatrixCell(to = t, sent = n, reason = "ping_failed")
                continue
            }
            rows += MatrixCell(
                to = t,
                ok = rep.received > 0,
                rtt_ms = rep.avgMs,
                loss_pct = rep.lossPct,
                sent = rep.sent,
                received = rep.received,
                route_mode = s.routeMode,
                reason = if (rep.received > 0) "" else "probe_lost",
            )
        }
        listener.onMatrixRows(rows)
        return rows
    }

    suspend fun pingPeer(peerId: String, count: Int = 5): PingReport? {
        val s = table.byId(peerId) ?: return null
        val n = count.coerceIn(1, 20)
        if (s.routeMode == PunchTimings.MODE_UNREACHABLE) restartPunch(s)
        val rtts = ArrayList<Double>(n)
        for (i in 0 until n) {
            val tok = ByteArray(PunchTimings.PING_CORE_LEN).also { rng.nextBytes(it) }
            val token = FrameCodec.readUInt64(tok)
            val p = PendingPing(System.nanoTime())
            pendingPings[token] = p
            if (sendControl(s, FrameCodec.MSG_PING_PROBE, FrameCodec.packControlWithPadding(tok))) {
                val deadline = System.nanoTime() + PunchTimings.PING_TIMEOUT_MS * 1_000_000L
                while (p.receivedAtNanos == 0L && System.nanoTime() < deadline) delay(10)
                if (p.receivedAtNanos != 0L) rtts.add((p.receivedAtNanos - p.sentAtNanos) / 1_000_000.0)
            }
            pendingPings.remove(token)
            if (i + 1 < n) delay(PunchTimings.PING_GAP_MS)
        }
        val rep = buildPingReport(s, n, rtts)
        s.rttMs = if (rtts.isNotEmpty()) rep.avgMs else s.rttMs
        s.lossPct = rep.lossPct
        listener.onPingReport(peerId, rep)
        listener.onPeerStateChanged(s.snapshot())
        return rep
    }

    internal fun buildPingReport(s: PeerSession, sent: Int, rtts: List<Double>): PingReport {
        var minMs = 0.0; var maxMs = 0.0; var sum = 0.0; var jitterSum = 0.0; var prev = 0.0
        rtts.forEachIndexed { idx, r ->
            if (idx == 0 || r < minMs) minMs = r
            if (r > maxMs) maxMs = r
            sum += r
            if (idx > 0) jitterSum += kotlin.math.abs(r - prev)
            prev = r
        }
        val avg = if (rtts.isNotEmpty()) sum / rtts.size else 0.0
        val jitter = if (rtts.size > 1) jitterSum / (rtts.size - 1) else 0.0
        val loss = (sent - rtts.size).toDouble() / sent * 100.0
        val verdict = when {
            rtts.isEmpty() -> "探针全丢包：对方未启动引擎、未互加加入码，或受双方对称 NAT 拦截"
            loss > 0 -> "连通但不稳定（丢包 %.0f%% · 平均 %.1f ms）".format(loss, avg)
            s.routeMode == PunchTimings.MODE_DIRECT -> "IPv6 直连全通 · 平均 %.1f ms (抖动 %.1f ms)".format(avg, jitter)
            s.routeMode == PunchTimings.MODE_PUNCHED -> "SPI 同步打洞直连 · 平均 %.1f ms (抖动 %.1f ms)".format(avg, jitter)
            s.routeMode == PunchTimings.MODE_RELAYED -> "同房中继互通 · 平均 %.1f ms (抖动 %.1f ms)".format(avg, jitter)
            else -> "互通正常 · 平均 %.1f ms (抖动 %.1f ms)".format(avg, jitter)
        }
        return PingReport(s.desc.id, sent, rtts.size, loss, minMs, avg, maxMs, jitter, verdict)
    }

    private fun sendControl(s: PeerSession, msgType: Int, payload: ByteArray): Boolean {
        val ch: DatagramChannel
        val tag: ByteArray
        synchronized(socketLock) {
            ch = channel ?: return false
            tag = localTag ?: return false
        }
        val frame = try {
            FrameCodec.sealFrame(s.crypto, msgType, tag, s.pubKey, payload)
        } catch (e: Exception) {
            log("WARN", "seal failed for ${s.desc.id}: ${e.message}")
            return false
        }
        return try {
            ch.send(ByteBuffer.wrap(frame), s.endpoint)
            s.txPkts.incrementAndGet()
            s.lastSent = System.currentTimeMillis()
            true
        } catch (e: Exception) {
            log("WARN", "send to ${s.endpoint} failed: ${e.message}")
            false
        }
    }

    private fun sendPunch(s: PeerSession): Boolean {
        val core = ByteArray(PunchTimings.PUNCH_CORE_LEN)
        FrameCodec.putUInt64(core, 0, System.nanoTime())
        FrameCodec.putUInt32(core, 8, s.punchSent.incrementAndGet().toInt())
        return sendControl(s, FrameCodec.MSG_PUNCH, FrameCodec.packControlWithPadding(core))
    }

    private fun sendKeepalive(s: PeerSession): Boolean {
        val tag = ByteArray(PunchTimings.KEEPALIVE_CORE_LEN).also { rng.nextBytes(it) }
        return sendControl(s, FrameCodec.MSG_KEEPALIVE, FrameCodec.packControlWithPadding(tag))
    }

    private suspend fun readLoop(ch: DatagramChannel) {
        val buf = ByteBuffer.allocate(4096)
        while (kotlin.coroutines.coroutineContext.isActive && isRunning) {
            buf.clear()
            val from: InetSocketAddress = try {
                ch.receive(buf) as? InetSocketAddress ?: continue
            } catch (e: Exception) {
                if (isRunning) log("WARN", "receive error: ${e.message}")
                break
            }
            val n = buf.position()
            val pkt = ByteArray(n)
            buf.flip()
            buf.get(pkt)
            handleRawFrame(pkt, from, viaRelay = false)
        }
    }

    private fun sameEndpoint(a: InetSocketAddress, b: InetSocketAddress): Boolean =
        a.port == b.port && a.address.hostAddress?.substringBefore('%') == b.address.hostAddress?.substringBefore('%')

    internal fun handleRawFrame(pkt: ByteArray, from: InetSocketAddress?, viaRelay: Boolean = false) {
        val pub = localPub ?: return
        val tagSelf = localTag
        val un = FrameCodec.unmaskHeader(pkt, pub) ?: return
        val s = table.byTag(PeerTable.tagHexOf(un.senderTag)) ?: return
        val plain = s.crypto.open(un.counter, un.aad, un.ciphertext) ?: return
        val msg = FrameCodec.splitMessage(plain) ?: return
        val now = System.currentTimeMillis()
        s.rxPkts.incrementAndGet()
        s.lastSeen = now

        if (!viaRelay && from != null && from.address is Inet6Address && !sameEndpoint(from, s.endpoint)) {
            log("INFO", "peer endpoint roamed ${s.desc.name}: ${s.endpoint} -> $from")
            s.endpoint = from
            s.desc = s.desc.copy(
                v6 = from.address.hostAddress?.substringBefore('%') ?: s.desc.v6,
                p = from.port,
            )
            s.roamed = true
        }
        val transitioned = if (!viaRelay && (s.routeMode == PunchTimings.MODE_UNKNOWN || s.routeMode == PunchTimings.MODE_RELAYED || s.routeMode == PunchTimings.MODE_UNREACHABLE)) {
            s.routeMode = if (s.desc.`in`) PunchTimings.MODE_DIRECT else PunchTimings.MODE_PUNCHED
            log("INFO", "peer direct path established ${s.desc.name} mode=${s.routeMode} endpoint=${s.endpoint}")
            listener.onPeerStateChanged(s.snapshot())
            true
        } else false

        if (transitioned || s.pendingSelfPex) {
            sendPEX(s, now, forceSelf = true)
            if (transitioned && table.size > 1) {
                broadcastPEX(s, now)
            }
        }

        when (msg.type) {
            FrameCodec.MSG_PUNCH -> {
                val core = FrameCodec.unpackControlWithPadding(msg.body, PunchTimings.PUNCH_CORE_LEN) ?: return
                sendControl(s, FrameCodec.MSG_PUNCH_ACK, FrameCodec.packControlWithPadding(core))
                log("PUNCH", "rx punch #${FrameCodec.readUInt32(core, 8)} from ${s.endpoint} -> acked")
            }
            FrameCodec.MSG_PUNCH_ACK -> {
                val core = FrameCodec.unpackControlWithPadding(msg.body, PunchTimings.PUNCH_CORE_LEN) ?: return
                val sentNs = FrameCodec.readUInt64(core, 0)
                val rtt = (System.nanoTime() - sentNs) / 1_000_000.0
                if (rtt >= 0 && rtt < 5000) {
                    s.rttMs = if (s.rttMs == 0.0) rtt else s.rttMs * 0.7 + rtt * 0.3
                }
                s.punchAcked.incrementAndGet()
                if (s.punchSent.get() > 0) {
                    s.lossPct = ((1.0 - s.punchAcked.get().toDouble() / s.punchSent.get()) * 100).coerceAtLeast(0.0)
                }
                log("PUNCH", "rx punch-ack rtt=${"%.1f".format(rtt)}ms endpoint=${s.endpoint}")
                val epText = from?.let { "[${it.address.hostAddress?.substringBefore('%')}]:${it.port}" } ?: s.snapshot().endpoint
                listener.onPunchAck(s.desc.id, rtt, epText)
                listener.onPeerStateChanged(s.snapshot())
            }
            FrameCodec.MSG_KEEPALIVE -> { }
            FrameCodec.MSG_PING_PROBE -> {
                val tok = FrameCodec.unpackControlWithPadding(msg.body, PunchTimings.PING_CORE_LEN) ?: return
                sendControl(s, FrameCodec.MSG_PING_ACK, FrameCodec.packControlWithPadding(tok))
                log("PING", "rx ping-probe -> acked (token=${PeerTable.tagHexOf(tok)})")
            }
            FrameCodec.MSG_PING_ACK -> {
                val tok = FrameCodec.unpackControlWithPadding(msg.body, PunchTimings.PING_CORE_LEN) ?: return
                pendingPings[FrameCodec.readUInt64(tok)]?.receivedAtNanos = System.nanoTime()
            }
            FrameCodec.MSG_RELAY_ENVELOPE -> {
                if (msg.body.size >= 8 + FrameCodec.MIN_FRAME_LEN && tagSelf != null) {
                    val targetTag = msg.body.copyOfRange(0, 8)
                    if (targetTag.contentEquals(tagSelf)) {
                        val inner = msg.body.copyOfRange(8, msg.body.size)
                        handleRawFrame(inner, null, viaRelay = true)
                    }
                }
            }
            FrameCodec.MSG_PEER_EXCHANGE -> handlePeerExchange(msg.body)
            FrameCodec.MSG_MATRIX_REQUEST -> handleMatrixRequest(s, msg.body)
            FrameCodec.MSG_MATRIX_ACK -> { }
            FrameCodec.MSG_MATRIX_REPORT -> { }
            FrameCodec.MSG_VIP_SUGGEST -> handleVIPSuggest(s, msg.body)
            else -> { }
        }
    }

    private fun buildSelfDescriptor(bindV6: Inet6Address, pub: ByteArray): PeerDescriptor = PeerDescriptor(
        id = localPeerId,
        name = localName.ifBlank { "Android-5G" },
        pk = Base64.getEncoder().encodeToString(pub),
        v6 = bindV6.hostAddress?.substringBefore('%') ?: "",
        p = localPort,
        vip = localVip.ifBlank { "10.66.0.2" },
        `in` = localInboundOpen,
        room = "room-v6",
        role = "peer",
    )

    private fun pexList(recipient: PeerSession, now: Long): List<PeerDescriptor> {
        val out = ArrayList<PeerDescriptor>(table.size + 1)
        val bindV6 = localBindV6
        val pub = localPub
        if (bindV6 != null && pub != null && localPort > 0 && localVip.isNotBlank()) {
            out += buildSelfDescriptor(bindV6, pub)
        }
        for (s in table.all) {
            if (s.desc.id == recipient.desc.id) continue
            val fresh = if (s.lastSeen == 0L) {
                s.addedAt != 0L && now - s.addedAt <= PunchTimings.PEX_FRESH_ADDED_MS
            } else {
                now - s.lastSeen <= PunchTimings.PEX_FRESH_SEEN_MS
            }
            if (!fresh) continue
            val epAddr = s.endpoint.address.hostAddress?.substringBefore('%')
            out += if (!epAddr.isNullOrBlank() && s.endpoint.port > 0) {
                s.desc.copy(v6 = epAddr, p = s.endpoint.port)
            } else {
                s.desc
            }
        }
        return out
    }

    private fun sendPEX(recipient: PeerSession, now: Long, forceSelf: Boolean): Boolean {
        if (recipient.routeMode == PunchTimings.MODE_UNKNOWN || recipient.routeMode == PunchTimings.MODE_UNREACHABLE) {
            return false
        }
        val list = pexList(recipient, now)
        if (list.isEmpty() || (list.size <= 1 && !forceSelf)) return false
        val body = json.encodeToString(list).toByteArray(Charsets.UTF_8)
        if (body.size > 8192) return false
        val ok = sendControl(recipient, FrameCodec.MSG_PEER_EXCHANGE, body)
        if (ok) {
            recipient.lastPexSent = now
            recipient.pendingSelfPex = false
        }
        return ok
    }

    private fun broadcastPEX(subject: PeerSession, now: Long) {
        for (other in table.all) {
            if (other.desc.id == subject.desc.id) continue
            if (other.routeMode == PunchTimings.MODE_UNKNOWN || other.routeMode == PunchTimings.MODE_UNREACHABLE) continue
            sendPEX(other, now, forceSelf = false)
        }
    }

    internal fun handlePeerExchange(body: ByteArray) {
        val list = try {
            json.decodeFromString<List<PeerDescriptor>>(body.toString(Charsets.UTF_8))
        } catch (e: Exception) {
            log("WARN", "PEX: bad payload: ${e.message}")
            return
        }
        val priv = localPriv ?: return
        var added = 0
        for (cand in list) {
            if (cand.id.isBlank() || cand.id == localPeerId) continue
            if (cand.v6.isBlank() || cand.p == 0 || cand.vip.isBlank()) continue
            val existing = table.byId(cand.id)
            if (existing != null) {
                val candPub = try { Base64.getDecoder().decode(cand.pk) } catch (_: Exception) { null }
                if (candPub == null || !candPub.contentEquals(existing.pubKey)) continue
                if (existing.desc.vip != cand.vip && table.vipConflict(cand, localVip) != null) {
                    log("WARN", "PEX: ${cand.name} changed to conflicting VIP ${cand.vip}; keeping previous")
                } else {
                    val vipChanged = existing.desc.vip != cand.vip
                    existing.desc = existing.desc.copy(
                        name = cand.name,
                        vip = cand.vip,
                        role = cand.role,
                        `in` = cand.`in`,
                    )
                    if (vipChanged) {
                        log("INFO", "PEX: updated ${cand.name} VIP -> ${cand.vip}")
                        listener.onPeerStateChanged(existing.snapshot())
                    }
                }
                continue
            }
            val conflict = table.vipConflict(cand, localVip)
            if (conflict != null) {
                log("WARN", "PEX: skipping ${cand.name}: $conflict")
                continue
            }
            val addr = PeerTable.resolveV6Literal(cand.v6) ?: continue
            val s = table.upsert(cand, priv, localPeerId) { lvl, m -> log(lvl, m) } ?: continue
            s.endpoint = InetSocketAddress(addr, cand.p)
            log("INFO", "discovered peer via PEX: ${cand.name} vip=${cand.vip} [${cand.v6}]:${cand.p}")
            sendPunch(s)
            listener.onPeerStateChanged(s.snapshot())
            added++
        }
        if (added > 0) log("INFO", "PEX introduced $added new peer(s)")
    }

    private fun handleMatrixRequest(requester: PeerSession, body: ByteArray) {
        val req = try { json.decodeFromString<MatrixRequest>(body.toString(Charsets.UTF_8)) } catch (_: Exception) { return }
        if (req.req_id == 0L) return
        val ackBody = json.encodeToString(MatrixAck(req.req_id)).toByteArray(Charsets.UTF_8)
        sendControl(requester, FrameCodec.MSG_MATRIX_ACK, ackBody)
        val targets = req.targets.filter { it.isNotBlank() && it != localPeerId }.take(13)
        val n = req.count.coerceIn(1, 20)
        log("INFO", "matrix request from ${requester.desc.name}: ${targets.size} targets x $n probes")
        scope.launch(Dispatchers.IO) {
            val rows = runMatrixTargets(targets, n)
            val rep = MatrixReportMsg(req_id = req.req_id, from = localPeerId, rows = rows)
            val payload = json.encodeToString(rep).toByteArray(Charsets.UTF_8)
            if (payload.size > 8192) return@launch
            sendControl(requester, FrameCodec.MSG_MATRIX_REPORT, payload)
            log("INFO", "matrix report sent to ${requester.desc.name}: ${rows.count { it.ok }}/${rows.size} reachable")
        }
    }

    private fun handleVIPSuggest(from: PeerSession, body: ByteArray) {
        val sugg = try { json.decodeFromString<VIPSuggestMsg>(body.toString(Charsets.UTF_8)) } catch (_: Exception) { return }
        if (sugg.suggested_vip.isBlank()) return
        log("WARN", "host ${sugg.from_name.ifBlank { from.desc.name }} suggests VIP ${sugg.suggested_vip}: ${sugg.reason}")
        listener.onVIPSuggested(sugg.suggested_vip, sugg.from_name.ifBlank { from.desc.name }, sugg.reason)
    }

    fun sendMatrixReport(peerId: String, rows: List<MatrixCell>): Boolean {
        val s = table.byId(peerId) ?: return false
        val rep = MatrixReportMsg(req_id = 0, from = localPeerId, rows = rows)
        val payload = json.encodeToString(rep).toByteArray(Charsets.UTF_8)
        if (payload.size > 8192) return false
        return sendControl(s, FrameCodec.MSG_MATRIX_REPORT, payload)
    }

    private suspend fun maintenanceLoop() {
        while (kotlin.coroutines.coroutineContext.isActive && isRunning) {
            tickMaintenance(System.currentTimeMillis())
            delay(PunchTimings.TICK_MS + rng.nextInt(PunchTimings.TICK_JITTER_MS.toInt() + 1))
        }
    }

    internal fun tickMaintenance(now: Long) {
        val totalPeers = table.size
        for (s in table.all) {
            if (s.routeMode == PunchTimings.MODE_UNREACHABLE) continue
            if (s.routeMode == PunchTimings.MODE_UNKNOWN) {
                val elapsed = now - s.punchStartedAt
                if (elapsed > PunchTimings.CIRCUIT_BREAKER_MS) {
                    s.routeMode = PunchTimings.MODE_UNREACHABLE
                    log("WARN", "punch circuit breaker tripped (120s) for ${s.desc.name}; halting probes")
                    listener.onPeerStateChanged(s.snapshot())
                    continue
                }
                if (elapsed <= PunchTimings.BURST_MS || now - s.lastSent >= PunchTimings.SLOW_MS) {
                    sendPunch(s)
                }
                continue
            }
            if (s.routeMode == PunchTimings.MODE_PUNCHED) {
                if (now - s.lastSent >= PunchTimings.PUNCH_KEEPALIVE_MS) sendKeepalive(s)
                if (totalPeers > 1 && now - s.lastPexSent >= PunchTimings.PEX_PERIOD_MS) {
                    sendPEX(s, now, forceSelf = false)
                }
                if (s.lastSeen != 0L && now - s.lastSeen > PunchTimings.PEER_LOST_MS) {
                    s.routeMode = PunchTimings.MODE_UNKNOWN
                    s.punchStartedAt = now
                    log("WARN", "punched path expired for ${s.desc.name}; re-punching")
                    listener.onPeerStateChanged(s.snapshot())
                }
                continue
            }
            if (now - s.lastSent >= PunchTimings.STEADY_KEEPALIVE_MS) sendKeepalive(s)
            if (totalPeers > 1 && now - s.lastPexSent >= PunchTimings.PEX_PERIOD_MS) {
                sendPEX(s, now, forceSelf = false)
            }
        }
    }
}
