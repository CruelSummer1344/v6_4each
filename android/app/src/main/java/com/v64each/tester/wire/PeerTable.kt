package com.v64each.tester.wire

import java.net.Inet6Address
import java.net.InetAddress
import java.net.InetSocketAddress
import java.util.Base64
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicLong

data class PeerState(
    val peerId: String,
    val name: String,
    val role: String,
    val vip: String,
    val endpoint: String,
    val routeMode: String,
    val rttMs: Double,
    val lossPct: Double,
    val txPkts: Long,
    val rxPkts: Long,
    val roamed: Boolean,
    val lastSeenAgoMs: Long,
    val circuitBreakerTripped: Boolean,
)

data class PingReport(
    val peerId: String,
    val sent: Int,
    val received: Int,
    val lossPct: Double,
    val minMs: Double,
    val avgMs: Double,
    val maxMs: Double,
    val jitterMs: Double,
    val verdict: String,
)

@kotlinx.serialization.Serializable
data class MatrixCell(
    val to: String,
    val ok: Boolean = false,
    val rtt_ms: Double = 0.0,
    val loss_pct: Double = 0.0,
    val sent: Int = 0,
    val received: Int = 0,
    val route_mode: String = "",
    val reason: String = "",
)

@kotlinx.serialization.Serializable
data class MatrixRequest(
    val req_id: Long = 0,
    val count: Int = 0,
    val targets: List<String> = emptyList(),
)

@kotlinx.serialization.Serializable
data class MatrixReportMsg(
    val req_id: Long = 0,
    val from: String = "",
    val rows: List<MatrixCell> = emptyList(),
)

@kotlinx.serialization.Serializable
data class MatrixAck(val req_id: Long = 0)

@kotlinx.serialization.Serializable
data class VIPSuggestMsg(
    val suggested_vip: String = "",
    val from: String = "",
    val from_name: String = "",
    val reason: String = "",
)

sealed class UpsertResult {
    object Ok : UpsertResult()
    data class DuplicateVIP(val message: String) : UpsertResult()
}

interface PunchListener {
    fun onLog(level: String, tag: String, message: String)
    fun onPeerStateChanged(peer: PeerState)
    fun onPunchAck(peerId: String, rttMs: Double, endpoint: String)
    fun onPingReport(peerId: String, report: PingReport)
    fun onVIPSuggested(suggestedVip: String, fromName: String, reason: String) {}
    fun onMatrixRows(rows: List<MatrixCell>) {}
}

object PunchTimings {
    const val TICK_MS = 450L
    const val TICK_JITTER_MS = 149L
    const val BURST_MS = 15_000L
    const val SLOW_MS = 5_000L
    const val CIRCUIT_BREAKER_MS = 120_000L
    const val PUNCH_KEEPALIVE_MS = 6_000L
    const val STEADY_KEEPALIVE_MS = 12_000L
    const val PEER_LOST_MS = 25_000L
    const val PEX_PERIOD_MS = 14_000L
    const val PEX_FRESH_SEEN_MS = 60_000L
    const val PEX_FRESH_ADDED_MS = 120_000L
    const val PING_TIMEOUT_MS = 900L
    const val PING_GAP_MS = 70L

    const val MODE_UNKNOWN = "unknown"
    const val MODE_PUNCHED = "punched"
    const val MODE_DIRECT = "direct"
    const val MODE_RELAYED = "relayed"
    const val MODE_UNREACHABLE = "unreachable"

    const val PUNCH_CORE_LEN = 12
    const val KEEPALIVE_CORE_LEN = 4
    const val PING_CORE_LEN = 8
}

internal class PeerSession internal constructor(
    @Volatile var desc: PeerDescriptor,
    val pubKey: ByteArray,
    val tag: ByteArray,
    val crypto: SessionCrypto,
    @Volatile var endpoint: InetSocketAddress,
) {
    @Volatile var routeMode: String = PunchTimings.MODE_UNKNOWN
    @Volatile var rttMs: Double = 0.0
    @Volatile var lossPct: Double = 0.0
    val txPkts = AtomicLong()
    val rxPkts = AtomicLong()
    @Volatile var lastSent: Long = 0L
    @Volatile var lastSeen: Long = 0L
    @Volatile var addedAt: Long = System.currentTimeMillis()
    @Volatile var lastPexSent: Long = 0L
    @Volatile var pendingSelfPex: Boolean = true
    @Volatile var punchStartedAt: Long = 0L
    val punchSent = AtomicLong()
    val punchAcked = AtomicLong()
    @Volatile var roamed: Boolean = false

    val tagHex: String get() = tag.joinToString("") { "%02x".format(it) }

    fun snapshot(): PeerState = PeerState(
        peerId = desc.id,
        name = desc.name,
        role = desc.role,
        vip = desc.vip,
        endpoint = "[${endpoint.address.hostAddress?.substringBefore('%')}]:${endpoint.port}",
        routeMode = routeMode,
        rttMs = rttMs,
        lossPct = lossPct,
        txPkts = txPkts.get(),
        rxPkts = rxPkts.get(),
        roamed = roamed,
        lastSeenAgoMs = if (lastSeen == 0L) -1 else System.currentTimeMillis() - lastSeen,
        circuitBreakerTripped = routeMode == PunchTimings.MODE_UNREACHABLE,
    )
}

internal class PeerTable {
    private val byId = ConcurrentHashMap<String, PeerSession>()
    private val byTag = ConcurrentHashMap<String, PeerSession>()

    val all: List<PeerSession> get() = byId.values.toList()
    fun byId(id: String): PeerSession? = byId[id]
    fun byTag(tagHex: String): PeerSession? = byTag[tagHex]
    val size: Int get() = byId.size

    fun upsert(desc: PeerDescriptor, localPriv: ByteArray, localPeerId: String, log: (String, String) -> Unit): PeerSession? {
        if (desc.id == localPeerId) {
            log("WARN", "这是本机自己的加入码，请粘贴好友发来的 v6e:// 加入码")
            return null
        }
        val pub = try {
            Base64.getDecoder().decode(desc.pk)
        } catch (e: IllegalArgumentException) {
            log("WARN", "invalid peer pubkey for ${desc.id}: ${e.message}")
            return null
        }
        if (pub.size != 32) {
            log("WARN", "peer pubkey must be 32 bytes (got ${pub.size})")
            return null
        }
        val existing = byId[desc.id]
        if (existing != null) {
            if (!existing.pubKey.contentEquals(pub)) {
                log("WARN", "pubkey mismatch for existing peer ${desc.id}")
                return null
            }
            existing.desc = desc
            existing.punchStartedAt = System.currentTimeMillis()
            if (existing.routeMode == PunchTimings.MODE_UNREACHABLE) existing.routeMode = PunchTimings.MODE_UNKNOWN
            return existing
        }
        val crypto = try {
            SessionCrypto.create(localPriv, pub, monotonicBase = true)
        } catch (e: Exception) {
            log("WARN", "ecdh failed for ${desc.id}: ${e.message}")
            return null
        }
        val tag = FrameCodec.peerTag(pub)
        val s = PeerSession(desc, pub, tag, crypto, InetSocketAddress(InetAddress.getByName("::1"), 0))
        val now = System.currentTimeMillis()
        s.punchStartedAt = now
        s.addedAt = now
        s.pendingSelfPex = true
        byId[desc.id] = s
        byTag[s.tagHex] = s
        return s
    }

    fun vipConflict(desc: PeerDescriptor, localVip: String): String? {
        val vip = desc.vip.trim()
        if (vip.isEmpty()) return null
        if (localVip.isNotBlank() && vip == localVip.trim()) {
            return "队友「${desc.name}」的虚拟 IP $vip 与本机虚拟 IP 冲突，请让对方修改虚拟 IP 后重发加入码"
        }
        for (s in byId.values) {
            if (s.desc.id == desc.id) continue
            if (s.desc.vip.trim() == vip) {
                return "队友「${desc.name}」的虚拟 IP $vip 与已有成员「${s.desc.name}」冲突，请让对方修改虚拟 IP"
            }
        }
        return null
    }

    fun remove(peerId: String) {
        val s = byId.remove(peerId) ?: return
        byTag.remove(s.tagHex)
    }

    fun clear() { byId.clear(); byTag.clear() }

    companion object {
        private val v6LiteralRegex = Regex("^[0-9a-fA-F:.]+(%[0-9a-zA-Z._-]+)?$")

        fun tagHexOf(pub: ByteArray): String = pub.copyOfRange(0, 8).joinToString("") { "%02x".format(it) }

        /** Parses strict IPv6 literals only (never triggers DNS lookups for untrusted PEX strings). */
        fun resolveV6Literal(v6: String): Inet6Address? {
            val clean = v6.trim().removePrefix("[").removeSuffix("]")
            if (!clean.contains(':') || !v6LiteralRegex.matches(clean)) return null
            return try {
                val a = InetAddress.getByName(clean)
                if (a is Inet6Address && !a.isAnyLocalAddress) a else null
            } catch (_: Exception) {
                null
            }
        }
    }
}
