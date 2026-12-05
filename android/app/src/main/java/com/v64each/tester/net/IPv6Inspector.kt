package com.v64each.tester.net

import android.content.Context
import android.net.ConnectivityManager
import android.net.LinkAddress
import android.net.Network
import android.net.NetworkCapabilities
import java.net.Inet6Address
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.StandardProtocolFamily
import java.nio.ByteBuffer
import java.nio.channels.DatagramChannel
import java.security.SecureRandom
import java.util.Locale

/** How the device currently reaches the internet. */
enum class NetKind { CELLULAR, WIFI, ETHERNET, VPN, NONE, OTHER }

/** One global IPv6 address on an active interface (mirrors Go `core.V6AddressInfo`). */
data class V6AddressInfo(
    val interfaceName: String,
    val address: Inet6Address,
    val isStable: Boolean,
    val temporary: Boolean,
    val carrierHint: String,
    val kind: NetKind,
) {
    val text: String get() = address.hostAddress?.substringBefore('%') ?: ""
}

/** Result of the local "base" health check shown at the top of the lab screen. */
data class LocalNetworkState(
    val kind: NetKind,
    val kindLabel: String,
    val addresses: List<V6AddressInfo>,
    val selected: V6AddressInfo?,
    val hasGlobalV6: Boolean,
    val usingWifiWarning: Boolean,
) {
    companion object {
        val EMPTY = LocalNetworkState(NetKind.NONE, "无网络", emptyList(), null, false, false)
    }
}

/** STUN port-preservation outcome (mirrors Go `probe.probeSTUN`). */
data class StunResult(
    val ok: Boolean,
    val mappedEndpoint: String,
    val portPreserved: Boolean,
    val mappedMatchesLocalAddress: Boolean,
    val rttMs: Double,
    val error: String,
)

/**
 * Enumerates the device's global IPv6 addresses and runs the STUN port-fidelity probe.
 *
 * Stable vs temporary: Android exposes IFA_F_TEMPORARY (0x01) via `LinkAddress.getFlags()`
 * (API 30+). On API 26..29 `getFlags()` is not public; we fall back to the RFC 7217 /
 * SLAAC heuristic: a suffix that equals the EUI-64 (contains ff:fe) or is all-zeros is
 * "stable"; otherwise we treat the FIRST global address on the interface as stable, matching
 * how Android's own NetworkStack orders (stable first, then temporary).
 */
object IPv6Inspector {
    const val STUN_HOST = "2606:4700:49::"
    const val STUN_PORT = 3478
    private const val IFA_F_TEMPORARY = 0x01
    private const val FLAG_DEPRECATED = 0x20

    private val rng = SecureRandom()

    fun classify(cap: NetworkCapabilities?, hasTransport: (Int) -> Boolean = { false }): NetKind = when {
        cap == null -> NetKind.NONE
        cap.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) -> NetKind.CELLULAR
        cap.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) -> NetKind.WIFI
        cap.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) -> NetKind.ETHERNET
        cap.hasTransport(NetworkCapabilities.TRANSPORT_VPN) -> NetKind.VPN
        else -> NetKind.OTHER
    }

    fun kindLabel(kind: NetKind): String = when (kind) {
        NetKind.CELLULAR -> "4G/5G 蜂窝流量"
        NetKind.WIFI -> "Wi-Fi"
        NetKind.ETHERNET -> "有线网络"
        NetKind.VPN -> "VPN"
        NetKind.NONE -> "无网络"
        NetKind.OTHER -> "其他网络"
    }

    /** Enumerates global unicast IPv6 on the active network's link properties (no root needed). */
    fun enumerate(ctx: Context): LocalNetworkState {
        val cm = ctx.getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
            ?: return LocalNetworkState.EMPTY
        val net = cm.activeNetwork ?: return LocalNetworkState.EMPTY
        val caps = cm.getNetworkCapabilities(net)
        val kind = classify(caps)
        val lp = cm.getLinkProperties(net) ?: return LocalNetworkState(kind, kindLabel(kind), emptyList(), null, false, kind == NetKind.WIFI)
        val iface = lp.interfaceName ?: ""

        val list = ArrayList<V6AddressInfo>()
        val seen = HashSet<String>()
        for (la in lp.linkAddresses) {
            val addr = la.address as? Inet6Address ?: continue
            if (!isGlobalUnicast6(addr)) continue
            val key = addr.hostAddress?.substringBefore('%') ?: continue
            if (!seen.add(key)) continue
            val temporary = isTemporary(la)
            val stable = !temporary && !isDeprecated(la)
            list += V6AddressInfo(
                interfaceName = iface,
                address = addr,
                isStable = stable,
                temporary = temporary,
                carrierHint = carrierHint(key),
                kind = kind,
            )
        }
        // Prefer the non-temporary address (Go: first IsStable address becomes StableV6).
        val selected = list.firstOrNull { it.isStable } ?: list.firstOrNull()
        return LocalNetworkState(kind, kindLabel(kind), list, selected, list.isNotEmpty(), kind == NetKind.WIFI)
    }

    fun isTemporary(la: LinkAddress): Boolean = try {
        if (android.os.Build.VERSION.SDK_INT >= 30) {
            (la.flags and IFA_F_TEMPORARY) != 0
        } else {
            // Heuristic for API 26..29: Android appends "temporary" suffixes randomly; SLAAC
            // stable addresses contain the EUI-64 ff:fe marker or are the lowest-address form.
            val a = la.address.address
            val eui64 = (a[11].toInt() and 0xFF) == 0xFF && (a[12].toInt() and 0xFF) == 0xFE
            !eui64
        }
    } catch (_: Throwable) { false }

    fun isDeprecated(la: LinkAddress): Boolean = try {
        if (android.os.Build.VERSION.SDK_INT >= 30) (la.flags and FLAG_DEPRECATED) != 0 else false
    } catch (_: Throwable) { false }

    fun isGlobalUnicast6(addr: Inet6Address): Boolean {
        if (addr.isLinkLocalAddress || addr.isLoopbackAddress || addr.isMulticastAddress || addr.isAnyLocalAddress) return false
        val b = addr.address
        if ((b[0].toInt() and 0xFE) == 0xFC) return false        // fc00::/7 ULA
        if ((b[0].toInt() and 0xE0) == 0x20) return true          // 2000::/3 global unicast
        return false
    }

    fun carrierHint(v6: String): String {
        val s = v6.lowercase(Locale.ROOT)
        return when {
            s.startsWith("2408:") -> "中国联通"
            s.startsWith("2409:") -> "中国移动"
            s.startsWith("240e:") -> "中国电信"
            s.startsWith("2001:da8:") -> "教育网 CERNET"
            else -> "IPv6 网络"
        }
    }

    // ------------------------------------------------------------------
    // STUN (RFC 5389) port-preservation probe — mirrors Go probe.probeSTUN byte-for-byte.
    // ------------------------------------------------------------------

    /**
     * Binds UDP6 explicitly to [bindAddr]:[port] (0 = random safe high port 32768..59999) and sends
     * a Binding Request to Cloudflare's IPv6 STUN literal. Compares XOR-MAPPED-ADDRESS to the
     * local (addr, port): equal  =>  carrier preserves source port  =>  SPI hole-punch is viable.
     *
     * Request:  [0:2]=0x0001 [2:4]=0x0000 [4:8]=0x2112A442 [8:20]=random txid   (20 bytes)
     * Response: XOR-MAPPED-ADDRESS (0x0020), family 0x02:
     *   port = BE16(val[2:4]) xor 0x2112 ;  ip[i] = val[4+i] xor req[4+i]
     *
     * Blocking socket I/O; call from Dispatchers.IO.
     */
    fun stunProbe(bindAddr: Inet6Address, port: Int = 0, timeoutMs: Long = 3000): StunResult {
        val chosenPort = if (port != 0) port else randomSafePort()
        var ch: DatagramChannel? = null
        try {
            ch = DatagramChannel.open(StandardProtocolFamily.INET6)
            try {
                ch.bind(InetSocketAddress(bindAddr, chosenPort))
            } catch (e: Exception) {
                // Fall back to an ephemeral port if the preferred one is taken (Go does the same).
                ch.bind(InetSocketAddress(bindAddr, 0))
            }
            val localPort = (ch.localAddress as InetSocketAddress).port
            ch.configureBlocking(false)

            val req = ByteArray(20)
            req[1] = 0x01                                   // type 0x0001 Binding Request, len 0
            putUInt32(req, 4, 0x2112A442.toInt())           // magic cookie
            val txid = ByteArray(12).also { rng.nextBytes(it) }
            System.arraycopy(txid, 0, req, 8, 12)

            val t0 = System.nanoTime()
            val stunAddr = InetSocketAddress(InetAddress.getByName(STUN_HOST), STUN_PORT)
            ch.send(ByteBuffer.wrap(req), stunAddr)

            val buf = ByteBuffer.allocate(512)
            val deadline = t0 + timeoutMs * 1_000_000L
            while (System.nanoTime() < deadline) {
                buf.clear()
                val from = ch.receive(buf) as? InetSocketAddress
                if (from == null) { Thread.sleep(20); continue }
                if (from.port != STUN_PORT) continue
                val n = buf.position()
                if (n < 20) continue
                val pkt = ByteArray(n)
                buf.flip(); buf.get(pkt)
                // Response must echo our transaction id (magic cookie + txid).
                if (!pkt.copyOfRange(4, 20).contentEquals(req.copyOfRange(4, 20))) continue
                val rtt = (System.nanoTime() - t0) / 1_000_000.0
                val parsed = parseXorMappedAddress(pkt, req)
                    ?: return StunResult(false, "", false, false, rtt, "no XOR-MAPPED-ADDRESS")
                val sameAddr = parsed.first.hostAddress.equals(bindAddr.hostAddress, ignoreCase = true)
                val preserved = sameAddr && parsed.second == localPort
                return StunResult(
                    ok = true,
                    mappedEndpoint = "[${parsed.first.hostAddress}]:${parsed.second}",
                    portPreserved = preserved,
                    mappedMatchesLocalAddress = sameAddr,
                    rttMs = rtt,
                    error = "",
                )
            }
            return StunResult(false, "", false, false, (System.nanoTime() - t0) / 1_000_000.0, "STUN timeout")
        } catch (e: Exception) {
            return StunResult(false, "", false, false, 0.0, e.message ?: e.javaClass.simpleName)
        } finally {
            try { ch?.close() } catch (_: Exception) {}
        }
    }

    internal fun parseXorMappedAddress(pkt: ByteArray, req: ByteArray): Pair<Inet6Address, Int>? {
        var pos = 20
        while (pos + 4 <= pkt.size) {
            val at = readUInt16(pkt, pos)
            val al = readUInt16(pkt, pos + 2)
            pos += 4
            if (pos + al > pkt.size) break
            if (at == 0x0020 && al >= 20 && pkt[pos + 1].toInt() == 0x02) {
                val xport = readUInt16(pkt, pos + 2) xor 0x2112
                val ip = ByteArray(16) { i -> (pkt[pos + 4 + i].toInt() xor req[4 + i].toInt()).toByte() }
                return InetAddress.getByAddress(ip) as Inet6Address to xport
            }
            pos += (al + 3) and 3.inv()
        }
        return null
    }

    fun randomSafePort(): Int {
        repeat(24) {
            val p = 32768 + rng.nextInt(59999 - 32768 + 1)
            if (!isReservedOrNoisyPort(p)) return p
        }
        return 43127
    }

    /** Mirrors Go transport.isReservedOrNoisyPort + diagtest.isReservedOrNoisyPort. */
    fun isReservedOrNoisyPort(p: Int): Boolean = when {
        p == 51820 || p == 51821 -> true                 // WireGuard
        p == 4500 -> true                                 // IPsec NAT-T
        p == 3478 -> true                                 // STUN
        p == 5353 -> true                                 // mDNS
        p == 500 || p == 1701 || p == 1723 || p == 1194 -> true  // IKE/L2TP/PPTP/OpenVPN
        p == 34987 -> true                                // RoN DP8
        p in 6112..6119 -> true                           // War3
        p in 27015..27030 -> true                         // CS 1.6 / Valve
        p in 6881..6999 -> true                           // BitTorrent
        else -> false
    }

    private fun putUInt32(b: ByteArray, off: Int, v: Int) {
        b[off] = (v ushr 24).toByte(); b[off + 1] = (v ushr 16).toByte()
        b[off + 2] = (v ushr 8).toByte(); b[off + 3] = v.toByte()
    }

    private fun readUInt16(b: ByteArray, off: Int) = ((b[off].toInt() and 0xFF) shl 8) or (b[off + 1].toInt() and 0xFF)

    // ------------------------------------------------------------------
    // Network change callback (roaming) — design §4.2
    // ------------------------------------------------------------------

    /** Registers a default-network callback; returns a handle to unregister. */
    fun watchNetworkChanges(ctx: Context, onChange: (Network?) -> Unit): ConnectivityManager.NetworkCallback {
        val cm = ctx.getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
        val cb = object : ConnectivityManager.NetworkCallback() {
            override fun onAvailable(network: Network) = onChange(network)
            override fun onLost(network: Network) = onChange(null)
            override fun onLinkPropertiesChanged(network: Network, linkProperties: android.net.LinkProperties) = onChange(network)
        }
        cm.registerDefaultNetworkCallback(cb)
        return cb
    }

    fun unregister(ctx: Context, cb: ConnectivityManager.NetworkCallback) {
        try { (ctx.getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager).unregisterNetworkCallback(cb) } catch (_: Exception) {}
    }
}
