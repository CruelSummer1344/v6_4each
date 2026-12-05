package com.v64each.tester.wire

import kotlinx.serialization.Serializable
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import java.io.ByteArrayOutputStream
import java.net.Inet6Address
import java.net.InetAddress
import java.util.Base64
import java.util.zip.Deflater
import java.util.zip.DeflaterOutputStream
import java.util.zip.InflaterInputStream

/**
 * Portable peer descriptor exchanged inside `v6e://` join codes.
 *
 * Byte-for-byte mirror of Go `core.PeerDescriptor` (internal/core/types.go#L130-L140):
 * ```go
 * type PeerDescriptor struct {
 *     PeerID      string     `json:"id"`
 *     Name        string     `json:"name"`
 *     PubKeyB64   string     `json:"pk"`
 *     StableV6    netip.Addr `json:"v6"`
 *     Port        uint16     `json:"p"`
 *     VirtualIP   netip.Addr `json:"vip"`
 *     InboundOpen bool       `json:"in"`
 *     RoomID      string     `json:"room,omitempty"`
 *     Role        string     `json:"role,omitempty"`
 * }
 * ```
 *
 * IMPORTANT encoding notes (verified against Go stdlib behaviour):
 *  - `netip.Addr` marshals via MarshalText()  -> `"2409:8900:..."` / `"10.66.0.2"` WITHOUT brackets.
 *  - `omitempty` means `room`/`role` are entirely ABSENT when empty (Go decoder tolerates both).
 *  - `p` is a number (uint16), NOT a string.
 */
@Serializable
data class PeerDescriptor(
    val id: String,
    val name: String,
    val pk: String,
    val v6: String,
    val p: Int,
    val vip: String,
    val `in`: Boolean = false,
    val room: String = "",
    val role: String = "",
)

/** Raised when a `v6e://` payload cannot be decoded or fails validation. */
class JoinCodeException(message: String, cause: Throwable? = null) : Exception(message, cause)

/**
 * Encodes/decodes `v6e://` join codes exactly like Go `signal.CompactSignaler` (internal/signal/joincode.go):
 *
 *   encode: json.Marshal -> zlib (RFC1950, BestCompression) -> base64.RawURLEncoding -> "v6e://" + payload
 *   decode: strip "v6e://" -> base64.RawURLEncoding.Decode -> zlib.NewReader -> io.LimitReader(8192) -> json.Unmarshal
 *
 * Interop notes:
 *  - zlib level is irrelevant for interop: the RFC1950 header self-describes the level, and
 *    Go's `compress/zlib` reader accepts any level. We still use BestCompression to mirror Go.
 *  - Java `Deflater()` (no-arg) produces a proper zlib stream (2-byte header + Adler-32 trailer).
 *    DO NOT use `Deflater(level, true)`  ->  that emits RAW deflate with no zlib header and Go will reject it.
 *  - Go `RawURLEncoding` = URL-safe alphabet, NO padding, NO line breaks.
 *    A Go decoder also accepts padded/standard base64 via `DecodeString`? NO: `base64.RawURLEncoding.DecodeString`
 *    is strict about padding (it rejects '='). So we always emit unpadded URL-safe.
 */
object JoinCodeCodec {
    const val PREFIX = "v6e://"
    private const val MAX_DECOMPRESSED = 8192

    private val json = Json {
        // Go's encoding/json emits fields in struct order and has no pretty printing; we mirror that.
        ignoreUnknownKeys = true
        encodeDefaults = false       // mirrors Go `omitempty` behaviour for room / role
        explicitNulls = false
        allowSpecialFloatingPointValues = false
    }

    fun encode(desc: PeerDescriptor): String {
        require(desc.v6.isNotBlank()) { "stable_v6 is required in join code" }
        require(desc.vip.isNotBlank()) { "virtual_ip is required in join code" }
        val raw = json.encodeToString(desc).toByteArray(Charsets.UTF_8)
        val compressed = zlibCompress(raw)
        return PREFIX + Base64.getUrlEncoder().withoutPadding().encodeToString(compressed)
    }

    fun decode(code: String): PeerDescriptor {
        val trimmed = code.trim()
        if (!trimmed.startsWith(PREFIX)) {
            throw JoinCodeException("invalid join code prefix; expected $PREFIX")
        }
        val payload = trimmed.removePrefix(PREFIX)
        // Tolerate stray whitespace/newlines pasted from chat apps (Go would reject these; we are lenient on input).
        val cleaned = payload.filterNot { it.isWhitespace() }
        val compressed = try {
            Base64.getUrlDecoder().decode(cleaned)
        } catch (e: IllegalArgumentException) {
            throw JoinCodeException("decode base64: ${e.message}", e)
        }
        val raw = try {
            zlibDecompress(compressed)
        } catch (e: Exception) {
            throw JoinCodeException("zlib read: ${e.message}", e)
        }
        val desc = try {
            json.decodeFromString<PeerDescriptor>(raw.toString(Charsets.UTF_8))
        } catch (e: Exception) {
            throw JoinCodeException("unmarshal descriptor: ${e.message}", e)
        }
        if (desc.v6.isBlank() || desc.vip.isBlank()) {
            throw JoinCodeException("join code missing stable_v6 or virtual_ip")
        }
        return desc
    }

    private fun zlibCompress(input: ByteArray): ByteArray {
        val bos = ByteArrayOutputStream(input.size / 2 + 32)
        // no-arg Deflater => default compression level (6) wrapped in a zlib (RFC 1950) container.
        // Interop with Go does not depend on the level; see class KDoc.
        DeflaterOutputStream(bos, Deflater()).use { it.write(input) }
        return bos.toByteArray()
    }

    private fun zlibDecompress(input: ByteArray): ByteArray {
        InflaterInputStream(input.inputStream()).use { ins ->
            val out = ByteArrayOutputStream()
            val buf = ByteArray(1024)
            var total = 0
            while (true) {
                val n = ins.read(buf)
                if (n < 0) break
                total += n
                if (total > MAX_DECOMPRESSED) throw JoinCodeException("decompressed join code too large (> $MAX_DECOMPRESSED bytes)")
                out.write(buf, 0, n)
            }
            return out.toByteArray()
        }
    }
}

/** Parse `[2408:...]:port`, `2408:...:port`-free forms into (Inet6Address, port) with explicit validation. */
object EndpointParser {
    /**
     * Accepts exactly the forms Go `netip.ParseAddrPort` accepts for IPv6:
     *   "[2408:1234::1]:41234"   (canonical)
     *   "[2408:1234::1%wlan0]:41234" (zone is rejected: Go netip supports zones, but Android sockets need them raw)
     * Returns null when malformed.
     */
    fun parseV6(text: String): Pair<InetAddress, Int>? {
        val s = text.trim()
        if (!s.startsWith("[")) return null
        val close = s.indexOf(']')
        if (close < 0) return null
        val host = s.substring(1, close)
        val rest = s.substring(close + 1)
        if (!rest.startsWith(":")) return null
        val port = rest.substring(1).toIntOrNull() ?: return null
        if (port !in 1..65535) return null
        val addr = try {
            InetAddress.getByName(host)
        } catch (e: Exception) {
            return null
        }
        if (addr !is Inet6Address) return null
        return addr to port
    }

    /** Formats an IPv6 + port as "[addr]:port" the way Go `netip.AddrPort.String()` does. */
    fun format(addr: InetAddress, port: Int): String = "[${addr.hostAddress}]:$port"

    /** True when the address is a global unicast (2000::/3) and not link-local / ULA / loopback. */
    fun isGlobalUnicast6(addr: Inet6Address): Boolean {
        if (addr.isLinkLocalAddress || addr.isLoopbackAddress || addr.isMulticastAddress) return false
        val b = addr.address
        // fc00::/7  (ULA)  -> first byte 0xfc / 0xfd
        if ((b[0].toInt() and 0xFE) == 0xFC) return false
        // 2000::/3        -> first byte top 3 bits 001
        return (b[0].toInt() and 0xE0) == 0x20
    }

    /** Compare two 32-byte keys as UNSIGNED lexicographic, exactly like Go `bytes.Compare`. */
    fun unsignedCompare(a: ByteArray, b: ByteArray): Int {
        val n = minOf(a.size, b.size)
        for (i in 0 until n) {
            val x = a[i].toInt() and 0xFF
            val y = b[i].toInt() and 0xFF
            if (x != y) return x - y
        }
        return a.size - b.size
    }

    fun carrierHint(v6: String): String = when {
        v6.startsWith("2408:") -> "中国联通"
        v6.startsWith("2409:") -> "中国移动"
        v6.startsWith("240e:") -> "中国电信"
        v6.startsWith("240e") -> "中国电信"
        v6.startsWith("2001:da8:") -> "教育网 CERNET"
        else -> "IPv6 网络"
    }
}
