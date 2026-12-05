package com.v64each.tester.wire

import java.security.MessageDigest
import java.security.SecureRandom

/**
 * Obfuscated frame codec, byte-for-byte mirror of Go `transport` codec.go.
 *
 * Wire layout (zero static magic bytes, zero cleartext tags, zero cleartext counters):
 * ```
 * [0:8]   8B CSPRNG random salt
 * [8:16]  senderTag XOR mask[0:8]       (senderTag = sender public key[0:8])
 * [16:24] uint64_be(seq) XOR mask[8:16]
 * [24:]   AES-256-GCM([1B msgType][payload], AAD = pkt[0:24])   (+16B tag)
 * ```
 * `mask = SHA256("v6_4each/hdr-mask/v2/" + receiverPub[32] + salt[8])[0:16]`
 *   - sender seals with receiverPub = PEER public key
 *   - receiver unmasks with localPub = OWN public key
 *
 * Control-message padding (`PackControlWithPadding`):
 * ```
 * [1B padLen (24..112)] || core[coreLen] || randomPad[padLen]
 * ```
 */
object FrameCodec {
    const val WIRE_HEADER_LEN = 24
    const val GCM_TAG_LEN = 16
    const val MIN_FRAME_LEN = WIRE_HEADER_LEN + 1 + GCM_TAG_LEN   // 41

    const val MSG_DATA = 0x01
    const val MSG_PUNCH = 0x02
    const val MSG_PUNCH_ACK = 0x03
    const val MSG_KEEPALIVE = 0x04
    const val MSG_RELAY_ENVELOPE = 0x05
    const val MSG_PING_PROBE = 0x06
    const val MSG_PING_ACK = 0x07
    // Go codec.go: peer exchange + mesh connectivity protocol (JSON payloads inside the AEAD session).
    const val MSG_PEER_EXCHANGE = 0x08
    const val MSG_MATRIX_REQUEST = 0x09
    const val MSG_MATRIX_ACK = 0x0A
    const val MSG_MATRIX_REPORT = 0x0B
    const val MSG_VIP_SUGGEST = 0x0C

    private const val MASK_PREFIX = "v6_4each/hdr-mask/v2/"
    private const val PAD_MIN = 24
    private const val PAD_RANGE = 89   // 24..112 inclusive  (Go: 24 + r%89)

    private val rng = SecureRandom()

    /** First 8 bytes of a public key (Go `PeerTag`). */
    fun peerTag(pubKey: ByteArray): ByteArray = pubKey.copyOfRange(0, 8)

    /** Go `deriveHeaderMask(receiverPub, salt8)`. */
    fun deriveHeaderMask(receiverPub: ByteArray, salt8: ByteArray): ByteArray {
        require(receiverPub.size == 32) { "receiver public key must be 32 bytes" }
        require(salt8.size == 8) { "salt must be 8 bytes" }
        val md = MessageDigest.getInstance("SHA-256")
        md.update(MASK_PREFIX.toByteArray(Charsets.US_ASCII))
        md.update(receiverPub)
        md.update(salt8)
        return md.digest().copyOfRange(0, 16)
    }

    /**
     * Seals `payload` for `receiverPub`. Mirrors Go `SealFrame`.
     * Returns the full frame (header + ciphertext + tag).
     */
    fun sealFrame(sc: SessionCrypto, msgType: Int, senderTag: ByteArray, receiverPub: ByteArray, payload: ByteArray): ByteArray {
        val header = ByteArray(WIRE_HEADER_LEN)
        fillRandom(header, 0, 8)                                 // salt
        val mask = deriveHeaderMask(receiverPub, header.copyOfRange(0, 8))
        for (i in 0 until 8) {
            header[8 + i] = (senderTag[i].toInt() xor mask[i].toInt()).toByte()
        }
        val counter = sc.nextCounter()
        for (i in 0 until 8) {
            val shift = 56 - i * 8
            val seqByte = (counter ushr shift).toByte()
            header[16 + i] = (seqByte.toInt() xor mask[8 + i].toInt()).toByte()
        }
        val plain = ByteArray(1 + payload.size)
        plain[0] = msgType.toByte()
        System.arraycopy(payload, 0, plain, 1, payload.size)

        val ct = sc.sealWithCounter(counter, header, plain)
        val out = ByteArray(WIRE_HEADER_LEN + ct.size)
        System.arraycopy(header, 0, out, 0, WIRE_HEADER_LEN)
        System.arraycopy(ct, 0, out, WIRE_HEADER_LEN, ct.size)
        return out
    }

    /** Result of unmasking a frame header. */
    data class Unmasked(
        val senderTag: ByteArray,
        val counter: Long,
        val aad: ByteArray,
        val ciphertext: ByteArray,
    )

    /**
     * Recovers senderTag + counter using OUR public key. Mirrors Go `UnmaskHeader`.
     * Returns null if the frame is too short.
     */
    fun unmaskHeader(pkt: ByteArray, localPub: ByteArray): Unmasked? {
        if (pkt.size < MIN_FRAME_LEN) return null
        val mask = deriveHeaderMask(localPub, pkt.copyOfRange(0, 8))
        val senderTag = ByteArray(8)
        for (i in 0 until 8) senderTag[i] = (pkt[8 + i].toInt() xor mask[i].toInt()).toByte()
        val seqBytes = ByteArray(8)
        for (i in 0 until 8) seqBytes[i] = (pkt[16 + i].toInt() xor mask[8 + i].toInt()).toByte()
        var counter = 0L
        for (b in seqBytes) counter = (counter shl 8) or (b.toLong() and 0xFF)
        val aad = pkt.copyOfRange(0, WIRE_HEADER_LEN)
        val ct = pkt.copyOfRange(WIRE_HEADER_LEN, pkt.size)
        return Unmasked(senderTag, counter, aad, ct)
    }

    /** Decrypted message. */
    data class Message(val type: Int, val body: ByteArray)

    /** Splits `plaintext` produced by [SessionCrypto.open] into (msgType, body). */
    fun splitMessage(plain: ByteArray): Message? {
        if (plain.isEmpty()) return null
        return Message(plain[0].toInt() and 0xFF, plain.copyOfRange(1, plain.size))
    }

    /** Go `PackControlWithPadding(core)`. */
    fun packControlWithPadding(core: ByteArray): ByteArray {
        val r = ByteArray(1)
        rng.nextBytes(r)
        val padLen = PAD_MIN + (r[0].toInt() and 0xFF) % PAD_RANGE
        val out = ByteArray(1 + core.size + padLen)
        out[0] = padLen.toByte()
        System.arraycopy(core, 0, out, 1, core.size)
        fillRandom(out, 1 + core.size, padLen)
        return out
    }

    /** Fills `dst[off, off+len)` with CSPRNG bytes (avoids JDK17-only SecureRandom.nextBytes(arr,off,len)). */
    private fun fillRandom(dst: ByteArray, off: Int, len: Int) {
        val tmp = ByteArray(len)
        rng.nextBytes(tmp)
        System.arraycopy(tmp, 0, dst, off, len)
    }

    /**
     * Go `UnpackControlWithPadding(padded, coreLen)`. Strict length check:
     * `len(padded) == 1 + coreLen + padded[0]` must hold exactly.
     */
    fun unpackControlWithPadding(padded: ByteArray, coreLen: Int): ByteArray? {
        if (padded.size < 1 + coreLen) return null
        val padLen = padded[0].toInt() and 0xFF
        if (padded.size != 1 + coreLen + padLen) return null
        return padded.copyOfRange(1, 1 + coreLen)
    }

    // ---- big-endian helpers ----
    fun putUInt64(b: ByteArray, off: Int, v: Long) {
        for (i in 0 until 8) b[off + i] = (v ushr (56 - i * 8)).toByte()
    }

    fun readUInt64(b: ByteArray, off: Int = 0): Long {
        var v = 0L
        for (i in 0 until 8) v = (v shl 8) or (b[off + i].toLong() and 0xFF)
        return v
    }

    fun putUInt32(b: ByteArray, off: Int, v: Int) {
        b[off] = (v ushr 24).toByte(); b[off + 1] = (v ushr 16).toByte()
        b[off + 2] = (v ushr 8).toByte(); b[off + 3] = v.toByte()
    }

    fun readUInt32(b: ByteArray, off: Int = 0): Int {
        return ((b[off].toInt() and 0xFF) shl 24) or ((b[off + 1].toInt() and 0xFF) shl 16) or
            ((b[off + 2].toInt() and 0xFF) shl 8) or (b[off + 3].toInt() and 0xFF)
    }

    fun randomBytes(n: Int): ByteArray = ByteArray(n).also { rng.nextBytes(it) }
}
