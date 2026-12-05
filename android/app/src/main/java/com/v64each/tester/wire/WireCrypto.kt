package com.v64each.tester.wire

import com.google.crypto.tink.subtle.X25519
import java.security.GeneralSecurityException
import java.security.MessageDigest
import java.util.concurrent.atomic.AtomicLong
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

/**
 * Directional AES-256-GCM session derived from X25519, byte-for-byte compatible with Go
 * `transport.SessionCrypto` (internal/transport/crypto.go).
 */
class SessionCrypto private constructor(
    private val txKey: ByteArray,
    private val rxKey: ByteArray,
    private val txDirTag: ByteArray,
    private val rxDirTag: ByteArray,
    initialCounter: Long,
) {
    private val txCounter = AtomicLong(initialCounter)

    private val rxLock = Any()
    private var rxSeen = false
    private var rxMaxSeq = 0L
    private var rxBitmap = 0L

    companion object {
        private const val PREFIX = "v6_4each/aes256gcm/v2/"
        private val LO_TO_HI = "lo->hi".toByteArray(Charsets.US_ASCII)
        private val HI_TO_LO = "hi->lo".toByteArray(Charsets.US_ASCII)
        private val TAG_LOHI = "LOHI".toByteArray(Charsets.US_ASCII)
        private val TAG_HILO = "HILO".toByteArray(Charsets.US_ASCII)
        private const val WINDOW = 64L

        private val lastInitBase = AtomicLong(0L)

        /**
         * Returns a positive 59-bit strictly monotonic TX counter base derived from wall-clock microseconds,
         * preventing anti-replay rejection when persisted keys are reused across restarts.
         */
        fun nextCounterBase(): Long {
            val nowMicros = System.currentTimeMillis() * 1000L
            var base = (nowMicros shl 8) and 0x7FFF_FFFF_FFFF_FFFFL
            while (true) {
                val prev = lastInitBase.get()
                if (base <= prev) {
                    base = prev + 65536L
                }
                if (lastInitBase.compareAndSet(prev, base)) {
                    return base
                }
            }
        }

        fun generateKeyPair(): Pair<ByteArray, ByteArray> {
            val priv = X25519.generatePrivateKey()
            val pub = X25519.publicFromPrivate(priv)
            return priv to pub
        }

        fun publicFromPrivate(priv: ByteArray): ByteArray = X25519.publicFromPrivate(priv)

        fun create(localPriv: ByteArray, remotePub: ByteArray, monotonicBase: Boolean = false): SessionCrypto {
            require(localPriv.size == 32) { "local private key must be 32 bytes" }
            require(remotePub.size == 32) { "remote public key must be 32 bytes" }
            val localPub = X25519.publicFromPrivate(localPriv)
            val secret = try {
                X25519.computeSharedSecret(localPriv, remotePub)
            } catch (e: GeneralSecurityException) {
                throw GeneralSecurityException("ecdh failed: ${e.message}", e)
            }

            val localIsLow = EndpointParser.unsignedCompare(localPub, remotePub) <= 0
            val lo: ByteArray
            val hi: ByteArray
            if (localIsLow) {
                lo = localPub; hi = remotePub
            } else {
                lo = remotePub; hi = localPub
            }

            val keyLoToHi = derive(LO_TO_HI, secret, lo, hi)
            val keyHiToLo = derive(HI_TO_LO, secret, lo, hi)
            val initCtr = if (monotonicBase) nextCounterBase() else 0L

            return if (localIsLow) {
                SessionCrypto(keyLoToHi, keyHiToLo, TAG_LOHI, TAG_HILO, initCtr)
            } else {
                SessionCrypto(keyHiToLo, keyLoToHi, TAG_HILO, TAG_LOHI, initCtr)
            }
        }

        private fun derive(label: ByteArray, secret: ByteArray, lo: ByteArray, hi: ByteArray): ByteArray {
            val md = MessageDigest.getInstance("SHA-256")
            md.update(PREFIX.toByteArray(Charsets.US_ASCII))
            md.update(label)
            md.update(secret)
            md.update(lo)
            md.update(hi)
            return md.digest()
        }

        private fun nonce(dirTag: ByteArray, counter: Long): ByteArray {
            val n = ByteArray(12)
            System.arraycopy(dirTag, 0, n, 0, 4)
            n[4] = (counter ushr 56).toByte()
            n[5] = (counter ushr 48).toByte()
            n[6] = (counter ushr 40).toByte()
            n[7] = (counter ushr 32).toByte()
            n[8] = (counter ushr 24).toByte()
            n[9] = (counter ushr 16).toByte()
            n[10] = (counter ushr 8).toByte()
            n[11] = counter.toByte()
            return n
        }
    }

    fun nextCounter(): Long = txCounter.updateAndGet { v -> if (v == Long.MAX_VALUE) 1 else v + 1 }

    fun sealWithCounter(counter: Long, aad: ByteArray, plaintext: ByteArray): ByteArray {
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(txKey, "AES"), GCMParameterSpec(128, nonce(txDirTag, counter)))
        cipher.updateAAD(aad)
        return cipher.doFinal(plaintext)
    }

    fun open(counter: Long, aad: ByteArray, ciphertext: ByteArray): ByteArray? {
        if (!checkWindow(counter)) return null
        val plain = try {
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.DECRYPT_MODE, SecretKeySpec(rxKey, "AES"), GCMParameterSpec(128, nonce(rxDirTag, counter)))
            cipher.updateAAD(aad)
            cipher.doFinal(ciphertext)
        } catch (e: GeneralSecurityException) {
            null
        } ?: return null
        commitWindow(counter)
        return plain
    }

    private fun checkWindow(seq: Long): Boolean {
        if (seq == 0L) return false
        synchronized(rxLock) {
            if (!rxSeen) return true
            if (seq > rxMaxSeq) return true
            val diff = rxMaxSeq - seq
            if (diff >= WINDOW) return false
            return (rxBitmap and (1L shl diff.toInt())) == 0L
        }
    }

    private fun commitWindow(seq: Long) {
        synchronized(rxLock) {
            if (!rxSeen) {
                rxSeen = true
                rxMaxSeq = seq
                rxBitmap = 1L
                return
            }
            if (seq > rxMaxSeq) {
                val shift = seq - rxMaxSeq
                rxBitmap = if (shift >= WINDOW) 1L else (rxBitmap shl shift.toInt()) or 1L
                rxMaxSeq = seq
                return
            }
            val diff = rxMaxSeq - seq
            if (diff < WINDOW) rxBitmap = rxBitmap or (1L shl diff.toInt())
        }
    }
}

class FrameException(message: String) : Exception(message)
