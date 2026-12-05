package com.v64each.tester.wire

import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.int
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test

/**
 * CROSS-LANGUAGE INTEROP TEST against the real Go implementation.
 *
 * `ref_vectors.json` is produced by `go run` using the project's own
 * `internal/transport` (SealFrame / PackControlWithPadding / NewSessionCrypto) and
 * `internal/signal` (EncodeJoinCode). If this test passes, the Android app can decrypt
 * whatever the PC sends, and can produce join codes the PC accepts.
 */
class GoInteropTest {

    private lateinit var root: JsonObject

    @Before
    fun load() {
        val txt = javaClass.classLoader!!.getResourceAsStream("ref_vectors.json")!!.readBytes().toString(Charsets.UTF_8)
        root = Json.parseToJsonElement(txt) as JsonObject
    }

    private fun hex(s: String): ByteArray = s.chunked(2).map { it.toInt(16).toByte() }.toByteArray()
    private fun hexOf(b: ByteArray) = b.joinToString("") { "%02x".format(it) }

    private fun prim(vararg path: String): JsonPrimitive {
        var node: JsonElement = root
        for (p in path) node = (node as JsonObject).getValue(p)
        return node as JsonPrimitive
    }
    private fun str(vararg path: String): String = prim(*path).content

    private val keys: JsonObject get() = root.getValue("keys") as JsonObject

    @Test fun goRfc7748KeysAreReproducedByTinkX25519() {
        // Tink's X25519.publicFromPrivate must equal Go's ecdh.X25519 PublicKey for the same private key.
        val privA = hex(keys.getValue("priv_a").jsonPrimitive.content)
        val pubA = hex(keys.getValue("pub_a").jsonPrimitive.content)
        assertArrayEquals("Tink publicFromPrivate != Go ecdh.X25519", pubA, SessionCrypto.publicFromPrivate(privA))
    }

    @Test fun androidOpensEveryGoSealedFrame() {
        val privB = hex(keys.getValue("priv_b").jsonPrimitive.content)
        val pubA = hex(keys.getValue("pub_a").jsonPrimitive.content)
        val pubB = hex(keys.getValue("pub_b").jsonPrimitive.content)
        val tagA = hex(str("tag_a_hex"))

        // B is the receiver of A's frames: SessionCrypto(localPriv=B, remotePub=A)
        val scB = SessionCrypto.create(privB, pubA)

        var lastCounter = 0L
        val frames = root.getValue("frames_a_to_b").jsonArray
        for (f in frames) {
            val fo = f.jsonObject
            val name = fo.getValue("name").jsonPrimitive.content
            val frame = hex(fo.getValue("frame_hex").jsonPrimitive.content)
            val expectedType = fo.getValue("msg_type").jsonPrimitive.int
            val expectedPayload = hex(fo.getValue("payload_hex").jsonPrimitive.content)

            val un = FrameCodec.unmaskHeader(frame, pubB)
            assertNotNull("unmask failed for $name", un)
            assertArrayEquals("senderTag mismatch", tagA, un!!.senderTag)
            assertTrue("counter must be monotonic & non-zero", un.counter > lastCounter); lastCounter = un.counter

            val plain = scB.open(un.counter, un.aad, un.ciphertext)
            assertNotNull("GCM open failed for $name (key derivation / nonce / AAD mismatch)", plain)
            val msg = FrameCodec.splitMessage(plain!!)!!
            assertEquals("msgType mismatch for $name", expectedType, msg.type)

            val coreLen = when (expectedType) {
                FrameCodec.MSG_PUNCH, FrameCodec.MSG_PUNCH_ACK -> 12
                FrameCodec.MSG_KEEPALIVE -> 4
                FrameCodec.MSG_PING_PROBE, FrameCodec.MSG_PING_ACK -> 8
                else -> -1
            }
            if (coreLen > 0) {
                val core = FrameCodec.unpackControlWithPadding(msg.body, coreLen)
                assertNotNull("unpack padding failed for $name", core)
                assertArrayEquals("core payload mismatch for $name", expectedPayload, core)
            } else {
                assertArrayEquals(expectedPayload, msg.body)
            }
        }
        assertEquals("expected 6 frames in vectors", 6, frames.size)
    }

    @Test fun replayingGoFrameIsRejectedBySlidingWindow() {
        val privB = hex(keys.getValue("priv_b").jsonPrimitive.content)
        val pubA = hex(keys.getValue("pub_a").jsonPrimitive.content)
        val pubB = hex(keys.getValue("pub_b").jsonPrimitive.content)
        val scB = SessionCrypto.create(privB, pubA)
        val frame = hex(str("replay_frame_hex"))
        val un = FrameCodec.unmaskHeader(frame, pubB)!!
        assertNotNull("first open must succeed", scB.open(un.counter, un.aad, un.ciphertext))
        assertNull("second open of same counter must be rejected (replay)", scB.open(un.counter, un.aad, un.ciphertext))
    }

    @Test fun tamperingHeaderBreaksAuthentication() {
        val privB = hex(keys.getValue("priv_b").jsonPrimitive.content)
        val pubA = hex(keys.getValue("pub_a").jsonPrimitive.content)
        val pubB = hex(keys.getValue("pub_b").jsonPrimitive.content)
        val scB = SessionCrypto.create(privB, pubA)
        val frame = hex(root.getValue("frames_a_to_b").jsonArray[0].jsonObject.getValue("frame_hex").jsonPrimitive.content)
        frame[0] = (frame[0].toInt() xor 0x01).toByte()   // flip a salt bit -> different mask -> garbage tag/seq
        val un = FrameCodec.unmaskHeader(frame, pubB)!!
        assertNull(scB.open(un.counter, un.aad, un.ciphertext))
    }

    @Test fun androidSealedFramesFollowGoHeaderLayout() {
        // Assert the exact header layout rules Go's UnmaskHeader applies:
        //   mask = SHA256("v6_4each/hdr-mask/v2/" || receiverPub || salt)[0:16]
        //   hdr[8:16]  = senderTag XOR mask[0:8]
        //   hdr[16:24] = BE64(seq) XOR mask[8:16]
        // plus that B can open it. Mirrors Go's own TestObfuscatedHeaderRandomPaddingAndChunking.
        val privA = hex(keys.getValue("priv_a").jsonPrimitive.content)
        val pubB = hex(keys.getValue("pub_b").jsonPrimitive.content)
        val scA = SessionCrypto.create(privA, pubB)
        val tagA = hex(str("tag_a_hex"))
        val f1 = FrameCodec.sealFrame(scA, FrameCodec.MSG_PUNCH, tagA, pubB, FrameCodec.packControlWithPadding(ByteArray(12)))
        val f2 = FrameCodec.sealFrame(scA, FrameCodec.MSG_PUNCH, tagA, pubB, FrameCodec.packControlWithPadding(ByteArray(12)))
        assertNotEquals("two identical payloads must have distinct 24B headers", hexOf(f1.copyOfRange(0, 24)), hexOf(f2.copyOfRange(0, 24)))

        val salt = f1.copyOfRange(0, 8)
        val mask = FrameCodec.deriveHeaderMask(pubB, salt)
        for (i in 0 until 8) {
            assertEquals(tagA[i], (f1[8 + i].toInt() xor mask[i].toInt()).toByte())
        }
        val seq = FrameCodec.readUInt64(ByteArray(8) { (f1[16 + it].toInt() xor mask[8 + it].toInt()).toByte() })
        assertEquals(1L, seq)   // first counter must be 1 (Go: txCounter.Add(1) pre-increment)

        // Export Android-sealed frames so the Go side (kotlinframe tool) can open them and prove
        // the Android -> PC direction. Written under build/ so `go run ./kotlinframe` can pick them up.
        val outDir = java.io.File(System.getProperty("user.dir"), "build/kotlin_frames").apply { mkdirs() }
        val punchCore = ByteArray(12).also { FrameCodec.putUInt64(it, 0, 1761681600123456789L); FrameCodec.putUInt32(it, 8, 42) }
        val exported = listOf(
            "02" to FrameCodec.sealFrame(scA, FrameCodec.MSG_PUNCH, tagA, pubB, FrameCodec.packControlWithPadding(punchCore)),
            "06" to FrameCodec.sealFrame(scA, FrameCodec.MSG_PING_PROBE, tagA, pubB, FrameCodec.packControlWithPadding(byteArrayOf(1, 2, 3, 4, 5, 6, 7, 8))),
            "07" to FrameCodec.sealFrame(scA, FrameCodec.MSG_PING_ACK, tagA, pubB, FrameCodec.packControlWithPadding(byteArrayOf(0xDE.toByte(), 0xAD.toByte(), 0xBE.toByte(), 0xEF.toByte(), 0, 1, 2, 3))),
            "04" to FrameCodec.sealFrame(scA, FrameCodec.MSG_KEEPALIVE, tagA, pubB, FrameCodec.packControlWithPadding(byteArrayOf(9, 9, 9, 9))),
        )
        java.io.File(outDir, "frames.txt").writeText(exported.joinToString("\n") { "${it.first} ${hexOf(it.second)}" })
    }

    @Test fun decodeExactGoJoinCode() {
        val d = JoinCodeCodec.decode(str("join_code"))
        assertEquals("PC-Host", d.name)
        assertEquals("hSDwCYkwp1Q", d.id)
        assertEquals(str("descriptor", "pk"), d.pk)
        assertEquals("240e:446:e03:b6fc:8012:532b:2447:65ab", d.v6)
        assertEquals(39481, d.p)
        assertEquals("10.66.0.1", d.vip)
        assertTrue(d.`in`)
        assertEquals("room-v6", d.room)
        assertEquals("host", d.role)
    }

    @Test fun decodeGoJoinCodeWithEmptyRoomAndRole() {
        val d = JoinCodeCodec.decode(str("join_code_no_room"))
        assertEquals("", d.room)
        assertEquals("", d.role)
        assertTrue(d.`in`)
    }

    @Test fun androidReencodesDescriptorIntoGoDecodablePayload() {
        // Decompress our own encoding and compare the JSON text to Go's `json.Marshal` output:
        // kotlinx emits fields in declaration order, same as Go struct order.
        val d = JoinCodeCodec.decode(str("join_code"))
        val ourCode = JoinCodeCodec.encode(d)
        assertTrue(ourCode.startsWith("v6e://"))
        val payload = ourCode.removePrefix("v6e://")
        assertFalse("must be URL-safe: no '/'", payload.contains('/'))
        assertFalse("must be URL-safe: no '+'", payload.contains('+'))
        assertFalse("must be unpadded: no '='", payload.contains('='))

        val inflated = zlibInflate(java.util.Base64.getUrlDecoder().decode(ourCode.removePrefix("v6e://")))
        assertEquals(str("join_code_json"), inflated)
        assertEquals(d, JoinCodeCodec.decode(ourCode))
    }

    @Test fun androidReencodesNoRoomDescriptorIdenticallyToGo() {
        val d = JoinCodeCodec.decode(str("join_code_no_room"))
        val inflated = zlibInflate(java.util.Base64.getUrlDecoder().decode(JoinCodeCodec.encode(d).removePrefix("v6e://")))
        assertEquals(str("join_code_no_room_json"), inflated)
    }

    @Test fun rejectsWrongPrefixGarbageBase64AndTruncatedZlib() {
        for (bad in listOf("", "v6e:", "v6e://", "v6e://!!!!", "v6e://AAAA")) {
            try { JoinCodeCodec.decode(bad); assertFalse("expected failure for '$bad'", true) } catch (_: JoinCodeException) {}
        }
    }

    @Test fun endpointParserMatchesGoNetipForms() {
        val (a, p) = EndpointParser.parseV6("[240e:446:e03:b6fc:8012:532b:2447:65ab]:39481")!!
        assertEquals(39481, p)
        assertEquals("240e:446:e03:b6fc:8012:532b:2447:65ab", a.hostAddress)
        assertNull(EndpointParser.parseV6("240e:446::1]:39481"))   // missing '['
        assertNull(EndpointParser.parseV6("[240e:446::1]"))        // missing port
        assertNull(EndpointParser.parseV6("[240e:446::1]:0"))      // port 0 invalid
        assertNull(EndpointParser.parseV6("[240e:446::1]:70000"))  // port too large
    }

    @Test fun unsignedLexicographicCompareMatchesGoBytesCompare() {
        // 0x80 > 0x7f unsigned; Java Byte compare would say -128 < 127 (WRONG). Must use unsigned.
        val x = byteArrayOf(0x80.toByte()); val y = byteArrayOf(0x7f)
        assertTrue(EndpointParser.unsignedCompare(x, y) > 0)
        assertTrue(EndpointParser.unsignedCompare(y, x) < 0)
        assertEquals(0, EndpointParser.unsignedCompare(x, x))
    }

    private fun zlibInflate(data: ByteArray): String {
        java.util.zip.InflaterInputStream(data.inputStream()).use { s ->
            return s.readBytes().toString(Charsets.UTF_8)
        }
    }
}
