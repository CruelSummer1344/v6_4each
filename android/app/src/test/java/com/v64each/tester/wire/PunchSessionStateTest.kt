package com.v64each.tester.wire

import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import java.net.InetAddress
import java.net.InetSocketAddress

/**
 * Exercises the PunchSession state machine WITHOUT sockets: feeds Go-sealed frames straight into
 * handleRawFrame() and drives tickMaintenance() with synthetic clocks. Verifies the Go cadence:
 *   unknown -> (first authenticated frame) -> punched/direct
 *   punched + 25 s silence -> unknown (re-punch)
 *   unknown  + 120 s       -> unreachable (circuit breaker, probes stop)
 *   unreachable + triggerPunch -> unknown
 */
class PunchSessionStateTest {

    private val json = Json { ignoreUnknownKeys = true }
    private lateinit var vectors: JsonObject
    private val logs = ArrayList<String>()

    private val listener = object : PunchListener {
        override fun onLog(level: String, tag: String, message: String) { logs += "[$level/$tag] $message" }
        override fun onPeerStateChanged(peer: PeerState) {}
        override fun onPunchAck(peerId: String, rttMs: Double, endpoint: String) {}
        override fun onPingReport(peerId: String, report: PingReport) {}
    }

    @Before fun load() {
        val txt = javaClass.classLoader!!.getResourceAsStream("ref_vectors.json")!!.readBytes().toString(Charsets.UTF_8)
        vectors = json.parseToJsonElement(txt) as JsonObject
    }

    private fun hex(s: String) = s.chunked(2).map { it.toInt(16).toByte() }.toByteArray()
    private fun keys(k: String) = (vectors.getValue("keys") as JsonObject).getValue(k).jsonPrimitive.content

    /** Builds a session whose identity is "B" (the receiver of A's frames) without opening a socket. */
    private fun newSessionAsB(): PunchSession {
        val s = PunchSession(kotlinx.coroutines.CoroutineScope(kotlinx.coroutines.Dispatchers.Unconfined), listener)
        val privB = hex(keys("priv_b"))
        val pubB = hex(keys("pub_b"))
        PunchSession::class.java.getDeclaredField("localPriv").apply { isAccessible = true }.set(s, privB)
        PunchSession::class.java.getDeclaredField("localPub").apply { isAccessible = true }.set(s, pubB)
        PunchSession::class.java.getDeclaredField("localTag").apply { isAccessible = true }.set(s, FrameCodec.peerTag(pubB))
        PunchSession::class.java.getDeclaredField("localPeerId").apply { isAccessible = true }.set(s, "B-self")
        return s
    }

    private fun descOfA(): PeerDescriptor {
        val d = vectors.getValue("descriptor").jsonObject
        return PeerDescriptor(
            id = d.getValue("id").jsonPrimitive.content,
            name = d.getValue("name").jsonPrimitive.content,
            pk = d.getValue("pk").jsonPrimitive.content,
            v6 = d.getValue("v6").jsonPrimitive.content,
            p = d.getValue("p").jsonPrimitive.content.toInt(),
            vip = d.getValue("vip").jsonPrimitive.content,
            `in` = d.getValue("in").jsonPrimitive.content.toBoolean(),
            room = d.getValue("room").jsonPrimitive.content,
            role = d.getValue("role").jsonPrimitive.content,
        )
    }

    private fun frame(name: String): ByteArray =
        hex(vectors.getValue("frames_a_to_b").jsonArray.first { it.jsonObject.getValue("name").jsonPrimitive.content == name }
            .jsonObject.getValue("frame_hex").jsonPrimitive.content)

    private val fromA = InetSocketAddress(InetAddress.getByName("240e:446:e03:b6fc:8012:532b:2447:65ab"), 39481)

    @Test fun goPunchFrameEstablishesDirectPathAndIsAnswered() {
        val s = newSessionAsB()
        assertTrue(s.table.upsert(descOfA(), hex(keys("priv_b")), "B-self") { _, m -> logs += m } != null)
        val peer = s.table.all.single()
        assertEquals(PunchTimings.MODE_UNKNOWN, peer.routeMode)

        s.handleRawFrame(frame("punch"), fromA)

        // Descriptor says in=true (PC host is inbound-open) => Go would mark RouteDirect.
        assertEquals(PunchTimings.MODE_DIRECT, peer.routeMode)
        assertEquals(1L, peer.rxPkts.get())
        assertEquals("[240e:446:e03:b6fc:8012:532b:2447:65ab]:39481", "[${peer.endpoint.address.hostAddress}]:${peer.endpoint.port}")
        assertTrue("expected 'peer direct path established' log", logs.any { it.contains("peer direct path established") })
    }

    @Test fun descriptorWithInFalseYieldsPunchedInsteadOfDirect() {
        val s = newSessionAsB()
        s.table.upsert(descOfA().copy(`in` = false), hex(keys("priv_b")), "B-self") { _, m -> logs += m }
        val peer = s.table.all.single()
        s.handleRawFrame(frame("punch"), fromA)
        assertEquals(PunchTimings.MODE_PUNCHED, peer.routeMode)
    }

    @Test fun goPingProbeIsAcknowledged() {
        val s = newSessionAsB()
        s.table.upsert(descOfA(), hex(keys("priv_b")), "B-self") { _, m -> logs += m }
        s.handleRawFrame(frame("ping_probe"), fromA)
        assertTrue(logs.any { it.contains("rx ping-probe -> acked") })
    }

    @Test fun replayingSameGoFrameIsDroppedBySlidingWindow() {
        val s = newSessionAsB()
        s.table.upsert(descOfA(), hex(keys("priv_b")), "B-self") { _, m -> logs += m }
        val peer = s.table.all.single()
        s.handleRawFrame(frame("punch"), fromA)
        assertEquals(1L, peer.rxPkts.get())
        s.handleRawFrame(frame("punch"), fromA)          // identical counter -> rejected
        assertEquals("replayed frame must not be counted", 1L, peer.rxPkts.get())
    }

    @Test fun frameFromUnknownSenderTagIsIgnored() {
        val s = newSessionAsB()
        s.table.upsert(descOfA(), hex(keys("priv_b")), "B-self") { _, m -> logs += m }
        val f = frame("punch").copyOf()
        f[8] = (f[8].toInt() xor 0xFF).toByte()          // corrupt senderTag
        s.handleRawFrame(f, fromA)
        assertEquals(0L, s.table.all.single().rxPkts.get())
    }

    @Test fun roamingValidFrameFromNewSourceAddressMovesEndpoint() {
        val s = newSessionAsB()
        s.table.upsert(descOfA(), hex(keys("priv_b")), "B-self") { _, m -> logs += m }
        val peer = s.table.all.single()
        val newFrom = InetSocketAddress(InetAddress.getByName("2409:8900:1111:2222:3333:4444:5555:6666"), 51234)
        s.handleRawFrame(frame("punch"), newFrom)
        assertEquals(51234, peer.endpoint.port)
        assertTrue("roamed flag must be set", peer.roamed)
        assertTrue(logs.any { it.contains("peer endpoint roamed") })
    }

    @Test fun tickMaintenanceCadenceBurstSlowCircuitBreaker() {
        val s = newSessionAsB()
        s.table.upsert(descOfA(), hex(keys("priv_b")), "B-self") { _, m -> logs += m }
        val peer = s.table.all.single()
        val t0 = System.currentTimeMillis()
        peer.punchStartedAt = t0
        peer.lastSent = t0

        // NOTE: without a socket, sendControl() returns false and (like Go) does NOT advance lastSent.
        // We therefore emulate a successful send after each expected punch to model the real clock.
        fun tickAndModel(now: Long, expectSend: Boolean) {
            val before = peer.punchSent.get()
            s.tickMaintenance(now)
            val didSend = peer.punchSent.get() > before
            assertEquals("punch at +${now - t0}ms expected=$expectSend", expectSend, didSend)
            if (didSend) peer.lastSent = now   // emulate Go: lastSent = time.Now() on successful WriteToUDP
        }

        tickAndModel(t0 + 1_000, expectSend = true)                                  // in burst -> send
        tickAndModel(t0 + 10_000, expectSend = true)                                 // still burst -> send
        tickAndModel(t0 + 16_000, expectSend = true)                                 // burst over; lastSent 6s ago >= 5s -> send
        tickAndModel(t0 + 18_000, expectSend = false)                                // lastSent 2s ago < 5s -> NO send
        tickAndModel(t0 + 21_001, expectSend = true)                                 // 5s elapsed -> slow punch

        s.tickMaintenance(t0 + PunchTimings.CIRCUIT_BREAKER_MS + 1)                  // breaker trips
        assertEquals(PunchTimings.MODE_UNREACHABLE, peer.routeMode)
        val sentBefore = peer.punchSent.get()
        s.tickMaintenance(t0 + PunchTimings.CIRCUIT_BREAKER_MS + 10_000)
        assertEquals(sentBefore, peer.punchSent.get())                               // silent after breaker
        s.triggerPunch(peer.desc.id)
        assertEquals(PunchTimings.MODE_UNKNOWN, peer.routeMode)
        assertEquals(sentBefore + 1, peer.punchSent.get())                           // trigger fires one punch immediately
    }

    @Test fun punchedPathExpiresAfter25sOfSilenceAndRepunches() {
        val s = newSessionAsB()
        s.table.upsert(descOfA(), hex(keys("priv_b")), "B-self") { _, m -> logs += m }
        val peer = s.table.all.single()
        peer.routeMode = PunchTimings.MODE_PUNCHED
        val now = System.currentTimeMillis()
        peer.lastSeen = now - PunchTimings.PEER_LOST_MS - 1
        peer.lastSent = now
        s.tickMaintenance(now)
        assertEquals(PunchTimings.MODE_UNKNOWN, peer.routeMode)
        assertTrue(logs.any { it.contains("punched path expired") })
    }

    @Test fun pingPeerStatisticsMatchGoFormula() {
        val s = newSessionAsB()
        s.table.upsert(descOfA(), hex(keys("priv_b")), "B-self") { _, m -> logs += m }
        val peer = s.table.all.single()
        val r = s.buildPingReport(peer, sent = 5, rtts = listOf(10.0, 12.0, 14.0))
        assertEquals(5, r.sent); assertEquals(3, r.received)
        assertEquals(40.0, r.lossPct, 1e-9)
        assertEquals(10.0, r.minMs, 1e-9); assertEquals(14.0, r.maxMs, 1e-9)
        assertEquals(12.0, r.avgMs, 1e-9)
        assertEquals(2.0, r.jitterMs, 1e-9)     // mean(|12-10|, |14-12|) = 2.0
        assertTrue(r.verdict.contains("丢包 40%"))
    }

    @Test fun joinCodeRoundTripPreservesEveryField() {
        val d = descOfA()
        assertEquals(d, JoinCodeCodec.decode(JoinCodeCodec.encode(d)))
    }
}
