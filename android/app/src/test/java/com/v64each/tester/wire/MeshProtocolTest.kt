package com.v64each.tester.wire

import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.runBlocking
import kotlinx.serialization.encodeToString
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.net.InetAddress
import java.net.InetSocketAddress
import java.security.SecureRandom
import java.util.Base64

class MeshProtocolTest {

    private val logs = ArrayList<String>()
    private var suggested: Triple<String, String, String>? = null
    private val listener = object : PunchListener {
        override fun onLog(level: String, tag: String, message: String) { logs += "[$level] $message" }
        override fun onPeerStateChanged(peer: PeerState) {}
        override fun onPunchAck(peerId: String, rttMs: Double, endpoint: String) {}
        override fun onPingReport(peerId: String, report: PingReport) {}
        override fun onVIPSuggested(suggestedVip: String, fromName: String, reason: String) {
            suggested = Triple(suggestedVip, fromName, reason)
        }
    }

    private fun keypair(): Pair<ByteArray, ByteArray> {
        val priv = ByteArray(32).also { SecureRandom().nextBytes(it) }
        return priv to SessionCrypto.publicFromPrivate(priv)
    }

    private fun desc(id: String, name: String, vip: String, pub: ByteArray, role: String = "peer") = PeerDescriptor(
        id = id,
        name = name,
        pk = Base64.getEncoder().encodeToString(pub),
        v6 = "2408:1::${(id.hashCode() and 0xFF).toString(16)}",
        p = 40000,
        vip = vip,
        role = role,
    )

    private fun newSession(localPriv: ByteArray, localPub: ByteArray, localVip: String, localId: String): PunchSession {
        val s = PunchSession(CoroutineScope(Dispatchers.Unconfined), listener)
        PunchSession::class.java.getDeclaredField("localPriv").apply { isAccessible = true }.set(s, localPriv)
        PunchSession::class.java.getDeclaredField("localPub").apply { isAccessible = true }.set(s, localPub)
        PunchSession::class.java.getDeclaredField("localTag").apply { isAccessible = true }.set(s, FrameCodec.peerTag(localPub))
        PunchSession::class.java.getDeclaredField("localPeerId").apply { isAccessible = true }.set(s, localId)
        PunchSession::class.java.getDeclaredField("localVip").apply { isAccessible = true }.set(s, localVip)
        return s
    }

    @Test fun `vipConflict detects local and peer collisions`() {
        val (priv, pub) = keypair()
        val s = newSession(priv, pub, "10.66.0.2", "self")
        val (_, pubB) = keypair()
        val b = desc("B", "Bob", "10.66.0.3", pubB)
        assertNull(s.table.vipConflict(b, "10.66.0.2"))

        val (_, pubC) = keypair()
        val c = desc("C", "Carol", "10.66.0.2", pubC)
        val local = s.table.vipConflict(c, "10.66.0.2")
        assertNotNull(local)
        assertTrue(local!!.contains("本机"))

        assertNotNull(s.table.upsert(b, priv, "self") { _, _ -> })
        val (_, pubD) = keypair()
        val d = desc("D", "Dan", "10.66.0.3", pubD)
        val peer = s.table.vipConflict(d, "10.66.0.2")
        assertNotNull(peer)
        assertTrue(peer!!.contains("Bob"))
    }

    @Test fun `removePeer deletes only the requested peer`() {
        val (priv, pub) = keypair()
        val s = newSession(priv, pub, "10.66.0.2", "self")
        val (_, pubA) = keypair()
        val (_, pubB) = keypair()
        s.table.upsert(desc("A", "HostA", "10.66.0.1", pubA, "host"), priv, "self") { _, _ -> }
        s.table.upsert(desc("B", "PeerB", "10.66.0.3", pubB, "peer"), priv, "self") { _, _ -> }
        assertEquals(2, s.table.size)

        s.removePeer("B")
        assertEquals(1, s.table.size)
        assertNotNull(s.table.byId("A"))
        assertNull(s.table.byId("B"))
    }

    @Test fun `resolveV6Literal rejects non-literals without DNS`() {
        assertNull(PeerTable.resolveV6Literal("example.com"))
        assertNull(PeerTable.resolveV6Literal("127.0.0.1"))
        assertNull(PeerTable.resolveV6Literal("::"))
        assertNotNull(PeerTable.resolveV6Literal("[2408:8215::1]"))
        assertNotNull(PeerTable.resolveV6Literal("2409:8900::2"))
    }

    @Test fun `peer exchange introduces third parties and skips duplicate VIPs`() {
        val (privSelf, pubSelf) = keypair()
        val s = newSession(privSelf, pubSelf, "10.66.0.2", "self")
        val (_, pubB) = keypair()
        val (_, pubC) = keypair()
        val b = desc("B", "Bob", "10.66.0.3", pubB)
        val c = desc("C", "Carol", "10.66.0.2", pubC)
        val self = desc("self", "Me", "10.66.0.2", pubSelf)

        val payload = kotlinx.serialization.json.Json { encodeDefaults = true; explicitNulls = false }
            .encodeToString(listOf(b, c, self)).toByteArray(Charsets.UTF_8)
        s.handlePeerExchange(payload)

        assertNotNull(s.table.byId("B"))
        assertEquals("10.66.0.3", s.table.byId("B")!!.desc.vip)
        assertNull(s.table.byId("C"))
        assertNull(s.table.byId("self"))
    }

    @Test fun `peer exchange refreshes known peer VIP in place`() {
        val (privSelf, pubSelf) = keypair()
        val s = newSession(privSelf, pubSelf, "10.66.0.2", "self")
        val (_, pubB) = keypair()
        val b = desc("B", "Bob", "10.66.0.3", pubB)
        assertNotNull(s.table.upsert(b, privSelf, "self") { _, _ -> })

        val moved = b.copy(vip = "10.66.0.9")
        s.handlePeerExchange(kotlinx.serialization.json.Json { encodeDefaults = true; explicitNulls = false }
            .encodeToString(listOf(moved)).toByteArray(Charsets.UTF_8))
        assertEquals("10.66.0.9", s.table.byId("B")!!.desc.vip)

        val collides = b.copy(vip = "10.66.0.2")
        s.handlePeerExchange(kotlinx.serialization.json.Json { encodeDefaults = true; explicitNulls = false }
            .encodeToString(listOf(collides)).toByteArray(Charsets.UTF_8))
        assertEquals("10.66.0.9", s.table.byId("B")!!.desc.vip)
    }

    @Test fun `vip suggestion and relay envelope unwrap work properly`() {
        val (privSelf, pubSelf) = keypair()
        val s = newSession(privSelf, pubSelf, "10.66.0.2", "self")
        val (privHost, pubHost) = keypair()
        val host = desc("host", "HostA", "10.66.0.1", pubHost, "host")
        assertNotNull(s.table.upsert(host, privSelf, "self") { _, _ -> })

        val hostCrypto = SessionCrypto.create(privHost, pubSelf, monotonicBase = true)
        val body = VIPSuggestMsg(suggested_vip = "10.66.0.7", from = "host", from_name = "HostA", reason = "dup")
        val inner = FrameCodec.sealFrame(
            hostCrypto,
            FrameCodec.MSG_VIP_SUGGEST,
            FrameCodec.peerTag(pubHost),
            pubSelf,
            kotlinx.serialization.json.Json { encodeDefaults = true }.encodeToString(body).toByteArray(Charsets.UTF_8),
        )
        // Wrap inside MSG_RELAY_ENVELOPE targeted at selfTag -> must still decrypt & surface!
        val env = FrameCodec.peerTag(pubSelf) + inner
        val outer = FrameCodec.sealFrame(hostCrypto, FrameCodec.MSG_RELAY_ENVELOPE, FrameCodec.peerTag(pubHost), pubSelf, env)
        s.handleRawFrame(outer, InetSocketAddress(InetAddress.getByName("::1"), 1))
        assertEquals(Triple("10.66.0.7", "HostA", "dup"), suggested)
    }

    @Test fun `monotonic session base skips prior replay window across restart`() {
        val (privA, pubA) = keypair()
        val (privB, pubB) = keypair()
        val rxB = SessionCrypto.create(privB, pubA, monotonicBase = true)

        val txA1 = SessionCrypto.create(privA, pubB, monotonicBase = true)
        val f1 = FrameCodec.sealFrame(txA1, FrameCodec.MSG_KEEPALIVE, FrameCodec.peerTag(pubA), pubB, ByteArray(4))
        val u1 = FrameCodec.unmaskHeader(f1, pubB)!!
        assertNotNull(rxB.open(u1.counter, u1.aad, u1.ciphertext))

        // Restart A with persisted keys -> next session counter must strictly exceed u1.counter.
        val txA2 = SessionCrypto.create(privA, pubB, monotonicBase = true)
        val f2 = FrameCodec.sealFrame(txA2, FrameCodec.MSG_KEEPALIVE, FrameCodec.peerTag(pubA), pubB, ByteArray(4))
        val u2 = FrameCodec.unmaskHeader(f2, pubB)!!
        assertTrue(u2.counter > u1.counter)
        assertNotNull("restarted session must not fail replay protection", rxB.open(u2.counter, u2.aad, u2.ciphertext))
    }

    @Test fun `matrix targets skip self id and flag unknown targets`() = runBlocking {
        val (priv, pub) = keypair()
        val s = newSession(priv, pub, "10.66.0.2", "self")
        val rows = s.runMatrixTargets(listOf("self", "missing-peer"), 1)
        assertEquals(1, rows.size)
        assertEquals("missing-peer", rows[0].to)
        assertEquals("not_in_table", rows[0].reason)
    }
}
