package org.nexus.p2p.mesh

import java.io.DataInputStream
import java.io.DataOutputStream
import java.net.ServerSocket
import java.net.Socket
import java.util.concurrent.CopyOnWriteArrayList
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.nexus.p2p.messaging.Messenger
import org.nexus.p2p.messaging.MessageStatus
import org.nexus.p2p.storage.Vault

class MeshNodeTest {
    private var now = 1_900_000_000_000L
    private val clock: () -> Long = { now }

    private class Phone(val node: MeshNode, val inbox: CopyOnWriteArrayList<String>)

    private fun phone(vararg interest: ByteArray, relay: Boolean = false, maxBlobs: Int = 512): Phone {
        val inbox = CopyOnWriteArrayList<String>()
        val node = MeshNode({ interest.toList() }, { inbox += String(it); true }, clock, maxBlobs)
        node.relaying = relay
        return Phone(node, inbox)
    }

    /** Two phones come within range: run both ends of a session over a real socket. */
    private fun meet(a: MeshNode, b: MeshNode) {
        ServerSocket(0).use { server ->
            val peer = Thread {
                server.accept().use { s ->
                    b.session(DataInputStream(s.getInputStream().buffered()), DataOutputStream(s.getOutputStream().buffered()))
                }
            }
            peer.start()
            Socket("127.0.0.1", server.localPort).use { s ->
                s.soTimeout = 5000
                a.session(DataInputStream(s.getInputStream().buffered()), DataOutputStream(s.getOutputStream().buffered()))
            }
            peer.join(5000)
        }
    }

    private val tagT = ByteArray(16) { 7 }
    private val tagOther = ByteArray(16) { 9 }

    @Test
    fun aRelayCarriesAMessageBetweenPhonesThatNeverMeet() {
        val alice = phone()
        val relay = phone(relay = true)
        val bob = phone(tagT)

        assertTrue(alice.node.publish(tagT, 3600, "hola".toByteArray()))
        meet(alice.node, relay.node)
        assertEquals(1, relay.node.carried().first)
        assertTrue(bob.inbox.isEmpty())

        meet(relay.node, bob.node) // later, somewhere else
        assertEquals(listOf("hola"), bob.inbox.toList())
    }

    @Test
    fun phonesWithoutTheRelayRoleNeverStoreOtherPeoplesMessages() {
        val alice = phone()
        val carol = phone(tagOther) // endpoint, not interested in tagT
        alice.node.publish(tagT, 3600, "privado".toByteArray())

        meet(alice.node, carol.node)
        assertEquals(0, carol.node.carried().first)
        assertTrue(carol.inbox.isEmpty())

        // And she cannot pass it on: a second endpoint gets nothing from her.
        val bob = phone(tagT)
        meet(carol.node, bob.node)
        assertTrue(bob.inbox.isEmpty())
    }

    @Test
    fun aMessageIsDeliveredOnlyOnceEvenIfPhonesMeetAgain() {
        val alice = phone(); val relay = phone(relay = true); val bob = phone(tagT)
        alice.node.publish(tagT, 3600, "uno".toByteArray())
        meet(alice.node, relay.node)
        meet(relay.node, bob.node)
        meet(relay.node, bob.node)
        meet(bob.node, alice.node)
        assertEquals(listOf("uno"), bob.inbox.toList())
    }

    @Test
    fun hopLimitStopsAMessageFromWanderingForever() {
        val origin = phone()
        origin.node.publish(tagT, 3600, "salto".toByteArray())
        val chain = (1..10).map { phone(relay = true) }
        var previous = origin.node
        for (r in chain) { meet(previous, r.node); previous = r.node }
        val holders = chain.count { it.node.carried().first == 1 }
        assertEquals(MeshNode.MAX_HOPS, holders) // relays 1..8 hold it, 9 and 10 never see it
        assertEquals(0, chain[9].node.carried().first)
    }

    @Test
    fun relayQuotaIsRespected() {
        val alice = phone()
        val relay = phone(relay = true, maxBlobs = 2)
        repeat(3) { alice.node.publish(tagT, 3600, "m$it".toByteArray()) }
        meet(alice.node, relay.node)
        assertEquals(2, relay.node.carried().first)
    }

    @Test
    fun expiredMessagesAreDropped() {
        val alice = phone(); val relay = phone(relay = true); val bob = phone(tagT)
        alice.node.publish(tagT, 60, "efimero".toByteArray())
        meet(alice.node, relay.node)
        now += 61_000
        meet(relay.node, bob.node)
        assertTrue(bob.inbox.isEmpty())
        assertEquals(0, relay.node.carried().first)
    }

    @Test
    fun endToEndMessengersTalkThroughARelayPhoneOverBluetoothMesh() {
        val key = ByteArray(64) { it.toByte() }
        fun messenger(alias: String) = Messenger(Vault(null, key), { listOf("127.0.0.1") }, clock).also {
            it.updateSettings(alias, 0, emptyList(), emptyList()) // no internet reachability at all
        }
        val alice = messenger("Alice"); val bob = messenger("Bob")
        alice.addContact(bob.myCard().toText()); bob.addContact(alice.myCard().toText())

        val aliceMesh = MeshNode({ alice.interestTags() }, { alice.handleFrame(it).consumed }, clock)
        val bobMesh = MeshNode({ bob.interestTags() }, { bob.handleFrame(it).consumed }, clock)
        val relay = phone(relay = true)
        alice.meshPublisher = aliceMesh::publish
        bob.meshPublisher = bobMesh::publish

        val sent = alice.send(bob.myId, "sin internet")
        alice.flush()
        assertEquals(MessageStatus.IN_RELAY, alice.conversation(bob.myId).single().status)

        meet(aliceMesh, relay.node) // alice walks past the relay phone
        meet(relay.node, bobMesh)   // the relay phone later walks past bob
        assertEquals(listOf("sin internet"), bob.conversation(alice.myId).map { it.text })

        bob.flush()                 // bob's delivery receipt
        meet(bobMesh, relay.node)
        meet(relay.node, aliceMesh)
        assertEquals(MessageStatus.DELIVERED, alice.conversation(bob.myId).first { it.id == sent.id }.status)

        bob.send(alice.myId, "recibido")
        bob.flush()
        meet(bobMesh, aliceMesh)    // now they meet directly
        assertTrue(alice.conversation(bob.myId).any { it.text == "recibido" })
    }

    @Test
    fun bigTwoWayExchangesOverTinyBuffersDoNotDeadlock() {
        // Both phones carry ~600 KB for the other at the same time, far more than the 16 KB link buffers can hold.
        val a = phone(tagT, relay = true); val b = phone(tagOther, relay = true)
        val big = ByteArray(100_000) { 1 }
        repeat(6) { a.node.publish(tagOther, 3600, big + it.toByte()) }
        repeat(6) { b.node.publish(tagT, 3600, big + (100 + it).toByte()) }

        ServerSocket(0).use { server ->
            val failure = java.util.concurrent.atomic.AtomicReference<Throwable?>()
            val peer = Thread {
                try {
                    server.accept().use { s ->
                        s.receiveBufferSize = 16384; s.sendBufferSize = 16384; s.soTimeout = 30_000
                        b.node.session(DataInputStream(s.getInputStream().buffered()), DataOutputStream(s.getOutputStream().buffered(16384)))
                    }
                } catch (t: Throwable) { failure.set(t) }
            }
            peer.start()
            Socket().use { s ->
                s.receiveBufferSize = 16384; s.sendBufferSize = 16384
                s.connect(java.net.InetSocketAddress("127.0.0.1", server.localPort)); s.soTimeout = 30_000
                a.node.session(DataInputStream(s.getInputStream().buffered()), DataOutputStream(s.getOutputStream().buffered(16384)))
            }
            peer.join(40_000)
            assertTrue("peer did not finish (deadlock)", !peer.isAlive)
            assertEquals(null, failure.get())
        }
        assertEquals(6, a.inbox.size)
        assertEquals(6, b.inbox.size)
    }

    /** A hostile phone that plants a copy of a real message under a wrong tag before the legitimate one arrives. */
    @Test
    fun relabelledCopiesCannotBlockTheRealMessage() {
        val message = "mensaje real".toByteArray()
        val relay = phone(relay = true)
        val bob = phone(tagT)

        // The attacker answers the relay's session by hand and offers `message` labelled with tagOther.
        ServerSocket(0).use { server ->
            val attacker = Thread {
                server.accept().use { s ->
                    val input = DataInputStream(s.getInputStream().buffered()); val out = DataOutputStream(s.getOutputStream().buffered())
                    org.nexus.p2p.transport.Frames.read(input)                                    // hello
                    val salt = ByteArray(16) { 5 }
                    org.nexus.p2p.transport.Frames.write(out, byteArrayOf(1, 2, 0) + salt)
                    org.nexus.p2p.transport.Frames.read(input)                                    // inventory
                    val fakeId = MeshNode.idOf(tagOther, message)
                    org.nexus.p2p.transport.Frames.write(out, byteArrayOf(2) + MeshPrivacy.tagProof(tagOther, salt) + MeshPrivacy.ephemeralId(fakeId, salt) + org.nexus.p2p.security.Wire.intBytes(3600) + byteArrayOf(0))
                    val want = org.nexus.p2p.transport.Frames.read(input)!!                      // the relay asks for the fake
                    org.nexus.p2p.transport.Frames.write(out, byteArrayOf(3))
                    org.nexus.p2p.transport.Frames.read(input)                                    // relay blobs (none)
                    val item = org.nexus.p2p.security.Wire.concat(tagOther, org.nexus.p2p.security.Wire.intBytes(3600), byteArrayOf(0), message)
                    org.nexus.p2p.transport.Frames.write(out, byteArrayOf(4) + org.nexus.p2p.security.Wire.concat(listOf(item)))
                    assertTrue(want.size == 9)
                }
            }
            attacker.start()
            Socket("127.0.0.1", server.localPort).use { s ->
                s.soTimeout = 5000
                relay.node.session(DataInputStream(s.getInputStream().buffered()), DataOutputStream(s.getOutputStream().buffered()))
            }
            attacker.join(5000)
        }
        assertEquals(1, relay.node.carried().first) // the poisoned copy is stored under its fake label...

        val alice = phone()
        alice.node.publish(tagT, 3600, message) // ...but the real one has a different id
        meet(alice.node, relay.node)
        meet(relay.node, bob.node)
        assertEquals(listOf("mensaje real"), bob.inbox.toList())
    }

    @Test
    fun blobsWhoseContentDoesNotMatchTheAdvertisedIdAreIgnored() {
        val relay = phone(relay = true)
        ServerSocket(0).use { server ->
            val attacker = Thread {
                server.accept().use { s ->
                    val input = DataInputStream(s.getInputStream().buffered()); val out = DataOutputStream(s.getOutputStream().buffered())
                    org.nexus.p2p.transport.Frames.read(input)
                    val salt = ByteArray(16) { 6 }
                    org.nexus.p2p.transport.Frames.write(out, byteArrayOf(1, 2, 0) + salt)
                    org.nexus.p2p.transport.Frames.read(input)
                    val claimed = MeshNode.idOf(tagT, "lo prometido".toByteArray())
                    org.nexus.p2p.transport.Frames.write(out, byteArrayOf(2) + MeshPrivacy.tagProof(tagT, salt) + MeshPrivacy.ephemeralId(claimed, salt) + org.nexus.p2p.security.Wire.intBytes(3600) + byteArrayOf(0))
                    org.nexus.p2p.transport.Frames.read(input)
                    org.nexus.p2p.transport.Frames.write(out, byteArrayOf(3))
                    org.nexus.p2p.transport.Frames.read(input)
                    val item = org.nexus.p2p.security.Wire.concat(tagT, org.nexus.p2p.security.Wire.intBytes(3600), byteArrayOf(0), "otra cosa".toByteArray())
                    org.nexus.p2p.transport.Frames.write(out, byteArrayOf(4) + org.nexus.p2p.security.Wire.concat(listOf(item)))
                }
            }
            attacker.start()
            Socket("127.0.0.1", server.localPort).use { s ->
                s.soTimeout = 5000
                relay.node.session(DataInputStream(s.getInputStream().buffered()), DataOutputStream(s.getOutputStream().buffered()))
            }
            attacker.join(5000)
        }
        assertEquals(0, relay.node.carried().first)
    }
}
