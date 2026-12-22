package org.nexus.p2p.mesh

import java.io.DataInputStream
import java.io.DataOutputStream
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.util.Random
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.atomic.AtomicBoolean
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class MeshRobustnessTest {
    private var now = 1_900_000_000_000L
    private val clock: () -> Long = { now }
    private val tagA = ByteArray(16) { 1 }
    private val tagB = ByteArray(16) { 2 }

    private class Phone(val node: MeshNode, val inbox: CopyOnWriteArrayList<ByteArray>)

    private fun phone(interest: ByteArray, relay: Boolean = false, maxBlobs: Int = 512): Phone {
        val inbox = CopyOnWriteArrayList<ByteArray>()
        return Phone(MeshNode({ listOf(interest) }, { inbox += it; true }, clock, maxBlobs).also { it.relaying = relay }, inbox)
    }

    /** Como un enlace Bluetooth: buffers enanos, asi k el k escribe se blokea asta k el otro lado lee. Devuelbe true si los dos estremos acabaron. */
    private fun meetOverSlowLink(a: MeshNode, b: MeshNode, timeoutMs: Long = 15_000): Boolean {
        val server = ServerSocket().apply { receiveBufferSize = 4096; bind(InetSocketAddress("127.0.0.1", 0)) }
        val doneB = AtomicBoolean(false)
        val sockets = CopyOnWriteArrayList<Socket>()
        val peer = Thread {
            try {
                server.accept().use { s ->
                    sockets += s
                    s.sendBufferSize = 4096
                    b.session(DataInputStream(s.getInputStream().buffered()), DataOutputStream(s.getOutputStream().buffered()))
                    doneB.set(true)
                }
            } catch (_: Exception) { }
        }
        peer.start()
        val doneA = AtomicBoolean(false)
        val client = Thread {
            try {
                Socket().use { s ->
                    s.receiveBufferSize = 4096; s.sendBufferSize = 4096
                    s.connect(InetSocketAddress("127.0.0.1", server.localPort))
                    sockets += s
                    a.session(DataInputStream(s.getInputStream().buffered()), DataOutputStream(s.getOutputStream().buffered()))
                    doneA.set(true)
                }
            } catch (_: Exception) { }
        }
        client.start()
        client.join(timeoutMs); peer.join(1000)
        val finished = doneA.get() && doneB.get()
        sockets.forEach { try { it.close() } catch (_: Exception) { } } // lo k ace el watchdog de Bluetooth
        server.close()
        return finished
    }

    @Test
    fun bothPhonesCanSendLargeAmountsAtTheSameTimeWithoutDeadlock() {
        val a = phone(tagA); val b = phone(tagB)
        repeat(15) { i ->
            a.node.publish(tagB, 3600, ByteArray(100_000) { (it + i).toByte() })
            b.node.publish(tagA, 3600, ByteArray(100_000) { (it * 3 + i).toByte() })
        }
        assertTrue("session deadlocked on a slow link", meetOverSlowLink(a.node, b.node))
        assertEquals(15, a.inbox.size)
        assertEquals(15, b.inbox.size)
    }

    @Test
    fun garbageFromAMaliciousPeerNeverHangsOrCrashesTheNode() {
        val random = Random(11)
        repeat(40) {
            val victim = phone(tagA, relay = true)
            ServerSocket(0).use { server ->
                val attacker = Thread {
                    try {
                        Socket("127.0.0.1", server.localPort).use { s ->
                            val out = DataOutputStream(s.getOutputStream())
                            repeat(random.nextInt(5)) {
                                val junk = ByteArray(random.nextInt(2000)).also(random::nextBytes)
                                if (random.nextBoolean() && junk.isNotEmpty()) junk[0] = (1 + random.nextInt(5)).toByte()
                                out.writeInt(if (random.nextInt(8) == 0) random.nextInt() else junk.size)
                                out.write(junk)
                            }
                            out.flush()
                            Thread.sleep(50)
                        }
                    } catch (_: Exception) { }
                }
                attacker.start()
                val finished = AtomicBoolean(false)
                val session = Thread {
                    try {
                        server.accept().use { s ->
                            s.soTimeout = 2000
                            victim.node.session(DataInputStream(s.getInputStream().buffered()), DataOutputStream(s.getOutputStream().buffered()))
                        }
                    } catch (_: Exception) { }
                    finished.set(true)
                }
                session.start(); session.join(5000)
                assertTrue("session did not terminate on garbage", finished.get())
                assertEquals(0, victim.inbox.size)
            }
        }
    }

    @Test
    fun oneTagCannotHogTheWholeRelayStorage() {
        val sender = phone(tagA); val relay = phone(tagB, relay = true)
        repeat(40) { sender.node.publish(tagA, 3600, "spam$it".toByteArray()) }
        assertTrue(meetOverSlowLink(sender.node, relay.node))
        assertTrue("one tag filled ${relay.node.carried().first} slots", relay.node.carried().first <= MeshNode.MAX_RELAYED_PER_TAG)
    }

    @Test
    fun switchingOffTheRelayRoleDropsOtherPeoplesMessages() {
        val sender = phone(tagA); val relay = phone(tagB, relay = true)
        sender.node.publish(tagA, 3600, "ajeno".toByteArray())
        assertTrue(meetOverSlowLink(sender.node, relay.node))
        assertEquals(1, relay.node.carried().first)
        relay.node.relaying = false
        relay.node.clearRelayed()
        assertEquals(0 to 0L, relay.node.carried())
        assertFalse(relay.node.publish(ByteArray(3), 10, ByteArray(1))) // si el tamaño de la tag esta mal, se rechaza
    }
}
