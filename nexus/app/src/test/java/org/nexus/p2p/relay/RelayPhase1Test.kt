package org.nexus.p2p.relay

import java.io.DataInputStream
import java.io.DataOutputStream
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.nexus.p2p.messaging.FrameResult
import org.nexus.p2p.messaging.MessageStatus
import org.nexus.p2p.messaging.Messenger
import org.nexus.p2p.security.LocalIdentity
import org.nexus.p2p.security.Wire
import org.nexus.p2p.storage.Vault
import org.nexus.p2p.transport.Address
import org.nexus.p2p.transport.Frames
import org.nexus.p2p.transport.RelayClient

/** Aceptacion de la fase 1 (1A+1C): relay autenticado k no destruye nada + outbox onesta. */
class RelayPhase1Test {
    private var now = 1_800_000_000_000L
    private val clock: () -> Long = { now }

    private fun inboxTag(identityKey: ByteArray): ByteArray =
        java.security.MessageDigest.getInstance("SHA-512").run {
            update(Wire.ascii("NEXUS/v1/inbox")); digest(identityKey).copyOf(16)
        }

    private fun rawCall(a: Address, request: ByteArray): ByteArray =
        Socket().use { socket ->
            socket.connect(InetSocketAddress(a.host, a.port), 4000)
            socket.soTimeout = 4000
            Frames.write(DataOutputStream(socket.getOutputStream().buffered()), request)
            Frames.read(DataInputStream(socket.getInputStream().buffered()))!!
        }

    @Test
    fun claimedMailboxCannotBeReadOrDrainedWithoutTheOwnerKey() {
        val relay = RelayServer(0, clock = clock).also(RelayServer::start)
        try {
            val a = Address("relay", "127.0.0.1", relay.boundPort)
            val owner = LocalIdentity.generate()
            val attacker = LocalIdentity.generate()
            val tag = inboxTag(owner.signingPublicKey)
            assertTrue(RelayClient.put(a, tag, 3600, byteArrayOf(9, 9, 9)))
            assertTrue(RelayClient.claim(a, tag, owner.signingPublicKey, now + 86_400_000, owner::sign))

            // el GET destructibo de v1 esta muerto y no borra nada.
            assertEquals(2, rawCall(a, byteArrayOf(RelayClient.GET) + tag)[0].toInt())
            // el FETCH sin autenticar de v1 se rechaza si la tag ya esta reclamada.
            assertTrue(RelayClient.fetch(a, tag).isEmpty())
            // El atacante no puede reclamar el inbox de la victima ni acer fetch/delete con su propia clave.
            assertFalse(RelayClient.claim(a, tag, attacker.signingPublicKey, now + 86_400_000, attacker::sign))
            assertNull(RelayClient.fetch2(a, tag, 0, 65_536, now, attacker::sign))
            assertEquals(-1, RelayClient.delete2(a, tag, listOf(1), now, attacker::sign))

            // El dueño sige encontrando el blob: no se a drenado nada.
            val page = RelayClient.fetch2(a, tag, 0, 65_536, now, owner::sign)!!
            assertEquals(1, page.blobs.size)
            assertTrue(page.blobs[0].second.contentEquals(byteArrayOf(9, 9, 9)))
        } finally { relay.stop() }
    }

    @Test
    fun firstClaimWinsUntilItExpires() {
        // 5D3: sin identidad en el claim ya no hay reclamacion de inbox
        // berificable k gane a un okupa; el primer claim gana asta caducar
        // i despues el dueño reclama con su clave efimera. Las etiquetas
        // rotan a diario i el cliente pre-reclama la de mañana.
        val relay = RelayServer(0, clock = clock).also(RelayServer::start)
        try {
            val a = Address("relay", "127.0.0.1", relay.boundPort)
            val owner = LocalIdentity.generate()
            val attacker = LocalIdentity.generate()
            val tag = inboxTag(owner.signingPublicKey)
            assertTrue(RelayClient.claim(a, tag, attacker.signingPublicKey, now + 3600_000, attacker::sign))
            val claimKey = owner.relayClaimKey(tag)
            assertFalse(RelayClient.claim(a, tag, claimKey.signingPublicKey, now + 86_400_000, claimKey::sign))
            now += 3600_001
            assertTrue(RelayClient.claim(a, tag, claimKey.signingPublicKey, now + 86_400_000, claimKey::sign))
            assertNull(RelayClient.fetch2(a, tag, 0, 65_536, now, attacker::sign))
            assertTrue(RelayClient.fetch2(a, tag, 0, 65_536, now, claimKey::sign) != null)
        } finally { relay.stop() }
    }

    @Test
    fun fetch2PagesByCursorWithoutDeletingAndDelete2RemovesOnlyConfirmed() {
        val relay = RelayServer(0, clock = clock).also(RelayServer::start)
        try {
            val a = Address("relay", "127.0.0.1", relay.boundPort)
            val owner = LocalIdentity.generate()
            val tag = ByteArray(16) { it.toByte() }
            assertTrue(RelayClient.claim(a, tag, owner.signingPublicKey, now + 86_400_000, owner::sign))
            val payload = ByteArray(40_000) { 7 }
            repeat(5) { assertTrue(RelayClient.put(a, tag, 3600, payload)) }

            val seen = ArrayList<Long>()
            var cursor = 0L
            while (true) {
                val page = RelayClient.fetch2(a, tag, cursor, 65_536, now, owner::sign)!!
                seen += page.blobs.map { it.first }
                cursor = page.nextCursor
                if (!page.hasMore) break
            }
            assertEquals(5, seen.size)
            assertEquals(seen.sorted(), seen)
            assertEquals(seen.distinct(), seen)

            // El fetch no borro nada: una pasada nueba be los mismos cinco.
            val again = RelayClient.fetch2(a, tag, 0, 4 * 1024 * 1024, now, owner::sign)!!
            assertEquals(seen, again.blobs.map { it.first })

            // Borrar solo los dos primeros; el resto sobrebibe.
            assertEquals(2, RelayClient.delete2(a, tag, seen.take(2), now, owner::sign))
            val left = RelayClient.fetch2(a, tag, 0, 4 * 1024 * 1024, now, owner::sign)!!
            assertEquals(seen.drop(2), left.blobs.map { it.first })
        } finally { relay.stop() }
    }

    @Test
    fun replayedNonceAndStaleTimestampAreRejected() {
        val relay = RelayServer(0, clock = clock).also(RelayServer::start)
        try {
            val a = Address("relay", "127.0.0.1", relay.boundPort)
            val owner = LocalIdentity.generate()
            val tag = ByteArray(16) { 3 }
            assertTrue(RelayClient.claim(a, tag, owner.signingPublicKey, now + 86_400_000, owner::sign))

            // Montar a mano una peticion FETCH2 y repetirla tal cual.
            val relayId = Wire.utf8("127.0.0.1:${relay.boundPort}")
            val nonce = ByteArray(16) { 5 }
            val signed = Wire.concat(
                Wire.ascii("NEXUS/v3/relay-fetch"), tag, Wire.longBytes(0),
                Wire.intBytes(65_536), Wire.longBytes(now), nonce, relayId
            )
            val request = byteArrayOf(RelayClient.FETCH2) + tag + Wire.longBytes(0) +
                Wire.intBytes(65_536) + Wire.longBytes(now) + nonce +
                byteArrayOf(relayId.size.toByte()) + relayId + owner.sign(signed)
            assertEquals(0, rawCall(a, request)[0].toInt())
            assertEquals(1, rawCall(a, request)[0].toInt()) // replay del nonce

            // Timestamp biejo, nonce nuebo: se sige rechazando.
            assertNull(RelayClient.fetch2(a, tag, 0, 65_536, now - 10 * 60_000, owner::sign))
        } finally { relay.stop() }
    }

    @Test
    fun invalidAndUnknownFramesAreNotConfirmed() {
        val key = ByteArray(64) { it.toByte() }
        val alice = Messenger(Vault(null, key), { listOf("127.0.0.1") }, clock)
        alice.updateSettings("Alice", 0, emptyList(), emptyList())
        assertEquals(FrameResult.RejectedInvalid, alice.handleFrame(byteArrayOf(99, 1, 2, 3)))
        assertEquals(FrameResult.RejectedInvalid, alice.handleFrame(byteArrayOf(2, 1, 2, 3)))
        // Frame DATA bien formado para una sesion k no tenemos: desconocido, se guarda.
        // Desde la 5D2 bien formado kiere decir cabecera v2 ("NX" + version 2 +
        // etiqueta + messageId + contador + caducidad); un paquete de unos a
        // secas ya es malformado i se rechaza como invalido, no desconocido.
        val packet = ByteArray(64) { 1 }
        packet[0] = 'N'.code.toByte(); packet[1] = 'X'.code.toByte(); packet[2] = 2
        for (i in 35..42) packet[i] = 0 // contador a cero
        assertEquals(FrameResult.RejectedUnknown, alice.handleFrame(byteArrayOf(2) + packet))
    }

    @Test
    fun fakeTcpAckDoesNotClearTheOutboxOrMarkDelivered() {
        // Peer falso: manda ACKs 1 a todo y lo tira.
        val fake = ServerSocket(0)
        val fakeThread = Thread {
            try {
                while (!fake.isClosed) {
                    fake.accept().use { socket ->
                        val input = DataInputStream(socket.getInputStream().buffered())
                        Frames.read(input)
                        socket.getOutputStream().write(1)
                        socket.getOutputStream().flush()
                    }
                }
            } catch (_: Exception) { }
        }.apply { isDaemon = true; start() }

        val relay = RelayServer(0, clock = clock).also(RelayServer::start)
        val relayAddress = "127.0.0.1:${relay.boundPort}"
        val key = ByteArray(64) { it.toByte() }
        val alice = Messenger(Vault(null, key), { listOf("127.0.0.1") }, clock)
        val bob = Messenger(Vault(null, key), { listOf("127.0.0.1") }, clock)
        alice.updateSettings("Alice", 0, listOf(relayAddress), emptyList())
        bob.updateSettings("Bob", 0, listOf(relayAddress), emptyList())
        try {
            // La tarjeta de Bob apunta al endpoint TCP falso mas el relay de berdad.
            val bobCard = bob.myCard()
            val poisoned = org.nexus.p2p.messaging.ContactCard(
                bobCard.alias, bobCard.bundle,
                listOf("tcp:127.0.0.1:${fake.localPort}", "relay:$relayAddress")
            )
            alice.addContact(poisoned.toText())
            bob.addContact(alice.myCard().toText())

            val sent = alice.send(bob.myId, "no te pierdas")
            alice.flush() // ace ACKs falsos y lo tira
            assertEquals(MessageStatus.SENT, alice.conversation(bob.myId).single().status)
            assertTrue(bob.conversation(alice.myId).isEmpty())

            // El reintento ba primero al relay; bob lo recoje y manda el acuse.
            now += 16 * 60_000
            alice.flush()
            bob.poll()
            assertEquals(listOf("no te pierdas"), bob.conversation(alice.myId).map { it.text })
            bob.flush()
            alice.poll()
            assertEquals(
                MessageStatus.DELIVERED,
                alice.conversation(bob.myId).first { it.id == sent.id }.status
            )
        } finally {
            relay.stop(); fake.close()
        }
    }
}
