package org.nexus.p2p.session

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import org.nexus.p2p.domain.MessagePolicy
import org.nexus.p2p.messaging.Messenger
import org.nexus.p2p.security.LocalIdentity
import org.nexus.p2p.security.Wire
import org.nexus.p2p.storage.Vault

class RatchetPhase4bTest {
    private var now = 1_800_000_000_000L
    private val clock: () -> Long = { now }
    private val key = ByteArray(64) { it.toByte() }

    private fun pair(): Pair<Session, Session> {
        val aliceId = LocalIdentity.generate()
        val bobPrekeys = HybridHandshake.createPrekeys(LocalIdentity.generate(), generation = 1, clock = clock)
        val (initiation, alice) = HybridHandshake.initiate(aliceId, bobPrekeys.bundle, clock = clock)
        val bob = HybridHandshake.accept(bobPrekeys, initiation, clock = clock)
        return alice to bob
    }

    /** Ronda conpleta de offer/accept/confirm/ack; [offerer] enpieza la epoch. */
    private fun ratchet(offerer: Session, accepter: Session) {
        val offer = offerer.makeRekeyOffer(force = true)!!
        val accept = accepter.handleRekeyOffer(offer)!!
        val confirm = offerer.handleRekeyAccept(accept)!!
        val confirmPacket = offerer.sealPending(byteArrayOf(7) + confirm)
        val opened = accepter.open(confirmPacket)
        assertEquals(7, opened.plaintext[0].toInt())
        val ack = accepter.verifyRekeyConfirm(opened.plaintext.copyOfRange(1, opened.plaintext.size))!!
        val ackPacket = accepter.seal(byteArrayOf(7) + ack)
        val openedAck = offerer.open(ackPacket)
        assertNull(offerer.verifyRekeyConfirm(openedAck.plaintext.copyOfRange(1, openedAck.plaintext.size)))
    }

    @Test
    fun epochRatchetRoundTripAndTextAfter() {
        val (alice, bob) = pair()
        assertEquals("hola", String(bob.open(alice.seal("hola".toByteArray())).plaintext))
        ratchet(bob, alice) // primero la contribucion del responder
        assertEquals(1L, alice.epoch)
        assertEquals(1L, bob.epoch)
        assertEquals("despues", String(alice.open(bob.seal("despues".toByteArray())).plaintext))
        assertEquals("vale", String(bob.open(alice.seal("vale".toByteArray())).plaintext))
        ratchet(alice, bob)
        assertEquals(2L, alice.epoch)
        assertEquals(2L, bob.epoch)
        assertEquals("otra", String(bob.open(alice.seal("otra".toByteArray())).plaintext))
    }

    @Test
    fun inFlightOldEpochPacketOpensAfterSwitchAndReplayIsRejected() {
        val (alice, bob) = pair()
        val inFlight = alice.seal("en vuelo".toByteArray())
        ratchet(bob, alice)
        assertEquals("en vuelo", String(bob.open(inFlight).plaintext))
        try {
            bob.open(inFlight)
            fail("replay must be rejected")
        } catch (error: SessionFailure) {
            assertEquals(SessionFailureReason.REPLAY, error.reason)
        }
    }

    @Test
    fun compromisedOldStateCannotOpenPostRatchetPackets() {
        val (alice, bob) = pair()
        bob.open(alice.seal("antes".toByteArray()))
        // Snapshot k el atacante tiene del estao de Bob antes del cambio de epoch.
        val snapshot = Session.restore(bob.export(), MessagePolicy(), clock)
        ratchet(bob, alice)
        val packet = alice.seal("secreto nuevo".toByteArray())
        assertEquals("secreto nuevo", String(bob.open(packet).plaintext))
        try {
            snapshot.open(packet)
            fail("old state must not open post-ratchet packets")
        } catch (error: SessionFailure) {
            // Desde la 5D2 la etiqueta de ruta ata la epoch: el snapshot de la
            // epoch vieja ni reconoce el paquete de la nueva (WRONG_SESSION),
            // antes incluso de llegar a probar la cadena vieja.
            assertTrue(error.reason == SessionFailureReason.AUTHENTICATION_FAILED ||
                error.reason == SessionFailureReason.REPLAY ||
                error.reason == SessionFailureReason.WRONG_SESSION)
        }
    }

    @Test
    fun smallOrderOfferAndTamperedAcceptAreRejected() {
        val (alice, bob) = pair()
        val offer = alice.makeRekeyOffer(force = true)!!
        val f = Wire.split(offer).toMutableList()
        f[2] = ByteArray(32) // X25519 small-order / todo a cero
        assertNull(bob.handleRekeyOffer(Wire.concat(f)))
        assertEquals(0L, bob.epoch)
        val accept = bob.handleRekeyOffer(offer)!!
        val g = Wire.split(accept).toMutableList()
        g[2] = ByteArray(32)
        assertNull(alice.handleRekeyAccept(Wire.concat(g)))
        // El accept de verdad sige funcionando despues del manipulado.
        assertTrue(alice.handleRekeyAccept(accept) != null)
        // El accept duplicado se inora.
        assertNull(alice.handleRekeyAccept(accept))
    }

    @Test
    fun duplicateOfferResendsAccept() {
        val (alice, bob) = pair()
        val offer = alice.makeRekeyOffer(force = true)!!
        val first = bob.handleRekeyOffer(offer)!!
        val second = bob.handleRekeyOffer(offer)!!
        assertTrue(first.contentEquals(second))
    }

    @Test
    fun pendingStateSurvivesExportRestore() {
        val (alice, bob) = pair()
        val offer = bob.makeRekeyOffer(force = true)!!
        val bobRestored = Session.restore(bob.export(), MessagePolicy(), clock)
        val accept = alice.handleRekeyOffer(offer)!!
        val aliceRestored = Session.restore(alice.export(), MessagePolicy(), clock)
        val confirm = bobRestored.handleRekeyAccept(accept)!!
        val opened = aliceRestored.open(bobRestored.sealPending(byteArrayOf(7) + confirm))
        val ack = aliceRestored.verifyRekeyConfirm(opened.plaintext.copyOfRange(1, opened.plaintext.size))!!
        val openedAck = bobRestored.open(aliceRestored.seal(byteArrayOf(7) + ack))
        assertNull(bobRestored.verifyRekeyConfirm(openedAck.plaintext.copyOfRange(1, openedAck.plaintext.size)))
        assertEquals(1L, aliceRestored.epoch)
        assertEquals(1L, bobRestored.epoch)
        assertEquals("ok", String(aliceRestored.open(bobRestored.seal("ok".toByteArray())).plaintext))
    }

    @Test
    fun legacyPhase4aExportMigratesAndRatchets() {
        val (alice, bob) = pair()
        bob.open(alice.seal("hola".toByteArray()))
        // Kitar los campos de 4B: un export de phase-4A de 9 campos.
        fun legacy(session: Session): Session {
            val fields = Wire.split(session.export()).take(9)
            return Session.restore(Wire.concat(fields), MessagePolicy(), clock)
        }
        val aliceLegacy = legacy(alice)
        val bobLegacy = legacy(bob)
        assertEquals(0L, aliceLegacy.epoch)
        ratchet(bobLegacy, aliceLegacy)
        assertEquals(1L, aliceLegacy.epoch)
        assertEquals("migrado", String(aliceLegacy.open(bobLegacy.seal("migrado".toByteArray())).plaintext))
    }

    @Test
    fun messengerAutoRatchetsAfterInitiation() {
        fun messenger(alias: String): Messenger {
            val m = Messenger(Vault(null, key), { listOf("127.0.0.1") }, clock)
            m.updateSettings(alias, 0, emptyList(), emptyList())
            return m
        }
        val alice = messenger("Alice"); val bob = messenger("Bob")
        alice.addContact(bob.myCard().toText()); bob.addContact(alice.myCard().toText())
        val toBob = ArrayList<ByteArray>(); val toAlice = ArrayList<ByteArray>()
        alice.meshPublisher = { _, _, f -> toBob += f; true }
        bob.meshPublisher = { _, _, f -> toAlice += f; true }
        alice.send(bob.myId, "hola")
        // Pasar frames de un lado a otro asta k se kede kieto (init, receipt,
        // responder offer, accept, confirm, ack).
        repeat(12) {
            alice.flush(); bob.flush()
            val b = toBob.toList(); toBob.clear()
            val a = toAlice.toList(); toAlice.clear()
            if (b.isEmpty() && a.isEmpty()) return@repeat
            b.forEach { bob.handleFrame(it) }
            a.forEach { alice.handleFrame(it) }
        }
        assertEquals(listOf("hola"), bob.conversation(alice.myId).map { it.text })
        assertEquals(1L, alice.sessionEpoch(bob.myId))
        assertEquals(1L, bob.sessionEpoch(alice.myId))
        alice.send(bob.myId, "segundo")
        alice.flush()
        val frames = toBob.toList(); toBob.clear()
        frames.forEach { bob.handleFrame(it) }
        assertEquals(listOf("hola", "segundo"), bob.conversation(alice.myId).map { it.text })
    }
}
