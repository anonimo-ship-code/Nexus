package org.nexus.p2p.session

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import org.nexus.p2p.domain.MessagePolicy
import org.nexus.p2p.security.LocalIdentity

/**
 * Fase 5D2: la cabecera ya no lleva el sessionId constante. Cada paquete
 * lleva una etiqueta de ruta rotativa por epoch/contador/direccion, asi un
 * observador no puede enlazar los paquetes de una sesion entre si.
 */
class RoutingTagPhase5d2Test {
    private var now = 1_800_000_000_000L
    private val clock: () -> Long = { now }

    private fun pair(): Pair<Session, Session> {
        val aliceId = LocalIdentity.generate()
        val bobPrekeys = HybridHandshake.createPrekeys(LocalIdentity.generate(), generation = 1, clock = clock)
        val (initiation, alice) = HybridHandshake.initiate(aliceId, bobPrekeys.bundle, clock = clock)
        val bob = HybridHandshake.accept(bobPrekeys, initiation, clock = clock)
        return alice to bob
    }

    private fun tagOf(wire: ByteArray): ByteArray = wire.copyOfRange(3, 3 + Session.ID_BYTES)

    private fun expect(reason: SessionFailureReason, block: () -> Unit) {
        try {
            block()
            fail("Expected $reason")
        } catch (error: SessionFailure) {
            assertEquals(reason, error.reason)
        }
    }

    @Test
    fun headerCarriesRotatingTagNotSessionId() {
        val (alice, bob) = pair()
        val first = alice.seal("uno".toByteArray())
        val second = alice.seal("dos".toByteArray())
        assertEquals(Session.VERSION, first[2])
        assertEquals(0L, Session.counterOf(first))
        assertEquals(1L, Session.counterOf(second))
        // Ni el sessionId en el campo de ruta ni la misma etiqueta dos veces.
        assertFalse(tagOf(first).contentEquals(alice.sessionId))
        assertFalse(tagOf(second).contentEquals(alice.sessionId))
        assertFalse(tagOf(first).contentEquals(tagOf(second)))
        assertEquals("uno", String(bob.open(first).plaintext))
        assertEquals("dos", String(bob.open(second).plaintext))
    }

    @Test
    fun sameCounterOtherDirectionHasDifferentTag() {
        val (alice, bob) = pair()
        val fromAlice = alice.seal("ida".toByteArray())
        val fromBob = bob.seal("vuelta".toByteArray())
        assertEquals(0L, Session.counterOf(fromAlice))
        assertEquals(0L, Session.counterOf(fromBob))
        assertFalse(tagOf(fromAlice).contentEquals(tagOf(fromBob)))
        assertEquals("ida", String(bob.open(fromAlice).plaintext))
        assertEquals("vuelta", String(alice.open(fromBob).plaintext))
    }

    @Test
    fun tamperedTagIsRejectedAndGenuinePacketStillOpens() {
        val (alice, bob) = pair()
        val packet = alice.seal("hola".toByteArray())
        val tampered = packet.copyOf()
        tampered[3] = (tampered[3].toInt() xor 1).toByte()
        assertFalse(bob.matchesRouteTag(tampered, 0))
        expect(SessionFailureReason.WRONG_SESSION) { bob.open(tampered) }
        assertEquals("hola", String(bob.open(packet).plaintext))
    }

    @Test
    fun oldVersionOneHeaderIsRejected() {
        val (alice, bob) = pair()
        val packet = alice.seal("hola".toByteArray())
        val old = packet.copyOf()
        old[2] = 1 // cabecera v1 con sessionId en claro: corte limpio, no se lee
        assertNull(Session.counterOf(old))
        expect(SessionFailureReason.MALFORMED) { bob.open(old) }
        assertEquals("hola", String(bob.open(packet).plaintext))
    }

    @Test
    fun outOfOrderPacketsStillRouteAndOpen() {
        val (alice, bob) = pair()
        val packets = (0 until 5).map { alice.seal("m$it".toByteArray()) }
        // La etiqueta de un contador futuro ya se reconoce antes de abrir nada.
        assertTrue(bob.matchesRouteTag(packets[4], 4))
        assertEquals("m4", String(bob.open(packets[4]).plaintext))
        assertEquals("m2", String(bob.open(packets[2]).plaintext))
        assertEquals("m0", String(bob.open(packets[0]).plaintext))
        expect(SessionFailureReason.REPLAY) { bob.open(packets[2]) }
    }

    @Test
    fun tagChangesWithEpochAndInFlightOldEpochStillOpens() {
        val (alice, bob) = pair()
        val epoch0 = alice.seal("antes".toByteArray())
        val inFlight = alice.seal("en vuelo".toByteArray())
        assertEquals("antes", String(bob.open(epoch0).plaintext))
        // Ronda de ratchet de epoch completa, como en la fase 4B.
        val offer = bob.makeRekeyOffer(force = true)!!
        val accept = alice.handleRekeyOffer(offer)!!
        val confirm = bob.handleRekeyAccept(accept)!!
        val opened = alice.open(bob.sealPending(byteArrayOf(7) + confirm))
        val ack = alice.verifyRekeyConfirm(opened.plaintext.copyOfRange(1, opened.plaintext.size))!!
        bob.open(alice.seal(byteArrayOf(7) + ack))
        assertEquals(1L, alice.epoch)
        assertEquals(1L, bob.epoch)
        // El contador vuelve a 0 en la epoch nueva pero la etiqueta no se repite.
        val epoch1 = alice.seal("despues".toByteArray())
        assertFalse(tagOf(epoch1).contentEquals(tagOf(epoch0)))
        assertEquals("despues", String(bob.open(epoch1).plaintext))
        // Y el paquete de la epoch anterior k ya estaba en vuelo sigue abriendo.
        assertEquals("en vuelo", String(bob.open(inFlight).plaintext))
    }

    @Test
    fun routingSurvivesExportRestore() {
        val (alice, bob) = pair()
        bob.open(alice.seal("uno".toByteArray()))
        val restored = Session.restore(bob.export(), MessagePolicy(), clock)
        val packet = alice.seal("dos".toByteArray())
        assertTrue(restored.matchesRouteTag(packet, 1))
        assertEquals("dos", String(restored.open(packet).plaintext))
        assertArrayEquals("vale".toByteArray(), alice.open(restored.seal("vale".toByteArray())).plaintext)
    }
}
