package org.nexus.p2p.session

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import org.nexus.p2p.messaging.FrameResult
import org.nexus.p2p.messaging.Messenger
import org.nexus.p2p.security.LocalIdentity
import org.nexus.p2p.security.Wire
import org.nexus.p2p.storage.Vault

/** Fase 5D: iniciacion con sealed sender. */
class SealedSenderPhase5dTest {
    private var now = 1_800_000_000_000L
    private val clock: () -> Long = { now }
    private val key = ByteArray(64) { it.toByte() }

    private fun contains(haystack: ByteArray, needle: ByteArray): Boolean {
        if (needle.isEmpty() || needle.size > haystack.size) return false
        for (i in 0..haystack.size - needle.size) {
            if (haystack.copyOfRange(i, i + needle.size).contentEquals(needle)) return true
        }
        return false
    }

    private fun expect(reason: SessionFailureReason, block: () -> Unit) {
        try {
            block()
            fail("expected $reason")
        } catch (error: SessionFailure) {
            assertEquals(reason, error.reason)
        }
    }

    @Test
    fun sealedInitiationRoundTripsAndHidesIdentity() {
        val aliceId = LocalIdentity.generate()
        val bobPrekeys = HybridHandshake.createPrekeys(LocalIdentity.generate(), generation = 1, clock = clock)
        val (initiation, alice) = HybridHandshake.initiate(aliceId, bobPrekeys.bundle, clock = clock)
        val wire = initiation.toBytes()
        // Ni la clave de identidad ni una hora de creacion en claro biajan fuera.
        assertFalse(contains(wire, aliceId.signingPublicKey))
        assertFalse(contains(wire, Wire.longBytes(now)))
        val accepted = HybridHandshake.acceptDetailed(
            bobPrekeys, Initiation.fromBytes(wire), clock = clock
        )
        assertTrue(accepted.identityKey.contentEquals(aliceId.signingPublicKey))
        assertEquals(now, accepted.createdAtMillis)
        assertEquals("hola", String(accepted.session.open(alice.seal("hola".toByteArray())).plaintext))
    }

    @Test
    fun tamperedEnvelopeIsRejected() {
        val bobPrekeys = HybridHandshake.createPrekeys(LocalIdentity.generate(), generation = 1, clock = clock)
        val (initiation, _) = HybridHandshake.initiate(
            LocalIdentity.generate(), bobPrekeys.bundle, clock = clock
        )
        val tamperedSealed = initiation.sealedCiphertext.copyOf()
        tamperedSealed[0] = (tamperedSealed[0].toInt() xor 1).toByte()
        val tampered = Initiation(
            initiation.ephemeralX25519, initiation.kemCiphertext,
            initiation.bundleGeneration, initiation.bundleId,
            initiation.sealedNonce, tamperedSealed
        )
        expect(SessionFailureReason.BAD_SIGNATURE) {
            HybridHandshake.accept(bobPrekeys, tampered, clock = clock)
        }
        // Bolber a atar el envelope a otro bundle id tambien ace fallar el AAD.
        val rebound = Initiation(
            initiation.ephemeralX25519, initiation.kemCiphertext,
            initiation.bundleGeneration, ByteArray(16) { 9 },
            initiation.sealedNonce, initiation.sealedCiphertext
        )
        expect(SessionFailureReason.BAD_SIGNATURE) {
            HybridHandshake.accept(bobPrekeys, rebound, clock = clock)
        }
    }

    @Test
    fun wrongBundleCannotOpenEnvelope() {
        val bobPrekeys = HybridHandshake.createPrekeys(LocalIdentity.generate(), generation = 1, clock = clock)
        val evePrekeys = HybridHandshake.createPrekeys(LocalIdentity.generate(), generation = 1, clock = clock)
        val (initiation, _) = HybridHandshake.initiate(
            LocalIdentity.generate(), bobPrekeys.bundle, clock = clock
        )
        expect(SessionFailureReason.BAD_SIGNATURE) {
            HybridHandshake.accept(evePrekeys, initiation, clock = clock)
        }
    }

    @Test
    fun staleSealedInitiationIsRejected() {
        val bobPrekeys = HybridHandshake.createPrekeys(LocalIdentity.generate(), generation = 1, clock = clock)
        val (initiation, _) = HybridHandshake.initiate(
            LocalIdentity.generate(), bobPrekeys.bundle, clock = clock
        )
        now += HybridHandshake.MAX_INIT_AGE_MILLIS + 1
        expect(SessionFailureReason.MESSAGE_EXPIRED) {
            HybridHandshake.accept(bobPrekeys, initiation, clock = clock)
        }
    }

    @Test
    fun legacyClearInitiationFormatIsNotParsed() {
        // Formato wire Pre-5D: identity, ephemeral, kemCt, createdAt,
        // generation, bundleId, signature — todo en claro. No se tiene k parsear.
        val legacy = Wire.concat(
            ByteArray(32), ByteArray(32), ByteArray(PrekeyBundle.KEM_PUBLIC_BYTES),
            Wire.longBytes(now), Wire.longBytes(1), ByteArray(16), ByteArray(64)
        )
        expect(SessionFailureReason.MALFORMED) { Initiation.fromBytes(legacy) }
    }

    @Test
    fun messengerRejectsReplayedSealedInitiation() {
        fun messenger(alias: String): Messenger {
            val m = Messenger(Vault(null, key), { listOf("127.0.0.1") }, clock)
            m.updateSettings(alias, 0, emptyList(), emptyList())
            return m
        }
        val alice = messenger("Alice"); val bob = messenger("Bob")
        alice.addContact(bob.myCard().toText()); bob.addContact(alice.myCard().toText())
        val frames = ArrayList<ByteArray>()
        alice.meshPublisher = { _, _, f -> frames += f; true }
        alice.send(bob.myId, "hola")
        alice.flush()
        val initFrame = frames.first()
        assertEquals(FrameResult.AcceptedPersisted, bob.handleFrame(initFrame))
        // El mismo sealed INIT otra bez: registro anti-replay / manejo de duplicados,
        // nunca una segunda copia del mensaje.
        val again = bob.handleFrame(initFrame)
        assertTrue(again == FrameResult.Duplicate || again == FrameResult.RejectedInvalid)
        assertEquals(listOf("hola"), bob.conversation(alice.myId).map { it.text })
    }
}
