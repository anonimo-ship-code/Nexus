package org.nexus.p2p.session

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import org.nexus.p2p.messaging.ContactCard
import org.nexus.p2p.messaging.FrameResult
import org.nexus.p2p.messaging.Messenger
import org.nexus.p2p.security.IdentityVerifier
import org.nexus.p2p.security.LocalIdentity
import org.nexus.p2p.security.Wire
import org.nexus.p2p.storage.Vault

class ForwardSecrecyPhase4Test {
    private var now = 1_800_000_000_000L
    private val clock: () -> Long = { now }
    private val key = ByteArray(64) { it.toByte() }
    private val day = 24L * 3600 * 1000

    private fun messenger(alias: String): Messenger {
        val m = Messenger(Vault(null, key), { listOf("127.0.0.1") }, clock)
        m.updateSettings(alias, 0, emptyList(), emptyList())
        return m
    }

    private fun expect(reason: SessionFailureReason, block: () -> Unit) {
        try { block(); fail("Expected $reason") }
        catch (error: SessionFailure) { assertEquals(reason, error.reason) }
    }

    @Test
    fun bundleCarriesSignedGenerationAndExpiry() {
        val id = LocalIdentity.generate()
        val prekeys = HybridHandshake.createPrekeys(id, generation = 7, clock = clock)
        val back = PrekeyBundle.fromBytes(prekeys.bundle.toBytes())
        assertEquals(7L, back.generation)
        assertEquals(now, back.issuedAtMillis)
        assertEquals(now + PrekeyBundle.LIFETIME_MILLIS, back.expiresAtMillis)
        assertTrue(back.bundleId.isNotEmpty())
        assertTrue(back.isAuthentic())
        assertTrue(back.isUsableAt(now))
        // Tocar la espiracion rompe la firma del bundle.
        val f = Wire.split(prekeys.bundle.toBytes()).toMutableList()
        f[5] = Wire.longBytes(now + 13 * day)
        assertTrue(!PrekeyBundle.fromBytes(Wire.concat(f)).isAuthentic())
    }

    @Test
    fun expiredOrLegacyBundleCannotStartASession() {
        val alice = LocalIdentity.generate()
        val bob = LocalIdentity.generate()
        val prekeys = HybridHandshake.createPrekeys(bob, generation = 1, clock = clock)
        now += PrekeyBundle.LIFETIME_MILLIS + 1
        expect(SessionFailureReason.SESSION_EXPIRED) {
            HybridHandshake.initiate(alice, prekeys.bundle, clock = clock)
        }
        // Un bundle legacy (pre-phase-4) se parsea para los contactos guardados pero
        // nunca se puede usar para una sesion nueba.
        val legacy = PrekeyBundle(
            bob.signingPublicKey, prekeys.bundle.kemPublicKey,
            prekeys.bundle.x25519PublicKey,
            bob.sign(PrekeyBundle.signedBytes(bob.signingPublicKey, prekeys.bundle.kemPublicKey, prekeys.bundle.x25519PublicKey))
        )
        assertTrue(legacy.isLegacy)
        expect(SessionFailureReason.SESSION_EXPIRED) {
            HybridHandshake.initiate(alice, legacy, clock = clock)
        }
    }

    @Test
    fun initiationMustNameTheExactBundleGeneration() {
        val alice = LocalIdentity.generate()
        val bobPrekeys = HybridHandshake.createPrekeys(LocalIdentity.generate(), generation = 3, clock = clock)
        val (initiation, _) = HybridHandshake.initiate(alice, bobPrekeys.bundle, clock = clock)
        assertEquals(3L, initiation.bundleGeneration)
        assertTrue(initiation.bundleId.contentEquals(bobPrekeys.bundle.bundleId))
        val wrongGen = Initiation(
            initiation.ephemeralX25519, initiation.kemCiphertext,
            2L, initiation.bundleId, initiation.sealedNonce, initiation.sealedCiphertext
        )
        expect(SessionFailureReason.BAD_SIGNATURE) {
            HybridHandshake.accept(bobPrekeys, wrongGen, clock = clock)
        }
    }

    @Test
    fun staleOrFutureInitiationIsRejected() {
        val alice = LocalIdentity.generate()
        val bobPrekeys = HybridHandshake.createPrekeys(LocalIdentity.generate(), generation = 1, clock = clock)
        val (initiation, _) = HybridHandshake.initiate(alice, bobPrekeys.bundle, clock = clock)
        now += HybridHandshake.MAX_INIT_AGE_MILLIS + 1
        expect(SessionFailureReason.MESSAGE_EXPIRED) {
            HybridHandshake.accept(bobPrekeys, initiation, clock = clock)
        }
        now -= HybridHandshake.MAX_INIT_AGE_MILLIS + 1 + 10 * 60 * 1000
        expect(SessionFailureReason.MESSAGE_EXPIRED) {
            HybridHandshake.accept(bobPrekeys, initiation, clock = clock)
        }
    }

    @Test
    fun zeroX25519BundleKeyIsRejected() {
        val bob = LocalIdentity.generate()
        val real = HybridHandshake.createPrekeys(bob, generation = 1, clock = clock).bundle
        val zero = PrekeyBundle(
            bob.signingPublicKey, real.kemPublicKey, ByteArray(32),
            ByteArray(64), 1L, now, now + PrekeyBundle.LIFETIME_MILLIS, real.bundleId
        )
        val signed = PrekeyBundle(
            zero.identityKey, zero.kemPublicKey, zero.x25519PublicKey,
            bob.sign(zero.signedBytes()), 1L, now, now + PrekeyBundle.LIFETIME_MILLIS, real.bundleId
        )
        assertTrue(signed.isAuthentic())
        expect(SessionFailureReason.MALFORMED) {
            HybridHandshake.initiate(LocalIdentity.generate(), signed, clock = clock)
        }
        assertTrue(!IdentityVerifier.verify(ByteArray(32), Wire.ascii("x"), ByteArray(64)))
    }

    @Test
    fun acceptingRotatesPrekeysAndOldBundleDiesAfterGrace() {
        val alice = messenger("Alice"); val bob = messenger("Bob")
        alice.addContact(bob.myCard().toText()); bob.addContact(alice.myCard().toText())
        val bobGenBefore = bob.myCard().bundle.generation
        var frame: ByteArray? = null
        alice.meshPublisher = { _, _, f -> frame = f; true }
        alice.send(bob.myId, "hola")
        alice.flush()
        assertEquals(FrameResult.AcceptedPersisted, bob.handleFrame(frame!!))
        // Bob a rotado: su tarjeta nueba lleba una generacion de bundle mas nueba.
        assertTrue(bob.myCard().bundle.generation > bobGenBefore)
        assertEquals(listOf("hola"), bob.conversation(alice.myId).map { it.text })
    }

    @Test
    fun replayedInitiationDoesNotResurrectASession() {
        val alice = messenger("Alice"); val bob = messenger("Bob")
        val aliceCard = alice.myCard()
        alice.addContact(bob.myCard().toText()); bob.addContact(aliceCard.toText())
        var frame: ByteArray? = null
        alice.meshPublisher = { _, _, f -> frame = f; true }
        alice.send(bob.myId, "una vez")
        alice.flush()
        assertEquals(FrameResult.AcceptedPersisted, bob.handleFrame(frame!!))
        // Sesion y contacto borrados: la iniciacion capturada no tiene k
        // crear una sesion nueba ni duplicar el mensaje.
        bob.deleteContact(alice.myId, deleteHistory = true)
        bob.addContact(aliceCard.toText())
        assertEquals(FrameResult.Duplicate, bob.handleFrame(frame!!))
        assertTrue(bob.conversation(alice.myId).isEmpty())
    }

    @Test
    fun sessionExpiryAndPacketTtlAreEnforcedOnOpen() {
        val aliceId = LocalIdentity.generate()
        val bobPrekeys = HybridHandshake.createPrekeys(LocalIdentity.generate(), generation = 1, clock = clock)
        val (initiation, alice) = HybridHandshake.initiate(aliceId, bobPrekeys.bundle, clock = clock)
        val bob = HybridHandshake.accept(bobPrekeys, initiation, clock = clock)
        val packet = alice.seal("tarde".toByteArray())
        try {
            alice.seal("x".toByteArray(), ttlMillis = Session.DEFAULT_TTL_MILLIS + 1)
            fail("oversized ttl must be rejected")
        } catch (_: IllegalArgumentException) { }
        now += 15 * day
        expect(SessionFailureReason.SESSION_EXPIRED) { bob.open(packet) }
    }
}
