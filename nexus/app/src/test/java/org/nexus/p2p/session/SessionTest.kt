package org.nexus.p2p.session

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import org.nexus.p2p.domain.MessagePolicy
import org.nexus.p2p.security.LocalIdentity

class SessionTest {
    private var now = 1_700_000_000_000L
    private val clock: () -> Long = { now }

    private class Pair2(val alice: Session, val bob: Session)

    private fun connect(): Pair2 {
        val aliceId = LocalIdentity.generate()
        val bobId = LocalIdentity.generate()
        val bobPrekeys = HybridHandshake.createPrekeys(bobId, clock = clock)
        val (initiation, aliceSession) = HybridHandshake.initiate(aliceId, bobPrekeys.bundle, clock = clock)
        val bobSession = HybridHandshake.accept(bobPrekeys, initiation, clock = clock)
        return Pair2(aliceSession, bobSession)
    }

    private fun expect(reason: SessionFailureReason, block: () -> Unit) {
        try {
            block()
            fail("Expected $reason")
        } catch (error: SessionFailure) {
            assertEquals(reason, error.reason)
        }
    }

    private fun text(s: String) = s.toByteArray()

    @Test
    fun bothSidesDeriveTheSameSessionAndExchangeMessagesBothWays() {
        val (alice, bob) = connect().let { it.alice to it.bob }
        assertArrayEquals(alice.sessionId, bob.sessionId)

        assertArrayEquals(text("hola bob"), bob.open(alice.seal(text("hola bob"))).plaintext)
        assertArrayEquals(text("hola alice"), alice.open(bob.seal(text("hola alice"))).plaintext)
        assertArrayEquals(text("otra"), bob.open(alice.seal(text("otra"))).plaintext)
    }

    @Test
    fun emptyAndLargeMessagesRoundTrip() {
        val (alice, bob) = connect().let { it.alice to it.bob }
        assertEquals(0, bob.open(alice.seal(ByteArray(0))).plaintext.size)
        val big = ByteArray(200_000) { it.toByte() }
        assertArrayEquals(big, bob.open(alice.seal(big)).plaintext)
    }

    @Test
    fun replayedPacketIsRejected() {
        val (alice, bob) = connect().let { it.alice to it.bob }
        val packet = alice.seal(text("una vez"))
        bob.open(packet)
        expect(SessionFailureReason.REPLAY) { bob.open(packet) }
    }

    @Test
    fun outOfOrderDeliveryWorksOnceEach() {
        val (alice, bob) = connect().let { it.alice to it.bob }
        val p0 = alice.seal(text("0"))
        val p1 = alice.seal(text("1"))
        val p2 = alice.seal(text("2"))

        assertArrayEquals(text("2"), bob.open(p2).plaintext)
        assertArrayEquals(text("0"), bob.open(p0).plaintext)
        assertArrayEquals(text("1"), bob.open(p1).plaintext)
        expect(SessionFailureReason.REPLAY) { bob.open(p1) }
    }

    @Test
    fun tamperedPacketIsRejectedAndDoesNotBreakTheSession() {
        val (alice, bob) = connect().let { it.alice to it.bob }
        val good = alice.seal(text("integro"))

        val body = good.copyOf().also { it[it.size - 1] = (it[it.size - 1].toInt() xor 1).toByte() }
        expect(SessionFailureReason.AUTHENTICATION_FAILED) { bob.open(body) }

        // Manipulacion de la cabecera: subir el campo contador (offset 35..42) de una copia falsificada de antemano.
        // Desde la 5D2 la etiqueta de ruta ata el contador, asi k tocarlo ace k
        // la etiqueta ya no coincida i se rechaza como WRONG_SESSION antes de
        // probar ninguna cadena, en vez de llegar al AEAD.
        val header = good.copyOf().also { it[42] = (it[42].toInt() xor 1).toByte() }
        expect(SessionFailureReason.WRONG_SESSION) { bob.open(header) }

        assertArrayEquals(text("integro"), bob.open(good).plaintext)
    }

    @Test
    fun messageFromAnotherSessionIsRejected() {
        val one = connect()
        val two = connect()
        expect(SessionFailureReason.WRONG_SESSION) { two.bob.open(one.alice.seal(text("x"))) }
    }

    @Test
    fun jumpingTooFarAheadIsRejected() {
        val (alice, bob) = connect().let { it.alice to it.bob }
        var last = ByteArray(0)
        repeat(Session.MAX_SKIP + 2) { last = alice.seal(text("n")) }
        expect(SessionFailureReason.TOO_FAR_AHEAD) { bob.open(last) }
    }

    @Test
    fun expiredMessageIsRejected() {
        val (alice, bob) = connect().let { it.alice to it.bob }
        val packet = alice.seal(text("caduca"), ttlMillis = 1_000)
        now += 2_000
        expect(SessionFailureReason.MESSAGE_EXPIRED) { bob.open(packet) }
    }

    @Test
    fun sessionOlderThanRekeyIntervalCannotSend() {
        val (alice, _) = connect().let { it.alice to it.bob }
        assertFalse(alice.needsRekey())
        now += 7L * 24 * 60 * 60 * 1000 + 1
        assertTrue(alice.needsRekey())
        expect(SessionFailureReason.SESSION_EXPIRED) { alice.seal(text("tarde")) }
    }

    @Test
    fun tamperedInitiationOrBundleIsRejected() {
        val aliceId = LocalIdentity.generate()
        val bobPrekeys = HybridHandshake.createPrekeys(LocalIdentity.generate(), clock = clock)
        val (initiation, _) = HybridHandshake.initiate(aliceId, bobPrekeys.bundle, clock = clock)

        val badSealed = initiation.sealedCiphertext.copyOf()
        badSealed[0] = (badSealed[0].toInt() xor 1).toByte()
        val badSignature = Initiation(
            initiation.ephemeralX25519, initiation.kemCiphertext,
            initiation.bundleGeneration, initiation.bundleId,
            initiation.sealedNonce, badSealed
        )
        expect(SessionFailureReason.BAD_SIGNATURE) { HybridHandshake.accept(bobPrekeys, badSignature, clock = clock) }

        val otherId = LocalIdentity.generate()
        val forgedBundle = PrekeyBundle(
            otherId.signingPublicKey, bobPrekeys.bundle.kemPublicKey,
            bobPrekeys.bundle.x25519PublicKey, bobPrekeys.bundle.signature
        )
        expect(SessionFailureReason.BAD_SIGNATURE) { HybridHandshake.initiate(aliceId, forgedBundle, clock = clock) }
    }

    @Test
    fun anEavesdropperWithADifferentPrekeyCannotAcceptTheInitiation() {
        val aliceId = LocalIdentity.generate()
        val bobPrekeys = HybridHandshake.createPrekeys(LocalIdentity.generate(), clock = clock)
        val evePrekeys = HybridHandshake.createPrekeys(LocalIdentity.generate(), clock = clock)
        val (initiation, _) = HybridHandshake.initiate(aliceId, bobPrekeys.bundle, clock = clock)
        expect(SessionFailureReason.BAD_SIGNATURE) { HybridHandshake.accept(evePrekeys, initiation, clock = clock) }
    }

    @Test
    fun policyIsValidated() {
        try {
            MessagePolicy(mandatorySessionRekeyDays = 8)
            fail("rekey > 7 days must be rejected")
        } catch (_: IllegalArgumentException) {
        }
    }
}
