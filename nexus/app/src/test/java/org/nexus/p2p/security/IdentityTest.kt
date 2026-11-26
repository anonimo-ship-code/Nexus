package org.nexus.p2p.security

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class IdentityTest {
    @Test
    fun signatureVerifiesAndRejectsTampering() {
        val identity = LocalIdentity.generate()
        val message = byteArrayOf(1, 2, 3)
        val signature = identity.sign(message)

        assertTrue(IdentityVerifier.verify(identity.signingPublicKey, message, signature))
        assertFalse(IdentityVerifier.verify(identity.signingPublicKey, byteArrayOf(1, 2, 4), signature))
        assertFalse(IdentityVerifier.verify(LocalIdentity.generate().signingPublicKey, message, signature))
        assertFalse(IdentityVerifier.verify(identity.signingPublicKey, message, ByteArray(10)))
    }

    @Test
    fun restoredIdentityKeepsKeyAndFingerprint() {
        val identity = LocalIdentity.generate()
        val restored = LocalIdentity.restore(identity.id, identity.exportSeed())

        assertEquals(
            IdentityVerifier.fingerprint(identity.signingPublicKey),
            IdentityVerifier.fingerprint(restored.signingPublicKey)
        )
        assertTrue(IdentityVerifier.verify(identity.signingPublicKey, byteArrayOf(9), restored.sign(byteArrayOf(9))))
    }

    @Test
    fun fingerprintsDifferBetweenIdentitiesAndHaveTwelveGroups() {
        val a = IdentityVerifier.fingerprint(LocalIdentity.generate().signingPublicKey)
        val b = IdentityVerifier.fingerprint(LocalIdentity.generate().signingPublicKey)
        assertNotEquals(a, b)
        assertEquals(12, a.split(" ").size)
    }
}
