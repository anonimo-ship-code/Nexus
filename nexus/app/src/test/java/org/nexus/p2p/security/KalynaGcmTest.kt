package org.nexus.p2p.security

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.fail
import org.junit.Test

class KalynaGcmTest {
    private val key = ByteArray(KalynaGcm.KEY_BYTES) { it.toByte() }
    private val aad = ByteArray(64) { (it * 3).toByte() }

    @Test
    fun encryptThenDecryptRestoresArbitraryLengthPlaintext() {
        val plaintext = ByteArray(73) { (it * 7).toByte() }
        val packet = KalynaGcm.encrypt(key, aad, plaintext)

        assertArrayEquals(plaintext, KalynaGcm.decrypt(key, aad, packet))
    }

    @Test
    fun alteredCiphertextIsRejected() {
        val packet = KalynaGcm.encrypt(key, aad, byteArrayOf(1, 2, 3))
        packet.ciphertextAndTag[0] = (packet.ciphertextAndTag[0].toInt() xor 1).toByte()

        try {
            KalynaGcm.decrypt(key, aad, packet)
            fail("Tampered ciphertext must not decrypt.")
        } catch (_: CryptoFailure) {
            // Lo esperao.
        }
    }
}
