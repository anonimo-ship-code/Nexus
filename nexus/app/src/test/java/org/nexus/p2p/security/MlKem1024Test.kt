package org.nexus.p2p.security

import org.junit.Assert.assertArrayEquals
import org.junit.Test

class MlKem1024Test {
    @Test
    fun encapsulatedSecretMatchesDecapsulation() {
        val keyPair = MlKem1024.generateKeyPair()
        val encapsulation = MlKem1024.encapsulate(keyPair.publicKey)
        val recovered = MlKem1024.decapsulate(keyPair.privateKey, encapsulation.ciphertext)

        assertArrayEquals(encapsulation.sharedSecret, recovered)
        keyPair.clear()
        encapsulation.clear()
        recovered.fill(0)
    }
}
