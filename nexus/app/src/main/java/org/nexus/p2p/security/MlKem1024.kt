package org.nexus.p2p.security

import java.security.SecureRandom
import org.bouncycastle.crypto.AsymmetricCipherKeyPair
import org.bouncycastle.crypto.SecretWithEncapsulation
import org.bouncycastle.crypto.generators.MLKEMKeyPairGenerator
import org.bouncycastle.crypto.kems.MLKEMExtractor
import org.bouncycastle.crypto.kems.MLKEMGenerator
import org.bouncycastle.crypto.params.MLKEMKeyGenerationParameters
import org.bouncycastle.crypto.params.MLKEMParameters
import org.bouncycastle.crypto.params.MLKEMPrivateKeyParameters
import org.bouncycastle.crypto.params.MLKEMPublicKeyParameters

/**
 * Adaptador FIPS 203 ML-KEM-1024. Establece un secreto compartido de 32 bytes; no
 * autentica a ningun peer i por eso solo lo usa el protocolo hibrido de
 * establecimiento de sesion.
 */
object MlKem1024 {
    const val SHARED_SECRET_BYTES = 32
    private val random = SecureRandom()

    data class KeyPair(
        val publicKey: ByteArray,
        val privateKey: ByteArray
    ) {
        fun clear() = privateKey.fill(0)
    }

    data class Encapsulation(
        val ciphertext: ByteArray,
        val sharedSecret: ByteArray
    ) {
        fun clear() = sharedSecret.fill(0)
    }

    fun generateKeyPair(): KeyPair {
        val generator = MLKEMKeyPairGenerator()
        generator.init(MLKEMKeyGenerationParameters(random, MLKEMParameters.ml_kem_1024))
        val pair: AsymmetricCipherKeyPair = generator.generateKeyPair()
        val publicKey = pair.public as MLKEMPublicKeyParameters
        val privateKey = pair.private as MLKEMPrivateKeyParameters
        return KeyPair(publicKey.encoded, privateKey.encoded)
    }

    fun encapsulate(recipientPublicKey: ByteArray): Encapsulation {
        try {
            val publicKey = MLKEMPublicKeyParameters(
                MLKEMParameters.ml_kem_1024,
                recipientPublicKey
            )
            val result: SecretWithEncapsulation = MLKEMGenerator(random).generateEncapsulated(publicKey)
            return try {
                Encapsulation(result.encapsulation, result.secret)
            } finally {
                result.destroy()
            }
        } catch (error: Exception) {
            throw CryptoFailure("ML-KEM encapsulation failed.", error)
        }
    }

    fun decapsulate(privateKeyEncoding: ByteArray, ciphertext: ByteArray): ByteArray {
        try {
            val privateKey = MLKEMPrivateKeyParameters(
                MLKEMParameters.ml_kem_1024,
                privateKeyEncoding
            )
            return try {
                MLKEMExtractor(privateKey).extractSecret(ciphertext)
            } finally {
                privateKey.destroy()
            }
        } catch (error: Exception) {
            throw CryptoFailure("ML-KEM decapsulation failed.", error)
        }
    }
}
