package org.nexus.p2p.security

import java.security.MessageDigest
import java.security.SecureRandom
import org.bouncycastle.crypto.generators.Ed25519KeyPairGenerator
import org.bouncycastle.crypto.params.Ed25519KeyGenerationParameters
import org.bouncycastle.crypto.params.Ed25519PrivateKeyParameters
import org.bouncycastle.crypto.params.Ed25519PublicKeyParameters
import org.bouncycastle.crypto.signers.Ed25519Signer

/**
 * Identidad local de la instalacion: id aleatorio de 16 bytes mas una clave de firma Ed25519.
 * La seed k debuelve [exportSeed] solo se puede guardar envuelta por el Android Keystore.
 */
class LocalIdentity private constructor(
    val id: ByteArray,
    private val signingKey: Ed25519PrivateKeyParameters
) {
    val signingPublicKey: ByteArray = signingKey.generatePublicKey().encoded

    fun sign(message: ByteArray): ByteArray {
        val signer = Ed25519Signer()
        signer.init(true, signingKey)
        signer.update(message, 0, message.size)
        return signer.generateSignature()
    }

    fun exportSeed(): ByteArray = signingKey.encoded

    /**
     * Fase 5D3: clave de reclamacion de un buzon del rele, derivada de la
     * seed de identidad i de la etiqueta del buzon. El rele solo ve esta
     * clave publica efimera: no es la identidad, no se puede enlazar con
     * ella ni con la de otro buzon o otro dia (la etiqueta rota), i solo
     * quien tiene la seed puede derivarla, asi k okupar el buzon de otro
     * sigue sin valer. No sale de la seed nada mas: HKDF con sal = etiqueta.
     */
    fun relayClaimKey(tag: ByteArray): LocalIdentity {
        val seed = Hkdf.sha512(
            signingKey.encoded, tag, Wire.ascii("NEXUS/v3/relay-claim-key"), 32
        )
        val id = Hkdf.sha512(
            signingKey.encoded, tag, Wire.ascii("NEXUS/v3/relay-claim-id"), ID_BYTES
        )
        return restore(id, seed)
    }

    companion object {
        const val ID_BYTES = 16
        private val random = SecureRandom()

        fun generate(): LocalIdentity {
            val generator = Ed25519KeyPairGenerator()
            generator.init(Ed25519KeyGenerationParameters(random))
            val pair = generator.generateKeyPair()
            return LocalIdentity(
                ByteArray(ID_BYTES).also(random::nextBytes),
                pair.private as Ed25519PrivateKeyParameters
            )
        }

        fun restore(id: ByteArray, seed: ByteArray): LocalIdentity {
            require(id.size == ID_BYTES) { "Invalid identity id." }
            return LocalIdentity(id.copyOf(), Ed25519PrivateKeyParameters(seed, 0))
        }
    }
}

object IdentityVerifier {
    fun verify(publicKey: ByteArray, message: ByteArray, signature: ByteArray): Boolean {
        if (publicKey.size != 32 || signature.size != 64) return false
        // Las codificaciones nulas o debiles nunca son una identidad ni una firma de verdad.
        if (publicKey.all { it == 0.toByte() }) return false
        if (signature.copyOfRange(0, 32).all { it == 0.toByte() } ||
            signature.copyOfRange(32, 64).all { it == 0.toByte() }
        ) return false
        return try {
            val verifier = Ed25519Signer()
            verifier.init(false, Ed25519PublicKeyParameters(publicKey, 0))
            verifier.update(message, 0, message.size)
            verifier.verifySignature(signature)
        } catch (_: Exception) {
            false
        }
    }

    /** Huella de 240 bits enseñada como 12 grupos de 5 caracteres hex, para compararla fuera de banda. */
    fun fingerprint(publicKey: ByteArray): String {
        val digest = MessageDigest.getInstance("SHA-512")
        digest.update(Wire.ascii("NEXUS-FP-v1"))
        val hex = digest.digest(publicKey).copyOf(30).joinToString("") { "%02x".format(it) }
        return hex.chunked(5).joinToString(" ")
    }
}
