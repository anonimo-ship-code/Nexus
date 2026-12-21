package org.nexus.p2p.security

import java.nio.ByteBuffer
import java.security.SecureRandom
import org.bouncycastle.crypto.InvalidCipherTextException
import org.bouncycastle.crypto.engines.DSTU7624Engine
import org.bouncycastle.crypto.modes.KGCMBlockCipher
import org.bouncycastle.crypto.params.AEADParameters
import org.bouncycastle.crypto.params.KeyParameter

/**
 * DSTU 7624 Kalyna-512/512-GCM, implemented by Bouncy Castle's KGCM mode.
 *
 * This boundary deliberately accepts only a 512-bit message key and a full
 * 512-bit nonce/tag. Callers must derive a fresh message key from the session
 * ratchet for every encryption. The function frames plaintext to whole
 * 512-bit blocks so that protocol messages do not depend on unverified
 * partial-block interoperability behaviour.
 */
object KalynaGcm {
    const val KEY_BYTES = 64
    const val NONCE_BYTES = 64
    const val TAG_BITS = 512
    private const val BLOCK_BYTES = 64
    private const val LENGTH_BYTES = 4
    private const val MAX_PLAINTEXT_BYTES = 16 * 1024 * 1024
    private val random = SecureRandom()

    data class Packet(
        val nonce: ByteArray,
        val ciphertextAndTag: ByteArray
    )

    fun newNonce(): ByteArray = ByteArray(NONCE_BYTES).also(random::nextBytes)

    fun encrypt(
        singleUseMessageKey: ByteArray,
        associatedData: ByteArray,
        plaintext: ByteArray,
        nonce: ByteArray = newNonce(),
        padBucketBytes: Int = BLOCK_BYTES
    ): Packet {
        validateInputs(singleUseMessageKey, associatedData, nonce)
        val framed = frame(plaintext, padBucketBytes)
        val key = singleUseMessageKey.copyOf()
        return try {
            val cipher = KGCMBlockCipher(DSTU7624Engine(512))
            cipher.init(
                true,
                AEADParameters(KeyParameter(key), TAG_BITS, nonce, associatedData)
            )
            val output = ByteArray(cipher.getOutputSize(framed.size))
            var written = cipher.processBytes(framed, 0, framed.size, output, 0)
            written += cipher.doFinal(output, written)
            Packet(nonce.copyOf(), output.copyOf(written))
        } catch (error: Exception) {
            throw CryptoFailure("Kalyna encryption failed.", error)
        } finally {
            key.fill(0)
            framed.fill(0)
        }
    }

    fun decrypt(
        singleUseMessageKey: ByteArray,
        associatedData: ByteArray,
        packet: Packet
    ): ByteArray {
        validateInputs(singleUseMessageKey, associatedData, packet.nonce)
        val key = singleUseMessageKey.copyOf()
        return try {
            val cipher = KGCMBlockCipher(DSTU7624Engine(512))
            cipher.init(
                false,
                AEADParameters(KeyParameter(key), TAG_BITS, packet.nonce, associatedData)
            )
            val output = ByteArray(cipher.getOutputSize(packet.ciphertextAndTag.size))
            var written = cipher.processBytes(
                packet.ciphertextAndTag,
                0,
                packet.ciphertextAndTag.size,
                output,
                0
            )
            written += cipher.doFinal(output, written)
            unframe(output.copyOf(written))
        } catch (error: InvalidCipherTextException) {
            throw CryptoFailure("Kalyna authentication failed.", error)
        } catch (error: Exception) {
            throw CryptoFailure("Kalyna decryption failed.", error)
        } finally {
            key.fill(0)
        }
    }

    private fun validateInputs(key: ByteArray, aad: ByteArray, nonce: ByteArray) {
        require(key.size == KEY_BYTES) { "Kalyna-512 requires a 64-byte key." }
        require(nonce.size == NONCE_BYTES) { "NEXUS requires a 64-byte nonce." }
        require(aad.size % BLOCK_BYTES == 0) {
            "Protocol AAD must be canonicalized to 64-byte blocks."
        }
    }

    private fun frame(plaintext: ByteArray, padBucketBytes: Int = BLOCK_BYTES): ByteArray {
        require(plaintext.size <= MAX_PLAINTEXT_BYTES) { "Message is too large." }
        // Phase 5C: session packets pad to a coarse bucket (PaddingPolicy);
        // the reader already accepts any multiple of BLOCK_BYTES with zero
        // padding, so old and new clients open each other's packets.
        require(padBucketBytes >= BLOCK_BYTES && padBucketBytes % BLOCK_BYTES == 0) {
            "Padding bucket must be a multiple of the block size."
        }
        val minimum = LENGTH_BYTES + plaintext.size
        val padded = maxOf(padBucketBytes, ((minimum + padBucketBytes - 1) / padBucketBytes) * padBucketBytes)
        return ByteBuffer.allocate(padded)
            .putInt(plaintext.size)
            .put(plaintext)
            .array()
    }

    private fun unframe(framed: ByteArray): ByteArray {
        if (framed.size < BLOCK_BYTES || framed.size % BLOCK_BYTES != 0) {
            throw CryptoFailure("Invalid Kalyna frame.")
        }
        val length = ByteBuffer.wrap(framed, 0, LENGTH_BYTES).int
        if (length < 0 || length > framed.size - LENGTH_BYTES || length > MAX_PLAINTEXT_BYTES) {
            throw CryptoFailure("Invalid Kalyna plaintext length.")
        }
        for (index in LENGTH_BYTES + length until framed.size) {
            if (framed[index].toInt() != 0) throw CryptoFailure("Invalid Kalyna padding.")
        }
        return framed.copyOfRange(LENGTH_BYTES, LENGTH_BYTES + length)
    }
}
