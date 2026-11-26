package org.nexus.p2p.security

import org.bouncycastle.crypto.Digest
import org.bouncycastle.crypto.digests.SHA512Digest
import org.bouncycastle.crypto.generators.HKDFBytesGenerator
import org.bouncycastle.crypto.params.HKDFParameters

/** HKDF (RFC 5869). NEXUS always uses SHA-512; the digest is a parameter only so the RFC vectors can be tested. */
object Hkdf {
    fun sha512(ikm: ByteArray, salt: ByteArray, info: ByteArray, length: Int): ByteArray =
        derive(SHA512Digest(), ikm, salt, info, length)

    fun derive(digest: Digest, ikm: ByteArray, salt: ByteArray, info: ByteArray, length: Int): ByteArray {
        require(length in 1..(255 * digest.digestSize)) { "Invalid HKDF output length." }
        val generator = HKDFBytesGenerator(digest)
        generator.init(HKDFParameters(ikm, salt.takeIf { it.isNotEmpty() }, info))
        return ByteArray(length).also { generator.generateBytes(it, 0, length) }
    }
}
