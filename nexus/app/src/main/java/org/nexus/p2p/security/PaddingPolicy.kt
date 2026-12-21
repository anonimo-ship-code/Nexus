package org.nexus.p2p.security

/**
 * Coarse size buckets for sealed session packets (phase 5C).
 *
 * Before 5C the AEAD framing padded plaintext to 64-byte blocks, so an
 * observer could estimate message length within 64 bytes. Now the framed
 * plaintext is padded to a ladder bucket: short texts and control packets
 * are indistinguishable, and longer ones only reveal their bucket.
 *
 * Compatibility: the framing is a 4-byte length prefix plus zero padding to
 * a multiple of 64, and old readers already accept any such multiple, so
 * old clients open 5C packets and 5C opens old packets. No format change.
 */
object PaddingPolicy {
    private val LADDER = intArrayOf(512, 1024, 2048, 4096, 8192, 16384, 32768, 65536)

    /** Framed size (4-byte length prefix + plaintext + zero padding) for [plaintextBytes]. */
    fun bucketFor(plaintextBytes: Int): Int {
        require(plaintextBytes >= 0) { "negative plaintext size" }
        val minimum = 4 + plaintextBytes
        for (bucket in LADDER) if (minimum <= bucket) return bucket
        val step = 65536
        return ((minimum + step - 1) / step) * step
    }
}
