package org.nexus.p2p.mesh

import java.security.MessageDigest

/**
 * Ephemeral mesh inventory identifiers (phase 5C, mesh protocol v2).
 *
 * In v1 the inventory sent the real mailbox tag and the stable blob id to
 * any nearby peer, so a passive Bluetooth neighbour could harvest which
 * mailboxes a phone carries and link the same blob across encounters.
 * In v2 each side picks a fresh 16-byte session salt and the inventory
 * carries only salted hashes: the peer can recognise its own mailbox tags
 * (it knows them) and ask for blobs by ephemeral id, but learns neither
 * the tags nor a cross-session identifier. Tags are still revealed inside
 * the BLOBS phase for blobs the peer actually requested and received,
 * which store-and-forward needs; the free full inventory is gone.
 */
object MeshPrivacy {
    const val SALT_BYTES = 16

    /** 16-byte proof that lets the tag owner recognise its mailbox, nobody else. */
    fun tagProof(tag: ByteArray, salt: ByteArray): ByteArray =
        hash("NEXUS/v2/mesh-tag", salt, tag).copyOf(16)

    /** 8-byte per-session name for a blob id; unlinkable across sessions. */
    fun ephemeralId(id: ByteArray, salt: ByteArray): ByteArray =
        hash("NEXUS/v2/mesh-blob", salt, id).copyOf(8)

    private fun hash(domain: String, salt: ByteArray, value: ByteArray): ByteArray =
        MessageDigest.getInstance("SHA-256").run {
            update(domain.toByteArray(Charsets.US_ASCII))
            update(salt)
            digest(value)
        }
}
