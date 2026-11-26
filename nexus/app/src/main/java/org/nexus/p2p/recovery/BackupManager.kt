package org.nexus.p2p.recovery

import java.security.MessageDigest
import java.security.SecureRandom
import org.bouncycastle.crypto.generators.SCrypt
import org.nexus.p2p.security.CryptoFailure
import org.nexus.p2p.security.KalynaGcm
import org.nexus.p2p.security.Wire
import org.nexus.p2p.transport.Address
import org.nexus.p2p.transport.RelayClient

/**
 * Encrypted, fragmented backups. The snapshot is encrypted locally with a key derived (scrypt) from
 * recovery phrase + password, split k-of-n, and each fragment is stored under its own tag on a
 * different volunteer relay. Recovery needs phrase, password and at least k reachable fragments.
 */
object BackupManager {
    const val TTL_SECONDS = 90 * 24 * 3600
    private const val MAX_FRAGMENTS_SCANNED = 32
    private val random = SecureRandom()
    private const val ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"

    class Params(val k: Int = 3, val n: Int = 5, val scryptN: Int = 1 shl 15)

    /** 120 random bits as 6 groups of 4 characters. Show it once; losing it means losing the backup. */
    fun generatePhrase(): String = (0 until 24).map { ALPHABET[random.nextInt(32)] }.chunked(4).joinToString("-") { it.joinToString("") }

    private fun normalize(phrase: String) = phrase.uppercase().filter { it in ALPHABET }

    fun backupId(phrase: String): ByteArray =
        sha512("NEXUS/backup-id", Wire.ascii(normalize(phrase))).copyOf(16)

    fun shareTag(backupId: ByteArray, index: Int): ByteArray =
        sha512("NEXUS/backup-tag", backupId, byteArrayOf(index.toByte())).copyOf(16)

    fun createShares(snapshot: ByteArray, phrase: String, password: String, params: Params = Params()): List<ByteArray> {
        val id = backupId(phrase)
        val salt = ByteArray(32).also(random::nextBytes)
        val key = deriveKey(phrase, password, salt, params.scryptN)
        try {
            val packet = KalynaGcm.encrypt(key, aad(id, salt), snapshot)
            val blob = packet.nonce + packet.ciphertextAndTag
            return ErasureCoding.encode(blob, params.k, params.n).mapIndexed { index, data ->
                Wire.concat(
                    Wire.ascii("NXB1"), id, byteArrayOf(params.k.toByte(), params.n.toByte(), index.toByte()),
                    Wire.intBytes(blob.size), salt, Wire.intBytes(params.scryptN), data
                )
            }
        } finally {
            key.fill(0)
        }
    }

    fun recover(shares: List<ByteArray>, phrase: String, password: String): ByteArray {
        val expectedId = backupId(phrase)
        val parsed = shares.mapNotNull { parse(it) }.filter { it.id.contentEquals(expectedId) }
        val first = parsed.firstOrNull() ?: throw CryptoFailure("No fragments for this recovery phrase.")
        val usable = parsed.filter {
            it.k == first.k && it.length == first.length && it.salt.contentEquals(first.salt) && it.scryptN == first.scryptN
        }
        val byIndex = usable.associate { it.index to it.data }
        if (byIndex.size < first.k) throw CryptoFailure("Only ${byIndex.size} of ${first.k} required fragments are available.")
        val blob = ErasureCoding.decode(byIndex, first.k, first.length)
        if (blob.size < KalynaGcm.NONCE_BYTES + 128) throw CryptoFailure("Backup is corrupt.")
        val key = deriveKey(phrase, password, first.salt, first.scryptN)
        try {
            return KalynaGcm.decrypt(
                key, aad(expectedId, first.salt),
                KalynaGcm.Packet(blob.copyOfRange(0, KalynaGcm.NONCE_BYTES), blob.copyOfRange(KalynaGcm.NONCE_BYTES, blob.size))
            )
        } finally {
            key.fill(0)
        }
    }

    /** Fragment i goes to relay i mod relays.size. Returns how many were accepted. */
    fun distribute(shares: List<ByteArray>, phrase: String, relays: List<Address>): Int {
        if (relays.isEmpty()) return 0
        val id = backupId(phrase)
        return shares.withIndex().count { (i, share) ->
            RelayClient.put(relays[i % relays.size], shareTag(id, i), TTL_SECONDS, share, 10_000)
        }
    }

    /** Collects fragments from every relay (they may sit on any of them). */
    fun collect(phrase: String, relays: List<Address>): List<ByteArray> {
        val id = backupId(phrase)
        val found = LinkedHashMap<Int, ByteArray>()
        var k = Int.MAX_VALUE
        for (index in 0 until MAX_FRAGMENTS_SCANNED) {
            for (relay in relays) {
                val blobs = RelayClient.fetch(relay, shareTag(id, index), 10_000)
                val blob = blobs.firstOrNull() ?: continue
                val share = parse(blob) ?: continue
                found[index] = blob
                k = minOf(k, share.k)
                break
            }
            if (found.size >= k) break
        }
        return found.values.toList()
    }

    private class Parsed(
        val id: ByteArray, val k: Int, val index: Int, val length: Int,
        val salt: ByteArray, val scryptN: Int, val data: ByteArray
    )

    private fun parse(raw: ByteArray): Parsed? = try {
        val f = Wire.split(raw)
        if (f.size != 7 || Wire.string(f[0]) != "NXB1" || f[2].size != 3) null
        else Parsed(f[1], f[2][0].toInt() and 0xff, f[2][2].toInt() and 0xff, Wire.toInt(f[3]), f[4], Wire.toInt(f[5]), f[6])
    } catch (_: Exception) {
        null
    }

    private fun deriveKey(phrase: String, password: String, salt: ByteArray, scryptN: Int): ByteArray {
        require(scryptN in (1 shl 10)..(1 shl 20) && scryptN and (scryptN - 1) == 0) { "Invalid scrypt cost." }
        return SCrypt.generate(Wire.utf8(normalize(phrase) + "\u0000" + password), salt, scryptN, 8, 1, KalynaGcm.KEY_BYTES)
    }

    private fun aad(id: ByteArray, salt: ByteArray) = sha512("NEXUS/backup-aad", id, salt)

    private fun sha512(label: String, vararg parts: ByteArray): ByteArray {
        val digest = MessageDigest.getInstance("SHA-512")
        digest.update(Wire.ascii(label))
        parts.forEach(digest::update)
        return digest.digest()
    }
}
