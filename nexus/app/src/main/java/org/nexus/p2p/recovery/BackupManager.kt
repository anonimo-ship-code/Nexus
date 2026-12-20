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
 *
 * Phase 3 ("NXB2"): fragment metadata (k, n, index, total length, salt, scrypt cost) is bound
 * into the AEAD associated data, collect() gathers every candidate fragment from every relay
 * (not just the first parseable one per index), and recover() tries metadata groups and share
 * combinations so one poisoned or foreign fragment cannot block recovery. Legacy "NXB1"
 * fragments remain recoverable.
 */
object BackupManager {
    const val TTL_SECONDS = 90 * 24 * 3600
    private const val MAX_FRAGMENTS_SCANNED = 32
    private const val MAX_BLOB_BYTES = 16 * 1024 * 1024
    private val random = SecureRandom()
    private const val ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"

    class Params(val k: Int = 3, val n: Int = 5, val scryptN: Int = 1 shl 15) {
        init {
            require(k in 1..n && n <= MAX_FRAGMENTS_SCANNED) { "Invalid k/n." }
            require(scryptN in (1 shl 10)..(1 shl 20) && scryptN and (scryptN - 1) == 0) { "Invalid scrypt cost." }
        }
    }

    /** 120 random bits as 6 groups of 4 characters. Show it once; losing it means losing the backup. */
    fun generatePhrase(): String = (0 until 24).map { ALPHABET[random.nextInt(32)] }.chunked(4).joinToString("-") { it.joinToString("") }

    private fun normalize(phrase: String) = phrase.uppercase().filter { it in ALPHABET }

    fun backupId(phrase: String): ByteArray =
        sha512("NEXUS/backup-id", Wire.ascii(normalize(phrase))).copyOf(16)

    fun shareTag(backupId: ByteArray, index: Int): ByteArray =
        sha512("NEXUS/backup-tag", backupId, byteArrayOf(index.toByte())).copyOf(16)

    fun createShares(snapshot: ByteArray, phrase: String, password: String, params: Params = Params()): List<ByteArray> {
        require(snapshot.size <= MAX_BLOB_BYTES) { "Snapshot too large to back up." }
        val id = backupId(phrase)
        val salt = ByteArray(32).also(random::nextBytes)
        val key = deriveKey(phrase, password, salt, params.scryptN)
        try {
            // KalynaGcm frames plaintext (4-byte length + padding to 64-byte
            // blocks) and adds a 64-byte nonce and 64-byte tag, so the blob
            // is larger than snapshot.size + 128. The AAD length must be the
            // exact blob size that recover() reads back from the fragment.
            val framedSize = ((snapshot.size + 4 + 63) / 64) * 64
            val blobLength = KalynaGcm.NONCE_BYTES + framedSize + KalynaGcm.TAG_BITS / 8
            require(blobLength <= MAX_BLOB_BYTES) { "Snapshot too large to back up." }
            val packet = KalynaGcm.encrypt(
                key, aad(id, salt, params.k, params.n, blobLength, params.scryptN), snapshot
            )
            val blob = packet.nonce + packet.ciphertextAndTag
            check(blob.size == blobLength) { "Unexpected backup blob size." }
            return ErasureCoding.encode(blob, params.k, params.n).mapIndexed { index, data ->
                Wire.concat(
                    Wire.ascii("NXB2"), id, byteArrayOf(params.k.toByte(), params.n.toByte(), index.toByte()),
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
        if (parsed.isEmpty()) throw CryptoFailure("No fragments for this recovery phrase.")
        // Group by full metadata: fragments of different backups/params never mix.
        val groups = parsed.groupBy { listOf(it.version, it.k, it.n, it.length, it.scryptN, Wire.hex(it.salt)) }
            .values.sortedByDescending { g -> g.map { it.index }.distinct().size }
        for (group in groups) {
            val first = group.first()
            val byIndex = group.groupBy { it.index }
            if (byIndex.size < first.k) continue
            // Try combinations: a poisoned share for one index must not block
            // recovery when other indices (or another copy) are valid.
            for (indices in combinations(byIndex.keys.sorted(), first.k)) {
                val variants = indices.map { byIndex.getValue(it).distinctBy { s -> Wire.hex(s.data) } }
                for (choice in product(variants)) {
                    val blob = try {
                        ErasureCoding.decode(indices.zip(choice).associate { (i, s) -> i to s.data }, first.k, first.length)
                    } catch (_: Exception) { continue }
                    if (blob.size < KalynaGcm.NONCE_BYTES + 128) continue
                    val key = deriveKey(phrase, password, first.salt, first.scryptN)
                    try {
                        return KalynaGcm.decrypt(
                            key,
                            if (first.version == 2) aad(expectedId, first.salt, first.k, first.n, first.length, first.scryptN)
                            else aadLegacy(expectedId, first.salt),
                            KalynaGcm.Packet(
                                blob.copyOfRange(0, KalynaGcm.NONCE_BYTES),
                                blob.copyOfRange(KalynaGcm.NONCE_BYTES, blob.size)
                            )
                        )
                    } catch (_: Exception) {
                        // Wrong combination / poisoned share: keep trying.
                    } finally {
                        key.fill(0)
                    }
                }
            }
        }
        throw CryptoFailure("Backup could not be recovered: not enough valid fragments, or wrong phrase/password.")
    }

    /** Fragment i goes to relay i mod relays.size. Returns how many were accepted. */
    fun distribute(shares: List<ByteArray>, phrase: String, relays: List<Address>): Int {
        if (relays.isEmpty()) return 0
        val id = backupId(phrase)
        return shares.withIndex().count { (i, share) ->
            RelayClient.put(relays[i % relays.size], shareTag(id, i), TTL_SECONDS, share, 10_000)
        }
    }

    /**
     * Collects every candidate fragment from every relay. Unlike the old
     * first-parseable-wins scan, all blobs under each tag are kept (filtered
     * to this backupId and matching index) so recover() can skip poisoned
     * ones. Stops scanning indices beyond the largest n seen.
     */
    fun collect(phrase: String, relays: List<Address>): List<ByteArray> {
        val id = backupId(phrase)
        val found = ArrayList<ByteArray>()
        var maxN = MAX_FRAGMENTS_SCANNED
        for (index in 0 until MAX_FRAGMENTS_SCANNED) {
            if (index >= maxN) break
            for (relay in relays) {
                for (blob in RelayClient.fetch(relay, shareTag(id, index), 10_000)) {
                    val share = parse(blob) ?: continue
                    if (!share.id.contentEquals(id) || share.index != index) continue
                    found += blob
                    maxN = minOf(maxN, share.n)
                }
            }
        }
        return found
    }

    private class Parsed(
        val version: Int, val id: ByteArray, val k: Int, val n: Int, val index: Int,
        val length: Int, val salt: ByteArray, val scryptN: Int, val data: ByteArray
    )

    private fun parse(raw: ByteArray): Parsed? = try {
        val f = Wire.split(raw, maxFields = 7, maxFieldBytes = MAX_BLOB_BYTES)
        val magic = if (f.size == 7) Wire.string(f[0]) else ""
        val version = when (magic) { "NXB2" -> 2; "NXB1" -> 1; else -> 0 }
        if (version == 0 || f[1].size != 16 || f[2].size != 3 || f[3].size != 4 || f[4].size != 32 || f[5].size != 4) null
        else {
            val k = f[2][0].toInt() and 0xff
            val n = f[2][1].toInt() and 0xff
            val index = f[2][2].toInt() and 0xff
            val length = Wire.toInt(f[3])
            val scryptN = Wire.toInt(f[5])
            val valid = k in 1..n && n <= MAX_FRAGMENTS_SCANNED && index < n &&
                length in (KalynaGcm.NONCE_BYTES + 128)..MAX_BLOB_BYTES &&
                scryptN in (1 shl 10)..(1 shl 20) && scryptN and (scryptN - 1) == 0 &&
                f[6].size == ErasureCoding.shareSize(length, k)
            if (!valid) null else Parsed(version, f[1], k, n, index, length, f[4], scryptN, f[6])
        }
    } catch (_: Exception) {
        null
    }

    private fun combinations(items: List<Int>, k: Int): List<List<Int>> {
        if (k == 0) return listOf(emptyList())
        if (items.size < k) return emptyList()
        if (items.size == k) return listOf(items)
        val head = items.first(); val rest = items.drop(1)
        // Cap the search: with <=32 indices and k>=1 this stays small in practice
        // because valid fragments are tried first via group ordering.
        return (combinations(rest, k - 1).map { listOf(head) + it } + combinations(rest, k)).take(256)
    }

    private fun product(lists: List<List<Parsed>>): List<List<Parsed>> =
        lists.fold(listOf(emptyList())) { acc, list ->
            acc.flatMap { prefix -> list.map { prefix + it } }.take(64)
        }

    private fun deriveKey(phrase: String, password: String, salt: ByteArray, scryptN: Int): ByteArray {
        require(scryptN in (1 shl 10)..(1 shl 20) && scryptN and (scryptN - 1) == 0) { "Invalid scrypt cost." }
        return SCrypt.generate(Wire.utf8(normalize(phrase) + "\u0000" + password), salt, scryptN, 8, 1, KalynaGcm.KEY_BYTES)
    }

    private fun aad(id: ByteArray, salt: ByteArray, k: Int, n: Int, length: Int, scryptN: Int) =
        sha512(
            "NEXUS/backup-aad/v2", id, salt,
            byteArrayOf(k.toByte(), n.toByte()), Wire.intBytes(length), Wire.intBytes(scryptN)
        )

    private fun aadLegacy(id: ByteArray, salt: ByteArray) = sha512("NEXUS/backup-aad", id, salt)

    private fun sha512(label: String, vararg parts: ByteArray): ByteArray {
        val digest = MessageDigest.getInstance("SHA-512")
        digest.update(Wire.ascii(label))
        parts.forEach(digest::update)
        return digest.digest()
    }
}
