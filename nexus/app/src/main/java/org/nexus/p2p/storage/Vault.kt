package org.nexus.p2p.storage

import java.io.File
import java.io.FileOutputStream
import java.nio.file.AtomicMoveNotSupportedException
import java.nio.file.Files
import java.nio.file.StandardCopyOption
import java.security.MessageDigest
import org.nexus.p2p.security.CryptoFailure
import org.nexus.p2p.security.Hkdf
import org.nexus.p2p.security.KalynaGcm
import org.nexus.p2p.security.Wire

/** Supplies the 64-byte master key. On Android it is wrapped by the Keystore (see AndroidKeystoreMasterKey). */
interface MasterKeySource {
    fun load(): ByteArray
}

/**
 * Encrypted local state: one name -> bytes map, stored as a single Kalyna-512/512-GCM file,
 * rewritten atomically on every change. [file] == null keeps everything in memory (tests).
 * Note: an attacker who can replace the file with an older copy is not detected (no rollback counter yet).
 */
class Vault(private val file: File?, masterKey: ByteArray) {
    private val key = Hkdf.sha512(masterKey, ByteArray(0), Wire.ascii("NEXUS/v1/vault"), KalynaGcm.KEY_BYTES)
    private val aad = MessageDigest.getInstance("SHA-512").digest(Wire.ascii("NEXUS/v1/vault-aad"))
    private val data = LinkedHashMap<String, ByteArray>()
    private var batchDepth = 0
    private var dirty = false

    init {
        if (file != null && file.exists()) {
            val raw = file.readBytes()
            if (raw.size < KalynaGcm.NONCE_BYTES + 128) throw CryptoFailure("Vault file is corrupt.")
            val packet = KalynaGcm.Packet(
                raw.copyOfRange(0, KalynaGcm.NONCE_BYTES),
                raw.copyOfRange(KalynaGcm.NONCE_BYTES, raw.size)
            )
            load(KalynaGcm.decrypt(key, aad, packet))
        }
    }

    @Synchronized fun get(name: String): ByteArray? = data[name]?.copyOf()

    /**
     * Groups several puts/deletes into one commit: without this, every partial
     * save (session, chat, outbox...) re-encrypts and rewrites the whole file,
     * which a chatty peer can turn into battery/storage wear. Nested batches
     * commit once, at the outermost exit; a failure still commits what was
     * already applied in memory, matching the previous per-put behaviour.
     */
    @Synchronized fun <T> batch(block: () -> T): T {
        batchDepth++
        try {
            return block()
        } finally {
            batchDepth--
            if (batchDepth == 0 && dirty) commit()
        }
    }

    @Synchronized fun put(name: String, value: ByteArray) {
        data[name] = value.copyOf()
        commit()
    }

    @Synchronized fun putAll(values: Map<String, ByteArray>) {
        for ((name, value) in values) data[name] = value.copyOf()
        commit()
    }

    @Synchronized fun delete(name: String) {
        if (data.remove(name) != null) commit()
    }

    @Synchronized fun names(prefix: String = ""): List<String> = data.keys.filter { it.startsWith(prefix) }

    /** Plain serialisation of selected entries (for backups). The caller must encrypt it. */
    @Synchronized fun snapshot(excludePrefixes: List<String> = emptyList()): ByteArray =
        serialize(data.filterKeys { name -> excludePrefixes.none { name.startsWith(it) } })

    /** Monotonic commit counter stored inside the authenticated content. */
    @Synchronized fun generation(): Long = data[GEN_KEY]?.let { runCatching { Wire.toLong(it) }.getOrNull() } ?: 0L

    /**
     * Replaces the whole content with [snapshot] (never merges): entries not
     * in the snapshot disappear, and [dropPrefixes] entries are removed even
     * if present. The snapshot is fully parsed before anything changes, so a
     * corrupt snapshot leaves the vault untouched. One commit at the end.
     */
    @Synchronized fun replaceAll(snapshot: ByteArray, dropPrefixes: List<String> = emptyList()) {
        val fields = Wire.split(snapshot)
        if (fields.size % 2 != 0) throw CryptoFailure("Vault content is corrupt.")
        val fresh = LinkedHashMap<String, ByteArray>()
        for (i in fields.indices step 2) {
            val name = Wire.string(fields[i])
            if (dropPrefixes.none { name.startsWith(it) }) fresh[name] = fields[i + 1]
        }
        val gen = maxOf(generation(), fresh[GEN_KEY]?.let { runCatching { Wire.toLong(it) }.getOrNull() } ?: 0L)
        data.clear(); data.putAll(fresh)
        data[GEN_KEY] = Wire.longBytes(gen + 1)
        commit()
    }

    /** Backwards-compatible alias: restore now replaces instead of merging. */
    @Synchronized fun restore(snapshot: ByteArray) = replaceAll(snapshot)

    private fun serialize(map: Map<String, ByteArray>): ByteArray =
        Wire.concat(map.flatMap { listOf(Wire.utf8(it.key), it.value) })

    private fun load(plain: ByteArray) {
        val fields = Wire.split(plain)
        if (fields.size % 2 != 0) throw CryptoFailure("Vault content is corrupt.")
        for (i in fields.indices step 2) data[Wire.string(fields[i])] = fields[i + 1]
    }

    private fun commit() {
        if (batchDepth > 0) { dirty = true; return }
        dirty = false
        if (file == null) return
        data[GEN_KEY] = Wire.longBytes(generation() + 1)
        val packet = KalynaGcm.encrypt(key, aad, serialize(data))
        val temp = File(file.parentFile, file.name + ".tmp")
        FileOutputStream(temp).use { out ->
            out.write(packet.nonce + packet.ciphertextAndTag)
            out.flush(); out.fd.sync()
        }
        if (android.os.Build.VERSION.SDK_INT >= 26) {
            try {
                Files.move(
                    temp.toPath(),
                    file.toPath(),
                    StandardCopyOption.REPLACE_EXISTING,
                    StandardCopyOption.ATOMIC_MOVE
                )
            } catch (e: AtomicMoveNotSupportedException) {
                try {
                    Files.move(temp.toPath(), file.toPath(), StandardCopyOption.REPLACE_EXISTING)
                } catch (e2: Exception) {
                    temp.delete()
                    throw CryptoFailure("Could not write the vault.")
                }
            } catch (e: Exception) {
                temp.delete()
                throw CryptoFailure("Could not write the vault.")
            }
        } else {
            if (file.exists()) file.delete()
            if (!temp.renameTo(file)) {
                temp.delete()
                throw CryptoFailure("Could not write the vault.")
            }
        }
        file.parentFile?.let { parent ->
            runCatching { java.io.RandomAccessFile(parent, "r").use { it.fd.sync() } }
        }
    }
}

private const val GEN_KEY = "vaultGen"
