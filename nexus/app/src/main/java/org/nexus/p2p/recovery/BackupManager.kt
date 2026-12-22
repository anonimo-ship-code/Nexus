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
 * Copias cifradas y fragmentadas. La foto se cifra en local con una clave derivada (scrypt) de la
 * frase de recuperacion + contraseña, se parte k-de-n, y cada fragmento se guarda con su propio tag en un
 * relay voluntario distinto. Para recuperar hacen falta la frase, la contraseña i al menos k fragmentos alcanzables.
 *
 * Fase 3 ("NXB2"): los metadatos del fragmento (k, n, indice, longitud total, salt, coste scrypt) van atados
 * en los datos asociados del AEAD, collect() junta cada fragmento candidato de cada relay
 * (no solo el primero que se puede parsear por indice), y recover() prueba grupos de metadatos y combinaciones de
 * partes para que un fragmento envenenado o de otro no pueda bloquear la recuperacion. Los fragmentos viejos "NXB1"
 * todabia se pueden recuperar.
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

    /** 120 bits aleatorios en 6 grupos de 4 caracteres. Enseñarla una vez; perderla es perder la copia. */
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
            // KalynaGcm encuadra el texto plano (longitud de 4 bytes + relleno asta bloques de
            // 64 bytes) y añade un nonce de 64 bytes y un tag de 64 bytes, asi que el blob
            // es mas grande que snapshot.size + 128. La longitud del AAD tiene que ser el
            // tamaño exacto del blob que recover() vuelve a leer del fragmento.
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
        // Agrupar por metadatos completos: fragmentos de copias/parametros distintos nunca se mezclan.
        val groups = parsed.groupBy { listOf(it.version, it.k, it.n, it.length, it.scryptN, Wire.hex(it.salt)) }
            .values.sortedByDescending { g -> g.map { it.index }.distinct().size }
        for (group in groups) {
            val first = group.first()
            val byIndex = group.groupBy { it.index }
            if (byIndex.size < first.k) continue
            // Probar combinaciones: una parte envenenada de un indice no deve bloquear la
            // recuperacion cuando otros indices (u otra copia) son validos.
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
                        // Combinacion mala / parte envenenada: seguir probando.
                    } finally {
                        key.fill(0)
                    }
                }
            }
        }
        throw CryptoFailure("Backup could not be recovered: not enough valid fragments, or wrong phrase/password.")
    }

    /** El fragmento i va al relay i mod relays.size. Devuelve cuantos se an aceptado. */
    fun distribute(shares: List<ByteArray>, phrase: String, relays: List<Address>): Int {
        if (relays.isEmpty()) return 0
        val id = backupId(phrase)
        return shares.withIndex().count { (i, share) ->
            RelayClient.put(relays[i % relays.size], shareTag(id, i), TTL_SECONDS, share, 10_000)
        }
    }

    /**
     * Junta cada fragmento candidato de cada relay. Al contrario que el barrido viejo de
     * el-primero-que-se-parsea-gana, se guardan todos los blobs de cada tag (filtrados
     * a este backupId y al indice que toca) para que recover() pueda saltarse los
     * envenenados. Deja de barrer indices mas alla del n mas grande que se a visto.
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
        // Poner tope a la busqueda: con <=32 indices y k>=1 esto se queda pequeño en la practica
        // porque los fragmentos validos se prueban primero por el orden de los grupos.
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
