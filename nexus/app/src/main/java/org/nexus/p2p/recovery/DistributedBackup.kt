package org.nexus.p2p.recovery

import java.security.MessageDigest
import org.bouncycastle.crypto.generators.SCrypt
import org.bouncycastle.crypto.params.Ed25519PrivateKeyParameters
import org.bouncycastle.crypto.signers.Ed25519Signer
import org.nexus.p2p.security.CryptoFailure
import org.nexus.p2p.security.Hkdf
import org.nexus.p2p.security.IdentityVerifier
import org.nexus.p2p.security.KalynaGcm
import org.nexus.p2p.security.Wire

/**
 * Fase 7A de la copia distribuida: numeros i formato local NXB3, todabia sin red ni tabla.
 * La foto se cifra entera con Kalyna-512-GCM, el blob se corta en franjas de 384 KiB
 * (rellenando con ceros asta franja entera, asi todas las partes miden lo mismo) i cada
 * franja se parte k=6 de n=12 con [ErasureCoding]: cada parte son 64 KiB de datos.
 * Nadie con una sola parte por franja reconstruye na, i ni juntando 6 indices se lee
 * nada sin la clave, k sale de la frase + contraseña.
 *
 * El numero de usuario sale de la clave publica Ed25519 de identidad, no del id
 * aleatorio, por k ese id no esta atado a ninguna clave i cualkiera podria anunciar
 * el de otro. El numero de copia sale de una clave Ed25519 propia de la copia,
 * derivada de frase + contraseña: la contraseña sola no vale por k la tabla va a ser
 * publica i seria adivinable por diccionario, hacen falta los 120 bits de la frase.
 * Esa clave de copia no se puede enlazar con la identidad del dueño.
 *
 * Cada copia nueva con la misma frase i contraseña lleva una epoca mayor firmada:
 * las partes de epocas viejas no se mezclan ni sirven de repuesto si ay una epoca
 * mas nueva entre las partes k te dan. El manifiesto firmado lleva el hash de cada
 * parte, i cada parte lleva su cabecera firmada por la clave de la copia, asi el
 * guardian de las fases siguientes puede comprobar k la parte es autentica sin
 * poder leerla. NXB2 no se toca: esto convive con el.
 */
object DistributedBackup {
    const val K = 6
    const val N = 12
    const val STRIPE_BYTES = 384 * 1024
    const val PART_BYTES = STRIPE_BYTES / K
    const val NUMBER_BYTES = 16
    const val DEFAULT_SCRYPT_N = 1 shl 15

    private const val MAX_SNAPSHOT_BYTES = 16 * 1024 * 1024
    private const val MAX_STRIPES = 64
    private const val HASH_BYTES = 64
    private const val MANIFEST_HASH_BYTES = 32
    private const val ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"

    /** Numero de usuario: 128 bits sacados de la clave publica, verificable por firma. */
    fun userNumber(signingPublicKey: ByteArray): ByteArray {
        require(signingPublicKey.size == 32) { "Invalid Ed25519 public key." }
        return sha512("NEXUS/user-number/v1", signingPublicKey).copyOf(NUMBER_BYTES)
    }

    /** Un numero enseñado como 8 grupos de 4 caracteres hex, para leerlo sin liarse. */
    fun formatNumber(number: ByteArray): String {
        require(number.size == NUMBER_BYTES) { "Invalid number." }
        return Wire.hex(number).chunked(4).joinToString(" ")
    }

    /**
     * Las claves de una copia, todas derivadas de la misma maestra scrypt(frase +
     * contraseña). La maestra se borra nada mas derivar; esto guarda solo lo k
     * hace falta i se puede borrar con [wipe] cuando se acabe.
     */
    class CopyKeys internal constructor(
        val copyNumber: ByteArray,
        val ownerPublicKey: ByteArray,
        internal val encryptionKey: ByteArray,
        internal val requestKey: ByteArray,
        private val signingKey: Ed25519PrivateKeyParameters
    ) {
        /** Firma como dueño de la copia: manifiestos, colocaciones i peticiones. */
        fun sign(message: ByteArray): ByteArray {
            val signer = Ed25519Signer()
            signer.init(true, signingKey)
            signer.update(message, 0, message.size)
            return signer.generateSignature()
        }

        fun wipe() {
            encryptionKey.fill(0)
            requestKey.fill(0)
        }
    }

    /**
     * Deriva numero i claves de la copia. El salt es fijo i publico a proposito:
     * el numero tiene k poder calcularse antes de tener ningun fragmento, por k
     * es la clave de busqueda en la tabla. El coste lo pone scrypt.
     */
    fun deriveCopyKeys(phrase: String, password: String, scryptN: Int = DEFAULT_SCRYPT_N): CopyKeys {
        require(scryptN in (1 shl 10)..(1 shl 20) && scryptN and (scryptN - 1) == 0) { "Invalid scrypt cost." }
        val salt = sha512("NEXUS/backup-master-salt/v1").copyOf(32)
        val master = SCrypt.generate(
            Wire.utf8(normalize(phrase) + "\u0000" + password), salt, scryptN, 8, 1, 64
        )
        try {
            val encryptionKey = Hkdf.sha512(master, ByteArray(0), Wire.ascii("NEXUS/nxb3/encryption"), KalynaGcm.KEY_BYTES)
            val seed = Hkdf.sha512(master, ByteArray(0), Wire.ascii("NEXUS/nxb3/owner-signing"), 32)
            val requestKey = Hkdf.sha512(master, ByteArray(0), Wire.ascii("NEXUS/nxb3/request-auth"), 32)
            val signingKey = Ed25519PrivateKeyParameters(seed, 0)
            seed.fill(0)
            val ownerPublicKey = signingKey.generatePublicKey().encoded
            val copyNumber = sha512("NEXUS/copy-number/v1", ownerPublicKey).copyOf(NUMBER_BYTES)
            return CopyKeys(copyNumber, ownerPublicKey, encryptionKey, requestKey, signingKey)
        } finally {
            master.fill(0)
        }
    }

    /** Una copia NXB3 recien creada en local: manifiesto firmado i todas sus partes. */
    class Created(
        val copyNumber: ByteArray,
        val epoch: Long,
        val manifest: ByteArray,
        val parts: List<ByteArray>
    )

    /** Lo k se puede saber de una parte sin tener la clave: cabecera ya verificada. */
    class PartInfo(
        val copyNumber: ByteArray,
        val ownerPublicKey: ByteArray,
        val epoch: Long,
        val stripe: Int,
        val index: Int,
        val stripeCount: Int,
        val blobLength: Int,
        val manifestHash: ByteArray,
        val partHash: ByteArray
    )

    /** Lo k dice un manifiesto ya verificado, con el hash corto de cada parte. */
    class ManifestInfo(
        val copyNumber: ByteArray,
        val ownerPublicKey: ByteArray,
        val epoch: Long,
        val stripeCount: Int,
        val blobLength: Int,
        val partHashes: List<ByteArray>
    )

    /**
     * Crea las partes NXB3 de una foto. La epoca la pone quien llama i tiene k
     * crecer en cada copia nueva con la misma frase i contraseña.
     */
    fun create(
        snapshot: ByteArray,
        phrase: String,
        password: String,
        epoch: Long,
        scryptN: Int = DEFAULT_SCRYPT_N
    ): Created {
        require(snapshot.size <= MAX_SNAPSHOT_BYTES) { "Snapshot too large to back up." }
        require(epoch >= 0) { "Invalid epoch." }
        val keys = deriveCopyKeys(phrase, password, scryptN)
        try {
            // Mismo calculo de tamaño k en NXB2: encuadre a bloques de 64 + nonce + tag.
            val framedSize = ((snapshot.size + 4 + 63) / 64) * 64
            val blobLength = KalynaGcm.NONCE_BYTES + framedSize + KalynaGcm.TAG_BITS / 8
            val packet = KalynaGcm.encrypt(keys.encryptionKey, aad(keys.copyNumber, epoch, blobLength), snapshot)
            val blob = packet.nonce + packet.ciphertextAndTag
            check(blob.size == blobLength) { "Unexpected backup blob size." }

            // Relleno a franjas enteras: asi cada parte mide 64 KiB justos i el
            // tamaño de la foto solo se ve redondeado a franjas, no al byte.
            val stripeCount = (blobLength + STRIPE_BYTES - 1) / STRIPE_BYTES
            require(stripeCount in 1..MAX_STRIPES) { "Snapshot too large to back up." }
            val padded = blob.copyOf(stripeCount * STRIPE_BYTES)
            val partData = ArrayList<List<ByteArray>>(stripeCount)
            for (stripe in 0 until stripeCount) {
                val chunk = padded.copyOfRange(stripe * STRIPE_BYTES, (stripe + 1) * STRIPE_BYTES)
                partData += ErasureCoding.encode(chunk, K, N)
            }

            // Manifiesto firmado con el hash corto (32 bytes) de cada parte en
            // orden franja/indice; la cabecera de cada parte lleva su hash entero.
            val hashes = partData.flatMap { shares -> shares.map { sha512(it).copyOf(MANIFEST_HASH_BYTES) } }
            val manifestBody = listOf(
                Wire.ascii("NXB3M"), keys.copyNumber, keys.ownerPublicKey,
                Wire.longBytes(epoch), byteArrayOf(K.toByte(), N.toByte()),
                Wire.intBytes(stripeCount), Wire.intBytes(blobLength),
                hashes.fold(ByteArray(0)) { acc, hash -> acc + hash }
            )
            val manifest = Wire.concat(manifestBody + keys.sign(Wire.concat(manifestBody)))
            val manifestHash = sha512(manifest)

            val parts = ArrayList<ByteArray>(stripeCount * N)
            for (stripe in 0 until stripeCount) {
                for (index in 0 until N) {
                    val data = partData[stripe][index]
                    check(data.size == PART_BYTES) { "Unexpected part size." }
                    val header = listOf(
                        Wire.ascii("NXB3"), keys.copyNumber, keys.ownerPublicKey,
                        Wire.longBytes(epoch), byteArrayOf(K.toByte(), N.toByte(), index.toByte()),
                        Wire.intBytes(stripe), Wire.intBytes(stripeCount), Wire.intBytes(blobLength),
                        manifestHash, sha512(data), data
                    )
                    parts += Wire.concat(header + keys.sign(Wire.concat(header)))
                }
            }
            return Created(keys.copyNumber.copyOf(), epoch, manifest, parts)
        } finally {
            keys.wipe()
        }
    }

    /**
     * Verifica una parte suelta sin clave ninguna: formato estricto, numero de
     * copia sacado de la clave k trae, hash de los datos i firma del dueño.
     * Si algo no cuadra devuelve null, como el parse de NXB2 con lo envenenado.
     */
    fun parsePart(raw: ByteArray): PartInfo? {
        val parsed = parse(raw) ?: return null
        return PartInfo(
            parsed.copyNumber, parsed.ownerPublicKey, parsed.epoch, parsed.stripe,
            parsed.index, parsed.stripeCount, parsed.blobLength, parsed.manifestHash, parsed.partHash
        )
    }

    /** Verifica un manifiesto suelto: firma del dueño i numero sacado de su clave. */
    fun parseManifest(raw: ByteArray): ManifestInfo? = try {
        val f = Wire.split(raw, maxFields = 9, maxFieldBytes = MAX_STRIPES * N * MANIFEST_HASH_BYTES)
        if (f.size != 9 || Wire.string(f[0]) != "NXB3M" || f[1].size != NUMBER_BYTES ||
            f[2].size != 32 || f[3].size != 8 || f[4].size != 2 || f[5].size != 4 ||
            f[6].size != 4 || f[8].size != 64
        ) {
            null
        } else {
            val epoch = Wire.toLong(f[3])
            val stripeCount = Wire.toInt(f[5])
            val blobLength = Wire.toInt(f[6])
            val valid = f[4][0].toInt() == K && f[4][1].toInt() == N && epoch >= 0 &&
                stripeCount in 1..MAX_STRIPES &&
                blobLength in 1..(MAX_SNAPSHOT_BYTES + KalynaGcm.NONCE_BYTES + 128) &&
                stripeCount == (blobLength + STRIPE_BYTES - 1) / STRIPE_BYTES &&
                f[7].size == stripeCount * N * MANIFEST_HASH_BYTES &&
                sha512("NEXUS/copy-number/v1", f[2]).copyOf(NUMBER_BYTES).contentEquals(f[1]) &&
                IdentityVerifier.verify(f[2], Wire.concat(f.subList(0, 8)), f[8])
            if (!valid) null else ManifestInfo(
                f[1], f[2], epoch, stripeCount, blobLength,
                (0 until stripeCount * N).map {
                    f[7].copyOfRange(it * MANIFEST_HASH_BYTES, (it + 1) * MANIFEST_HASH_BYTES)
                }
            )
        }
    } catch (_: Exception) {
        null
    }

    /**
     * Reconstruye la foto desde partes sueltas. Solo cuentan las de esta copia
     * (numero i clave derivados de frase + contraseña) i de la epoca mas nueva
     * k aparezca: una epoca vieja no sirve de repuesto. Si se pasa manifiesto,
     * ademas la epoca i el hash de cada parte tienen k cuadrar con el.
     */
    fun recover(
        parts: List<ByteArray>,
        phrase: String,
        password: String,
        manifest: ByteArray? = null,
        scryptN: Int = DEFAULT_SCRYPT_N
    ): ByteArray {
        val keys = deriveCopyKeys(phrase, password, scryptN)
        try {
            val expectedManifest = manifest?.let {
                parseManifest(it)?.takeIf { info ->
                    info.copyNumber.contentEquals(keys.copyNumber) &&
                        info.ownerPublicKey.contentEquals(keys.ownerPublicKey)
                } ?: throw CryptoFailure("Backup manifest does not match this phrase/password.")
            }
            val manifestHash = manifest?.let { sha512(it) }
            val mine = parts.mapNotNull { parse(it) }.filter {
                it.copyNumber.contentEquals(keys.copyNumber) &&
                    it.ownerPublicKey.contentEquals(keys.ownerPublicKey)
            }
            if (mine.isEmpty()) throw CryptoFailure("No NXB3 parts for this copy.")
            // La epoca manda: si ay partes de una epoca mas nueva, las viejas
            // quedan invalidadas aunque la nueva todabia no este completa.
            val epoch = expectedManifest?.epoch ?: mine.maxOf { it.epoch }
            val current = mine.filter { it.epoch == epoch }
            if (current.isEmpty()) throw CryptoFailure("No NXB3 parts for the current epoch.")
            val stripeCount = expectedManifest?.stripeCount ?: current.first().stripeCount
            val blobLength = expectedManifest?.blobLength ?: current.first().blobLength
            val usable = current.filter {
                it.stripeCount == stripeCount && it.blobLength == blobLength &&
                    (manifestHash == null || it.manifestHash.contentEquals(manifestHash)) &&
                    (expectedManifest == null || it.partHash.copyOf(MANIFEST_HASH_BYTES)
                        .contentEquals(expectedManifest.partHashes[it.stripe * N + it.index]))
            }
            val byStripe = usable.groupBy { it.stripe }
            val padded = ByteArray(stripeCount * STRIPE_BYTES)
            for (stripe in 0 until stripeCount) {
                val byIndex = byStripe[stripe].orEmpty().groupBy { it.index }
                if (byIndex.size < K) {
                    throw CryptoFailure("Not enough NXB3 parts: stripe $stripe has ${byIndex.size} of $K needed indices.")
                }
                val chosen = byIndex.entries.sortedBy { it.key }.take(K)
                    .associate { (index, variants) -> index to variants.first().data }
                val chunk = ErasureCoding.decode(chosen, K, STRIPE_BYTES)
                chunk.copyInto(padded, stripe * STRIPE_BYTES)
            }
            val blob = padded.copyOf(blobLength)
            if (blob.size < KalynaGcm.NONCE_BYTES + 128) throw CryptoFailure("NXB3 blob too short.")
            return KalynaGcm.decrypt(
                keys.encryptionKey,
                aad(keys.copyNumber, epoch, blobLength),
                KalynaGcm.Packet(
                    blob.copyOfRange(0, KalynaGcm.NONCE_BYTES),
                    blob.copyOfRange(KalynaGcm.NONCE_BYTES, blob.size)
                )
            )
        } finally {
            keys.wipe()
        }
    }

    private class Parsed(
        val copyNumber: ByteArray, val ownerPublicKey: ByteArray, val epoch: Long,
        val stripe: Int, val index: Int, val stripeCount: Int, val blobLength: Int,
        val manifestHash: ByteArray, val partHash: ByteArray, val data: ByteArray
    )

    private fun parse(raw: ByteArray): Parsed? = try {
        val f = Wire.split(raw, maxFields = 12, maxFieldBytes = PART_BYTES)
        if (f.size != 12 || Wire.string(f[0]) != "NXB3" || f[1].size != NUMBER_BYTES ||
            f[2].size != 32 || f[3].size != 8 || f[4].size != 3 || f[5].size != 4 ||
            f[6].size != 4 || f[7].size != 4 || f[8].size != HASH_BYTES ||
            f[9].size != HASH_BYTES || f[10].size != PART_BYTES || f[11].size != 64
        ) {
            null
        } else {
            val epoch = Wire.toLong(f[3])
            val index = f[4][2].toInt() and 0xff
            val stripe = Wire.toInt(f[5])
            val stripeCount = Wire.toInt(f[6])
            val blobLength = Wire.toInt(f[7])
            val valid = f[4][0].toInt() == K && f[4][1].toInt() == N && epoch >= 0 &&
                index < N && stripeCount in 1..MAX_STRIPES && stripe in 0 until stripeCount &&
                blobLength in 1..(MAX_SNAPSHOT_BYTES + KalynaGcm.NONCE_BYTES + 128) &&
                stripeCount == (blobLength + STRIPE_BYTES - 1) / STRIPE_BYTES &&
                sha512("NEXUS/copy-number/v1", f[2]).copyOf(NUMBER_BYTES).contentEquals(f[1]) &&
                sha512(f[10]).contentEquals(f[9]) &&
                IdentityVerifier.verify(f[2], Wire.concat(f.subList(0, 11)), f[11])
            if (!valid) null else Parsed(f[1], f[2], epoch, stripe, index, stripeCount, blobLength, f[8], f[9], f[10])
        }
    } catch (_: Exception) {
        null
    }

    private fun normalize(phrase: String) = phrase.uppercase().filter { it in ALPHABET }

    // El AAD ata numero, epoca, parametros i longitud: una parte de otra epoca
    // o de otra copia no puede colarse en el descifrado ni de casualidad.
    private fun aad(copyNumber: ByteArray, epoch: Long, blobLength: Int) =
        sha512(
            "NEXUS/nxb3/aad", copyNumber, Wire.longBytes(epoch),
            byteArrayOf(K.toByte(), N.toByte()), Wire.intBytes(blobLength)
        )

    private fun sha512(label: String, vararg parts: ByteArray): ByteArray {
        val digest = MessageDigest.getInstance("SHA-512")
        digest.update(Wire.ascii(label))
        parts.forEach(digest::update)
        return digest.digest()
    }

    private fun sha512(data: ByteArray): ByteArray =
        MessageDigest.getInstance("SHA-512").digest(data)
}
