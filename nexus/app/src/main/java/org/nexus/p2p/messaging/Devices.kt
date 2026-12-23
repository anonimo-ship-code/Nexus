package org.nexus.p2p.messaging

import java.security.MessageDigest
import java.security.SecureRandom
import java.util.Base64
import org.bouncycastle.crypto.params.X25519PrivateKeyParameters
import org.bouncycastle.crypto.params.X25519PublicKeyParameters
import org.nexus.p2p.security.CryptoFailure
import org.nexus.p2p.security.Hkdf
import org.nexus.p2p.security.IdentityVerifier
import org.nexus.p2p.security.KalynaGcm
import org.nexus.p2p.security.MlKem1024
import org.nexus.p2p.security.Wire
import org.nexus.p2p.session.LocalPrekeys
import org.nexus.p2p.session.PrekeyBundle

/**
 * Fase D2: dispositivos vinculados tipo WhatsApp, sin copiar la clave
 * primaria a ningun ordenador.
 *
 * La cuenta es la identidad del movil primario. Cada ordenador tiene su
 * propia identidad de dispositivo i sus preclaves; el primario le firma un
 * [DeviceCertificate] despues de k el usuario confirma el emparejamiento
 * en el movil. Sin certificado, un ordenador es solo una clave suelta.
 *
 * La tarjeta v3 (nexus3:/NEXUS3:) lista los dispositivos de la cuenta,
 * firmada entera por la primaria. Las v2 se siguen leyendo como cuenta de
 * un solo dispositivo i se siguen publicando para clientes viejos: en D2
 * desde D3 el envio hace fan-out por dispositivo con sesiones por par de
 * aparatos; la v2 sigue siendo la vista de un solo dispositivo.
 */
class DeviceCertificate(
    val accountKey: ByteArray,
    val deviceKey: ByteArray,
    val deviceId: ByteArray,
    val name: String,
    val platform: String,
    val bundleHash: ByteArray,
    val issuedAtMillis: Long,
    val expiresAtMillis: Long,
    val capabilities: Int,
    val revocationEpoch: Long,
    val signature: ByteArray
) {
    val isPrimary: Boolean get() = accountKey.contentEquals(deviceKey)

    fun isValidAt(nowMillis: Long): Boolean =
        expiresAtMillis > nowMillis && issuedAtMillis <= nowMillis + MAX_FUTURE_MILLIS &&
            IdentityVerifier.verify(accountKey, signedBytes(), signature)

    fun signedBytes(): ByteArray = signedBytes(
        accountKey, deviceKey, deviceId, name, platform, bundleHash,
        issuedAtMillis, expiresAtMillis, capabilities, revocationEpoch
    )

    fun toBytes(): ByteArray = Wire.concat(
        accountKey, deviceKey, deviceId, Wire.utf8(name), Wire.utf8(platform), bundleHash,
        Wire.longBytes(issuedAtMillis), Wire.longBytes(expiresAtMillis),
        Wire.intBytes(capabilities), Wire.longBytes(revocationEpoch), signature
    )

    companion object {
        const val MAX_LIFETIME_MILLIS = 90L * 24 * 3600 * 1000
        const val MAX_FUTURE_MILLIS = 5L * 60 * 1000
        const val CAP_MESSAGE = 1

        fun bundleHash(bundle: PrekeyBundle): ByteArray = MessageDigest.getInstance("SHA-512")
            .digest(Wire.concat(Wire.ascii("NEXUS/v3/device-bundle"), bundle.toBytes())).copyOf(32)

        fun issue(
            accountKey: ByteArray, deviceKey: ByteArray, deviceId: ByteArray,
            name: String, platform: String, bundle: PrekeyBundle,
            issuedAtMillis: Long, revocationEpoch: Long,
            sign: (ByteArray) -> ByteArray
        ): DeviceCertificate {
            val cleanName = name.take(64).ifBlank { "Dispositivo" }
            val cleanPlatform = platform.take(32)
            val expiresAt = issuedAtMillis + MAX_LIFETIME_MILLIS
            val hash = bundleHash(bundle)
            val signature = sign(
                signedBytes(
                    accountKey, deviceKey, deviceId, cleanName, cleanPlatform, hash,
                    issuedAtMillis, expiresAt, CAP_MESSAGE, revocationEpoch
                )
            )
            return DeviceCertificate(
                accountKey, deviceKey, deviceId, cleanName, cleanPlatform, hash,
                issuedAtMillis, expiresAt, CAP_MESSAGE, revocationEpoch, signature
            )
        }

        internal fun signedBytes(
            accountKey: ByteArray, deviceKey: ByteArray, deviceId: ByteArray,
            name: String, platform: String, bundleHash: ByteArray,
            issuedAtMillis: Long, expiresAtMillis: Long, capabilities: Int, revocationEpoch: Long
        ): ByteArray = Wire.concat(
            Wire.ascii("NEXUS/v3/device"), accountKey, deviceKey, deviceId,
            Wire.utf8(name), Wire.utf8(platform), bundleHash,
            Wire.longBytes(issuedAtMillis), Wire.longBytes(expiresAtMillis),
            Wire.intBytes(capabilities), Wire.longBytes(revocationEpoch)
        )

        fun fromBytes(data: ByteArray): DeviceCertificate {
            val f = Wire.split(data, maxFields = 11, maxFieldBytes = 256)
            if (f.size != 11 || f[0].size != 32 || f[1].size != 32 || f[2].size != 16 ||
                f[5].size != 32 || f[6].size != 8 || f[7].size != 8 || f[8].size != 4 ||
                f[9].size != 8 || f[10].size != 64
            ) throw CryptoFailure("Malformed device certificate.")
            val cert = DeviceCertificate(
                f[0], f[1], f[2], Wire.string(f[3]).take(64), Wire.string(f[4]).take(32), f[5],
                Wire.toLong(f[6]), Wire.toLong(f[7]), Wire.toInt(f[8]), Wire.toLong(f[9]), f[10]
            )
            if (cert.expiresAtMillis <= cert.issuedAtMillis ||
                cert.expiresAtMillis - cert.issuedAtMillis > MAX_LIFETIME_MILLIS ||
                cert.revocationEpoch < 0
            ) throw CryptoFailure("Malformed device certificate dates.")
            if (!IdentityVerifier.verify(cert.accountKey, cert.signedBytes(), cert.signature)) {
                throw CryptoFailure("Device certificate signature is invalid.")
            }
            return cert
        }
    }
}

/** Un dispositivo dentro de la tarjeta v3. El primario leido de una v2 no lleva certificado. */
class LinkedDevice(
    val certificate: DeviceCertificate?,
    val bundle: PrekeyBundle,
    val addresses: List<String>
) {
    val deviceKey: ByteArray get() = bundle.identityKey
    val name: String get() = certificate?.name ?: "Móvil principal"
    val isPrimary: Boolean get() = certificate?.isPrimary ?: true

    fun toBytes(): ByteArray = Wire.concat(
        certificate?.toBytes() ?: ByteArray(0), bundle.toBytes(),
        Wire.concat(addresses.map(Wire::utf8))
    )

    companion object {
        fun fromBytes(data: ByteArray): LinkedDevice {
            val f = Wire.split(data, maxFields = 3, maxFieldBytes = 8192)
            if (f.size != 3) throw CryptoFailure("Malformed linked device.")
            val bundle = PrekeyBundle.fromBytes(f[1])
            val addresses = Wire.split(f[2], maxFields = ContactCard.MAX_ADDRESSES,
                maxFieldBytes = ContactCard.MAX_ADDRESS_LENGTH).map(Wire::string)
            if (addresses.any { !ContactCard.isValidAddress(it) }) {
                throw CryptoFailure("Linked device addresses are invalid.")
            }
            if (!bundle.isAuthentic()) throw CryptoFailure("Linked device bundle is invalid.")
            val cert = if (f[0].isEmpty()) null else DeviceCertificate.fromBytes(f[0])
            if (cert != null) {
                if (!cert.deviceKey.contentEquals(bundle.identityKey) ||
                    !cert.bundleHash.contentEquals(DeviceCertificate.bundleHash(bundle))
                ) throw CryptoFailure("Device certificate does not match its bundle.")
            }
            return LinkedDevice(cert, bundle, addresses)
        }
    }
}

/**
 * Tarjeta de cuenta v3: alias, clave de cuenta, generacion anti-rollback,
 * epoca de revocacion i la lista de dispositivos, todo firmado por la
 * primaria. Un certificado caducado o de una epoca de revocacion vieja
 * invalida la tarjeta entera, no se ignora en silencio.
 */
class AccountCard(
    val alias: String,
    val accountKey: ByteArray,
    val issuedAtMillis: Long,
    val expiresAtMillis: Long,
    val generation: Long,
    val revocationEpoch: Long,
    val devices: List<LinkedDevice>,
    val signature: ByteArray
) {
    val contactId: String get() = ContactCard.idOf(accountKey)
    val primary: LinkedDevice get() = devices.first { it.deviceKey.contentEquals(accountKey) }
    val privateAddresses: List<String>
        get() = devices.flatMap { it.addresses }.filter { ContactCard.isPrivateAddress(it) }

    /**
     * Vista v2 del primario para el motor actual (D2 todabia no hace
     * fan-out). No es una tarjeta repartible: su firma v2 no existe, la
     * autenticacion viene de esta tarjeta v3 verificada.
     */
    fun primaryContactCard(): ContactCard = ContactCard(
        alias, primary.bundle, primary.addresses, version = 2,
        issuedAtMillis = issuedAtMillis, expiresAtMillis = expiresAtMillis,
        generation = generation, signature = ByteArray(0)
    )

    fun toBytes(): ByteArray = Wire.concat(
        byteArrayOf(3), Wire.utf8(alias), accountKey,
        Wire.longBytes(issuedAtMillis), Wire.longBytes(expiresAtMillis),
        Wire.longBytes(generation), Wire.longBytes(revocationEpoch),
        Wire.concat(devices.map { it.toBytes() }), signature
    )

    fun toText(): String =
        PREFIX + Base64.getUrlEncoder().withoutPadding().encodeToString(toBytes())

    fun toQrText(): String = QR_PREFIX + Base45.encode(toBytes())

    companion object {
        const val PREFIX = "nexus3:"
        const val QR_PREFIX = "NEXUS3:"
        const val MAX_DEVICES = 5

        fun issue(
            alias: String, accountKey: ByteArray, devices: List<LinkedDevice>,
            issuedAtMillis: Long, expiresAtMillis: Long, generation: Long,
            revocationEpoch: Long, sign: (ByteArray) -> ByteArray
        ): AccountCard {
            require(devices.size in 1..MAX_DEVICES) { "Too many devices." }
            val cleanAlias = alias.take(64)
            val signature = sign(
                signedBytes(cleanAlias, accountKey, issuedAtMillis, expiresAtMillis,
                    generation, revocationEpoch, devices)
            )
            return AccountCard(
                cleanAlias, accountKey, issuedAtMillis, expiresAtMillis,
                generation, revocationEpoch, devices, signature
            )
        }

        /** Una tarjeta v2 es una cuenta de un solo dispositivo: el primario. */
        fun fromContactCard(card: ContactCard): AccountCard = AccountCard(
            card.alias, card.identityKey, card.issuedAtMillis, card.expiresAtMillis,
            card.generation, 0,
            listOf(LinkedDevice(null, card.bundle, card.addresses)), ByteArray(0)
        )

        internal fun signedBytes(
            alias: String, accountKey: ByteArray, issuedAtMillis: Long, expiresAtMillis: Long,
            generation: Long, revocationEpoch: Long, devices: List<LinkedDevice>
        ): ByteArray = Wire.concat(
            Wire.ascii("NEXUS/v3/card"), byteArrayOf(3), Wire.utf8(alias), accountKey,
            Wire.longBytes(issuedAtMillis), Wire.longBytes(expiresAtMillis),
            Wire.longBytes(generation), Wire.longBytes(revocationEpoch),
            Wire.concat(devices.map { it.toBytes() })
        )

        fun isAccountText(text: String): Boolean {
            val t = text.trim()
            return t.startsWith(PREFIX) || t.startsWith(QR_PREFIX)
        }

        fun fromAnyText(text: String, nowMillis: Long): AccountCard {
            val t = text.trim()
            return when {
                t.startsWith(QR_PREFIX) -> fromBytes(Base45.decode(t.removePrefix(QR_PREFIX)), nowMillis)
                t.startsWith(PREFIX) -> fromBytes(
                    Base64.getUrlDecoder().decode(t.filterNot { it.isWhitespace() }.removePrefix(PREFIX)),
                    nowMillis
                )
                else -> throw CryptoFailure("Not a NEXUS account card.")
            }
        }

        fun fromBytes(data: ByteArray, nowMillis: Long): AccountCard =
            fromBytes(data, nowMillis, checkValidity = true)

        /**
         * Con [checkValidity] a false se verifican todas las firmas pero no
         * la vigencia: solo para recargar contactos ya guardados.
         */
        internal fun fromBytes(data: ByteArray, nowMillis: Long, checkValidity: Boolean): AccountCard {
            val f = Wire.split(data, maxFields = 9, maxFieldBytes = 64 * 1024)
            if (f.size != 9 || f[0].size != 1 || f[0][0].toInt() != 3 || f[2].size != 32 ||
                f[3].size != 8 || f[4].size != 8 || f[5].size != 8 || f[6].size != 8 ||
                f[8].size != 64
            ) throw CryptoFailure("Malformed account card.")
            val devices = Wire.split(f[7], maxFields = MAX_DEVICES, maxFieldBytes = 8192)
                .map { LinkedDevice.fromBytes(it) }
            val card = AccountCard(
                Wire.string(f[1]).take(64), f[2], Wire.toLong(f[3]), Wire.toLong(f[4]),
                Wire.toLong(f[5]), Wire.toLong(f[6]), devices, f[8]
            )
            if (card.generation < 1 || card.revocationEpoch < 0 ||
                card.expiresAtMillis <= card.issuedAtMillis ||
                card.expiresAtMillis - card.issuedAtMillis > ContactCard.MAX_LIFETIME_MILLIS ||
                devices.isEmpty() || devices.size > MAX_DEVICES ||
                devices.count { it.deviceKey.contentEquals(card.accountKey) } != 1 ||
                devices.map { Wire.hex(it.deviceKey) }.distinct().size != devices.size
            ) throw CryptoFailure("Malformed account card.")
            for (device in devices) {
                val cert = device.certificate
                    ?: throw CryptoFailure("Account card device without certificate.")
                if (!cert.accountKey.contentEquals(card.accountKey) ||
                    cert.revocationEpoch != card.revocationEpoch ||
                    (checkValidity && !cert.isValidAt(nowMillis))
                ) throw CryptoFailure("Account card device certificate is not valid.")
            }
            val signed = signedBytes(
                card.alias, card.accountKey, card.issuedAtMillis, card.expiresAtMillis,
                card.generation, card.revocationEpoch, devices
            )
            if (!IdentityVerifier.verify(card.accountKey, signed, card.signature)) {
                throw CryptoFailure("Account card signature is invalid.")
            }
            return card
        }
    }
}

/**
 * Solicitud de emparejamiento k enseña el ordenador (QR o texto): su
 * bundle, nombre/plataforma, nonce i caducidad corta, firmada por su
 * propia identidad de dispositivo. El movil la escanea, enseña nombre i
 * huella, i nada se vincula sin k el usuario confirme en el primario.
 */
class PairingRequest(
    val name: String,
    val platform: String,
    val bundle: PrekeyBundle,
    val addresses: List<String>,
    val nonce: ByteArray,
    val issuedAtMillis: Long,
    val expiresAtMillis: Long,
    val signature: ByteArray
) {
    val deviceKey: ByteArray get() = bundle.identityKey
    val fingerprint: String get() = IdentityVerifier.fingerprint(deviceKey)
    val privateAddresses: List<String>
        get() = addresses.filter { ContactCard.isPrivateAddress(it) }

    fun toBytes(): ByteArray = Wire.concat(
        Wire.utf8(name), Wire.utf8(platform), bundle.toBytes(),
        Wire.concat(addresses.map(Wire::utf8)), nonce,
        Wire.longBytes(issuedAtMillis), Wire.longBytes(expiresAtMillis), signature
    )

    fun toText(): String =
        PREFIX + Base64.getUrlEncoder().withoutPadding().encodeToString(toBytes())

    fun toQrText(): String = QR_PREFIX + Base45.encode(toBytes())

    companion object {
        const val PREFIX = "nexuslink1:"
        const val QR_PREFIX = "NEXUSLINK1:"
        const val LIFETIME_MILLIS = 10L * 60 * 1000
        private val random = SecureRandom()

        fun create(
            name: String, platform: String, bundle: PrekeyBundle, addresses: List<String>,
            nowMillis: Long, sign: (ByteArray) -> ByteArray
        ): PairingRequest {
            val cleanName = name.take(64).ifBlank { "Ordenador" }
            val cleanPlatform = platform.take(32)
            val cleanAddresses = addresses.distinct()
                .filter { ContactCard.isValidAddress(it) }.take(ContactCard.MAX_ADDRESSES)
            val nonce = ByteArray(16).also(random::nextBytes)
            val expiresAt = nowMillis + LIFETIME_MILLIS
            val signature = sign(
                signedBytes(cleanName, cleanPlatform, bundle, cleanAddresses, nonce, nowMillis, expiresAt)
            )
            return PairingRequest(
                cleanName, cleanPlatform, bundle, cleanAddresses, nonce, nowMillis, expiresAt, signature
            )
        }

        internal fun signedBytes(
            name: String, platform: String, bundle: PrekeyBundle, addresses: List<String>,
            nonce: ByteArray, issuedAtMillis: Long, expiresAtMillis: Long
        ): ByteArray = Wire.concat(
            Wire.ascii("NEXUS/v3/pair-request"), Wire.utf8(name), Wire.utf8(platform),
            bundle.toBytes(), Wire.concat(addresses.map(Wire::utf8)), nonce,
            Wire.longBytes(issuedAtMillis), Wire.longBytes(expiresAtMillis)
        )

        fun isPairingText(text: String): Boolean {
            val t = text.trim()
            return t.startsWith(PREFIX) || t.startsWith(QR_PREFIX)
        }

        fun fromAnyText(text: String, nowMillis: Long): PairingRequest {
            val t = text.trim()
            val data = when {
                t.startsWith(QR_PREFIX) -> Base45.decode(t.removePrefix(QR_PREFIX))
                t.startsWith(PREFIX) -> Base64.getUrlDecoder()
                    .decode(t.filterNot { it.isWhitespace() }.removePrefix(PREFIX))
                else -> throw CryptoFailure("Not a NEXUS pairing request.")
            }
            return fromBytes(data, nowMillis)
        }

        fun fromBytes(data: ByteArray, nowMillis: Long): PairingRequest {
            val f = Wire.split(data, maxFields = 8, maxFieldBytes = 8192)
            if (f.size != 8 || f[4].size != 16 || f[5].size != 8 || f[6].size != 8 ||
                f[7].size != 64
            ) throw CryptoFailure("Malformed pairing request.")
            val request = PairingRequest(
                Wire.string(f[0]).take(64), Wire.string(f[1]).take(32),
                PrekeyBundle.fromBytes(f[2]),
                Wire.split(f[3], maxFields = ContactCard.MAX_ADDRESSES,
                    maxFieldBytes = ContactCard.MAX_ADDRESS_LENGTH).map(Wire::string),
                f[4], Wire.toLong(f[5]), Wire.toLong(f[6]), f[7]
            )
            if (request.expiresAtMillis <= request.issuedAtMillis ||
                request.expiresAtMillis - request.issuedAtMillis > LIFETIME_MILLIS ||
                request.expiresAtMillis <= nowMillis ||
                request.issuedAtMillis > nowMillis + DeviceCertificate.MAX_FUTURE_MILLIS ||
                request.addresses.any { !ContactCard.isValidAddress(it) } ||
                !request.bundle.isAuthentic() || !request.bundle.isUsableAt(nowMillis)
            ) throw CryptoFailure("Pairing request is expired or invalid.")
            val signed = signedBytes(
                request.name, request.platform, request.bundle, request.addresses,
                request.nonce, request.issuedAtMillis, request.expiresAtMillis
            )
            if (!IdentityVerifier.verify(request.deviceKey, signed, request.signature)) {
                throw CryptoFailure("Pairing request signature is invalid.")
            }
            return request
        }
    }
}

/**
 * Respuesta del primario: el certificado i la tarjeta v3 de la cuenta,
 * sellados para la preclave del ordenador (ML-KEM-1024 + X25519, como la
 * iniciacion de sesion) i atados al nonce de la solicitud. Viaja de
 * vuelta por QR/texto en D2; solo el ordenador k pidio vincularse puede
 * abrirla, i una respuesta reproducida no vale para otra solicitud.
 */
object PairingResponse {
    const val PREFIX = "nexuslink2:"
    const val QR_PREFIX = "NEXUSLINK2:"
    private val random = SecureRandom()

    fun seal(
        request: PairingRequest, certificate: DeviceCertificate, accountCard: AccountCard
    ): String {
        val ephemeral = X25519PrivateKeyParameters(random)
        val ephemeralPublic = ephemeral.generatePublicKey().encoded
        val encapsulation = MlKem1024.encapsulate(request.bundle.kemPublicKey)
        val dh = ByteArray(32)
        try {
            ephemeral.generateSecret(X25519PublicKeyParameters(request.bundle.x25519PublicKey, 0), dh, 0)
            if (dh.all { it == 0.toByte() }) throw CryptoFailure("Pairing response failed.")
            val aad = aad(request.nonce, ephemeralPublic, encapsulation.ciphertext)
            val key = responseKey(encapsulation.sharedSecret, dh, request.nonce)
            val sealed = try {
                KalynaGcm.encrypt(
                    key, aad,
                    Wire.concat(certificate.toBytes(), accountCard.toBytes(), request.nonce)
                )
            } finally {
                key.fill(0)
            }
            val bytes = Wire.concat(
                ephemeralPublic, encapsulation.ciphertext, sealed.nonce, sealed.ciphertextAndTag
            )
            return PREFIX + Base64.getUrlEncoder().withoutPadding().encodeToString(bytes)
        } finally {
            dh.fill(0)
            encapsulation.clear()
        }
    }

    fun toQrText(text: String): String {
        val t = text.trim()
        require(t.startsWith(PREFIX)) { "Not a pairing response." }
        return QR_PREFIX + Base45.encode(
            Base64.getUrlDecoder().decode(t.removePrefix(PREFIX))
        )
    }

    fun isResponseText(text: String): Boolean {
        val t = text.trim()
        return t.startsWith(PREFIX) || t.startsWith(QR_PREFIX)
    }

    /** Abre la respuesta con las preclaves propias. Devuelve certificado i tarjeta v3. */
    fun open(
        text: String, prekeys: LocalPrekeys, expectedNonce: ByteArray, nowMillis: Long
    ): Pair<DeviceCertificate, AccountCard> {
        val t = text.trim()
        val data = when {
            t.startsWith(QR_PREFIX) -> Base45.decode(t.removePrefix(QR_PREFIX))
            t.startsWith(PREFIX) -> Base64.getUrlDecoder()
                .decode(t.filterNot { it.isWhitespace() }.removePrefix(PREFIX))
            else -> throw CryptoFailure("Not a NEXUS pairing response.")
        }
        val f = Wire.split(data, maxFields = 4, maxFieldBytes = 64 * 1024)
        if (f.size != 4 || f[0].size != 32 || f[2].size != KalynaGcm.NONCE_BYTES) {
            throw CryptoFailure("Malformed pairing response.")
        }
        val dh = ByteArray(32)
        val kemSecret = try {
            MlKem1024.decapsulate(prekeys.kemPrivateKey, f[1])
        } catch (error: Exception) {
            throw CryptoFailure("Pairing response cannot be opened.", error)
        }
        try {
            try {
                prekeys.x25519Private.generateSecret(X25519PublicKeyParameters(f[0], 0), dh, 0)
            } catch (error: IllegalStateException) {
                throw CryptoFailure("Pairing response cannot be opened.", error)
            }
            if (dh.all { it == 0.toByte() }) throw CryptoFailure("Pairing response cannot be opened.")
            val key = responseKey(kemSecret, dh, expectedNonce)
            val inner = try {
                KalynaGcm.decrypt(key, aad(expectedNonce, f[0], f[1]), KalynaGcm.Packet(f[2], f[3]))
            } finally {
                key.fill(0)
            }
            val parts = Wire.split(inner, maxFields = 3, maxFieldBytes = 64 * 1024)
            if (parts.size != 3 || !parts[2].contentEquals(expectedNonce)) {
                throw CryptoFailure("Pairing response does not match this request.")
            }
            return DeviceCertificate.fromBytes(parts[0]) to
                AccountCard.fromBytes(parts[1], nowMillis)
        } finally {
            dh.fill(0)
            kemSecret.fill(0)
        }
    }

    private fun aad(nonce: ByteArray, ephemeral: ByteArray, kemCiphertext: ByteArray): ByteArray =
        MessageDigest.getInstance("SHA-512").digest(
            Wire.concat(Wire.ascii("NEXUS/v3/pair-response"), nonce, ephemeral, kemCiphertext)
        )

    private fun responseKey(kemSecret: ByteArray, dh: ByteArray, nonce: ByteArray): ByteArray =
        Hkdf.sha512(kemSecret + dh, nonce, Wire.ascii("NEXUS/v3/pair-response-key"), 64)
}
