package org.nexus.p2p.messaging

import java.security.MessageDigest
import java.util.Base64
import org.nexus.p2p.security.CryptoFailure
import org.nexus.p2p.security.IdentityVerifier
import org.nexus.p2p.security.Wire
import org.nexus.p2p.session.PrekeyBundle
import org.nexus.p2p.transport.Address

/**
 * Lo que compartes con un contacto (en texto o QR): alias, prekeys firmadas y por donde se te puede localizar.
 *
 * Las tarjetas v2 (nexus2:/NEXUS2:) van firmadas enteras: la version, el alias, el bundle de prekeys,
 * las direcciones, cuando se emitio, cuando caduca y una generacion que solo sube, todo eso lo cubre
 * la clave de identidad, asi que nadie puede reescribir el alias ni las rutas de una tarjeta que
 * solo tiene en sus manos. Las v1 (nexus1:/NEXUS1:) solo autentican el bundle de
 * prekeys; todabia se pueden leer para migrar, pero su alias y sus
 * direcciones no estan autenticados y nunca deven sustituir a una tarjeta v2.
 */
class ContactCard(
    val alias: String,
    val bundle: PrekeyBundle,
    val addresses: List<String>,
    val version: Int = 1,
    val issuedAtMillis: Long = 0,
    val expiresAtMillis: Long = 0,
    val generation: Long = 0,
    val signature: ByteArray = ByteArray(0)
) {
    val identityKey: ByteArray get() = bundle.identityKey
    val contactId: String get() = idOf(bundle.identityKey)
    val isLegacy: Boolean get() = version < 2

    /** Direcciones que apuntan a loopback/privadas/link-local: para importarlas hace falta que el usuario lo confirme esplicitamente. */
    val privateAddresses: List<String> get() = addresses.filter { isPrivateAddress(it) }

    fun toBytes(): ByteArray = if (version >= 2) Wire.concat(
        byteArrayOf(2), Wire.utf8(alias), bundle.toBytes(), Wire.concat(addresses.map(Wire::utf8)),
        Wire.longBytes(issuedAtMillis), Wire.longBytes(expiresAtMillis), Wire.longBytes(generation), signature
    ) else Wire.concat(Wire.utf8(alias), bundle.toBytes(), Wire.concat(addresses.map(Wire::utf8)))

    fun toText(): String =
        (if (version >= 2) PREFIX else LEGACY_PREFIX) + Base64.getUrlEncoder().withoutPadding().encodeToString(toBytes())

    /** Texto para un codigo QR: solo alfanumericos en mayusculas, asi se usa el modo alphanumeric del QR (el que mas mete). */
    fun toQrText(): String = (if (version >= 2) QR_PREFIX else LEGACY_QR_PREFIX) + Base45.encode(toBytes())

    fun addressList(kind: String): List<Address> = addresses.mapNotNull(Address::parse).filter { it.kind == kind }

    /** True si el alias, las rutas o las prekeys son distintos a los de [other] (la identidad es la misma por construccion). */
    fun contentDiffersFrom(other: ContactCard): Boolean =
        alias != other.alias || addresses != other.addresses || !bundle.toBytes().contentEquals(other.bundle.toBytes())

    companion object {
        const val PREFIX = "nexus2:"
        const val QR_PREFIX = "NEXUS2:"
        const val LEGACY_PREFIX = "nexus1:"
        const val LEGACY_QR_PREFIX = "NEXUS1:"
        const val MAX_ADDRESSES = 8
        const val MAX_ADDRESS_LENGTH = 128
        const val MAX_LIFETIME_MILLIS = 366L * 24 * 3600 * 1000

        /** Emite una tarjeta v2 firmada. [sign] es el firmante de identidad del dueño. */
        fun issue(
            alias: String, bundle: PrekeyBundle, addresses: List<String>,
            issuedAtMillis: Long, expiresAtMillis: Long, generation: Long,
            sign: (ByteArray) -> ByteArray
        ): ContactCard {
            val cleanAlias = alias.take(64)
            val cleanAddresses = addresses.distinct().filter { isValidAddress(it) }.take(MAX_ADDRESSES)
            val signature = sign(
                signedBytes(cleanAlias, bundle, cleanAddresses, issuedAtMillis, expiresAtMillis, generation)
            )
            return ContactCard(
                cleanAlias, bundle, cleanAddresses, 2, issuedAtMillis, expiresAtMillis, generation, signature
            )
        }

        internal fun signedBytes(
            alias: String, bundle: PrekeyBundle, addresses: List<String>,
            issuedAtMillis: Long, expiresAtMillis: Long, generation: Long
        ): ByteArray = Wire.concat(
            Wire.ascii("NEXUS/v2/card"), byteArrayOf(2), Wire.utf8(alias), bundle.toBytes(),
            Wire.concat(addresses.map(Wire::utf8)),
            Wire.longBytes(issuedAtMillis), Wire.longBytes(expiresAtMillis), Wire.longBytes(generation)
        )

        /** Acepta el texto de un QR escaneado (o el texto pegado), sea v2 o v1 antigua. */
        fun fromAnyText(text: String): ContactCard {
            val t = text.trim()
            return when {
                t.startsWith(QR_PREFIX) -> fromBytes(Base45.decode(t.removePrefix(QR_PREFIX)))
                t.startsWith(LEGACY_QR_PREFIX) -> fromBytes(Base45.decode(t.removePrefix(LEGACY_QR_PREFIX)))
                else -> fromText(t)
            }
        }

        fun idOf(identityKey: ByteArray): String {
            val digest = MessageDigest.getInstance("SHA-512")
            digest.update(Wire.ascii("NEXUS-ID"))
            return Wire.hex(digest.digest(identityKey).copyOf(16))
        }

        fun fromBytes(data: ByteArray): ContactCard = fromBytes(data, verify = true)

        /**
         * Con [verify] a false la tarjeta solo se parsea (los tamaños y direcciones si se
         * comprueban); las firmas NO se comprueban. Las actualizaciones de grupo usan esto para poder
         * autorizar primero al admin antes de pagar el coste de verificar las tarjetas de los miembros.
         */
        internal fun fromBytes(data: ByteArray, verify: Boolean): ContactCard {
            val f = Wire.split(data, maxFields = 8, maxFieldBytes = 8192)
            // v2 empieza con un campo de version de 1 byte; v1 empieza con el alias (nunca un campo suelto 0x02
            // seguido de otros 7 campos, porque v1 tiene justo 3 campos).
            if (f.size == 8 && f[0].size == 1 && f[0][0].toInt() == 2) {
                if (f[4].size != 8 || f[5].size != 8 || f[6].size != 8) throw CryptoFailure("Malformed contact card.")
                val card = ContactCard(
                    Wire.string(f[1]).take(64), PrekeyBundle.fromBytes(f[2]), Wire.split(f[3]).map(Wire::string),
                    version = 2, issuedAtMillis = Wire.toLong(f[4]), expiresAtMillis = Wire.toLong(f[5]),
                    generation = Wire.toLong(f[6]), signature = f[7]
                )
                if (card.generation < 1 || card.expiresAtMillis <= card.issuedAtMillis ||
                    card.expiresAtMillis - card.issuedAtMillis > MAX_LIFETIME_MILLIS
                ) throw CryptoFailure("Malformed contact card dates.")
                validateAddresses(card.addresses)
                if (verify) {
                    if (!card.bundle.isAuthentic()) throw CryptoFailure("Contact card signature is invalid.")
                    val signed = signedBytes(
                        card.alias, card.bundle, card.addresses,
                        card.issuedAtMillis, card.expiresAtMillis, card.generation
                    )
                    if (!IdentityVerifier.verify(card.identityKey, signed, card.signature)) {
                        throw CryptoFailure("Contact card signature is invalid.")
                    }
                }
                return card
            }
            if (f.size != 3) throw CryptoFailure("Malformed contact card.")
            val card = ContactCard(
                Wire.string(f[0]).take(64), PrekeyBundle.fromBytes(f[1]),
                Wire.split(f[2], maxFields = MAX_ADDRESSES, maxFieldBytes = MAX_ADDRESS_LENGTH).map(Wire::string)
            )
            validateAddresses(card.addresses)
            if (verify && !card.bundle.isAuthentic()) throw CryptoFailure("Contact card signature is invalid.")
            return card
        }

        fun fromText(text: String): ContactCard {
            val clean = text.trim().filterNot { it.isWhitespace() }
            val prefix = when {
                clean.startsWith(PREFIX) -> PREFIX
                clean.startsWith(LEGACY_PREFIX) -> LEGACY_PREFIX
                else -> throw CryptoFailure("Not a NEXUS contact card.")
            }
            return fromBytes(Base64.getUrlDecoder().decode(clean.removePrefix(prefix)))
        }

        private fun validateAddresses(addresses: List<String>) {
            if (addresses.size > MAX_ADDRESSES || addresses.any { !isValidAddress(it) }) {
                throw CryptoFailure("Contact card addresses are invalid.")
            }
        }

        /** Esquema tcp:/relay:, charset de host normal, puerto 1..65535 y longitud con tope. */
        fun isValidAddress(text: String): Boolean {
            if (text.length > MAX_ADDRESS_LENGTH) return false
            val address = Address.parse(text) ?: return false
            val host = address.host
            if (host.isEmpty() || host.length > 253) return false
            if (!host.all { it.isLetterOrDigit() || it == '.' || it == '-' || it == '_' }) return false
            if (host.startsWith(".") || host.endsWith(".") || host.contains("..")) return false
            return true
        }

        /** Destinos loopback, privados, link-local, CGNAT, multicast o sin especificar. */
        fun isPrivateAddress(text: String): Boolean {
            val host = Address.parse(text)?.host?.lowercase() ?: return true
            if (host == "localhost" || host.endsWith(".local")) return true
            val parts = host.split(".")
            if (parts.size != 4) return false // es un nombre DNS: no se puede clasificar sin resolverlo
            val octets = parts.map { it.toIntOrNull() ?: return false }
            if (octets.any { it !in 0..255 }) return true
            val (a, b) = octets[0] to octets[1]
            return a == 0 || a == 10 || a == 127 || a >= 224 ||
                (a == 172 && b in 16..31) || (a == 192 && b == 168) ||
                (a == 169 && b == 254) || (a == 100 && b in 64..127) ||
                (a == 192 && b == 0) || (a == 198 && (b == 18 || b == 19))
        }
    }
}

/**
 * Contacto guardado. Desde D2 puede llevar tambien su tarjeta de cuenta
 * v3 (dispositivos vinculados); [card] sigue siendo la vista v2 del
 * primario k usa el motor asta k D3 aga fan-out. Los contactos viejos de
 * 4 campos se leen igual k siempre.
 */
class Contact(
    val id: String, var alias: String, var card: ContactCard, var verified: Boolean,
    val viaGroup: Boolean, var accountCard: AccountCard? = null
) {
    fun toBytes(): ByteArray {
        val base = listOf(
            Wire.utf8(alias), card.toBytes(),
            byteArrayOf(if (verified) 1 else 0), byteArrayOf(if (viaGroup) 1 else 0)
        )
        // La vista v2 de una v3 no tiene firma v2 propia: si ay tarjeta de
        // cuenta, se guarda ella i la vista se reconstruye al cargar.
        return Wire.concat(
            if (accountCard != null) base + accountCard!!.toBytes() else base
        )
    }

    companion object {
        fun fromBytes(data: ByteArray): Contact {
            val f = Wire.split(data)
            val accountCard = if (f.size > 4 && f[4].isNotEmpty()) {
                // Al cargar no se exige k los certificados sigan vivos: un
                // contacto guardado no desaparece porke caduque un ordenador.
                // La vigencia se comprueba al importar una tarjeta nueba.
                AccountCard.fromBytes(f[4], 0, checkValidity = false)
            } else null
            val card = accountCard?.primaryContactCard() ?: ContactCard.fromBytes(f[1])
            return Contact(
                card.contactId, Wire.string(f[0]), card,
                f[2][0].toInt() == 1, f[3][0].toInt() == 1, accountCard
            )
        }
    }
}

// IN_RELAY se añade al final para que los ordinales guardados de los estados viejos no se muevan.
enum class MessageStatus { QUEUED, SENT, DELIVERED, READ, EXPIRED, RECEIVED, IN_RELAY }

class ChatMessage(
    val id: String,
    val outgoing: Boolean,
    val senderId: String,
    val text: String,
    val timestamp: Long,
    var status: MessageStatus
) {
    /**
     * D3: en un mensaje recibido, id de la copia en el cable k llego a
     * este aparato, si difiere del id comun; los recibos de lectura lo
     * nombran a el. En uno propio con fan-out, los ids de todas las
     * copias separados por comas, para k un recibo k nombra una copia
     * se pueda aplicar al mensaje comun aunke la copia ya aya salido
     * del outbox. Vacio en mensajes viejos i en el 1:1 de siempre.
     */
    var wireId: String = ""

    fun toBytes(): ByteArray = Wire.concat(
        Wire.utf8(id), byteArrayOf(if (outgoing) 1 else 0), Wire.utf8(senderId), Wire.utf8(text),
        Wire.longBytes(timestamp), byteArrayOf(status.ordinal.toByte()), Wire.utf8(wireId)
    )

    companion object {
        fun fromBytes(data: ByteArray): ChatMessage {
            val f = Wire.split(data)
            return ChatMessage(
                Wire.string(f[0]), f[1][0].toInt() == 1, Wire.string(f[2]), Wire.string(f[3]),
                Wire.toLong(f[4]), MessageStatus.values()[f[5][0].toInt()]
            ).also { if (f.size > 6) it.wireId = Wire.string(f[6]) }
        }
    }
}

/** Estado de grupo firmado por su admin. Cada cambio de miembros crea una epoch nueva. */
class GroupState(
    val id: ByteArray,
    val name: String,
    val epoch: Long,
    val adminKey: ByteArray,
    val members: List<ContactCard>,
    val signature: ByteArray
) {
    val idHex: String get() = Wire.hex(id)

    /** Hash del estado firmado exacto; los textos de grupo lo tienen que llevar (fase 3). */
    fun stateHash(): ByteArray =
        java.security.MessageDigest.getInstance("SHA-512")
            .digest(Wire.ascii("NEXUS/v3/group-state") + toBytes()).copyOf(16)

    fun signedBytes(): ByteArray = signedBytes(id, name, epoch, adminKey, members)

    fun toBytes(): ByteArray = Wire.concat(
        id, Wire.utf8(name), Wire.longBytes(epoch), adminKey, Wire.concat(members.map { it.toBytes() }), signature
    )

    companion object {
        fun signedBytes(id: ByteArray, name: String, epoch: Long, adminKey: ByteArray, members: List<ContactCard>) =
            Wire.concat(
                Wire.ascii("NEXUS/v1/group"), id, Wire.utf8(name), Wire.longBytes(epoch), adminKey,
                Wire.concat(members.map { it.toBytes() })
            )

        const val MAX_MEMBERS = 64
        const val MAX_NAME_CHARS = 64

        fun fromBytes(data: ByteArray): GroupState = fromBytes(data, verifyMembers = true)

        /**
         * Con [verifyMembers] a false, las tarjetas de los miembros se parsean pero sus
         * firmas todabia no se comprueban; quien llama tiene que autorizar primero al admin
         * y luego verificar cada tarjeta (mirar Messenger.handleGroupUpdate).
         */
        internal fun fromBytes(data: ByteArray, verifyMembers: Boolean): GroupState {
            val f = Wire.split(data, maxFields = 6, maxFieldBytes = 192 * 1024)
            if (f.size != 6 || f[0].size != 16 || f[2].size != 8 || f[3].size != 32 || f[5].size != 64) {
                throw CryptoFailure("Malformed group state.")
            }
            val name = Wire.string(f[1])
            if (name.length > MAX_NAME_CHARS) throw CryptoFailure("Malformed group state.")
            val memberFields = Wire.split(f[4], maxFields = MAX_MEMBERS, maxFieldBytes = 8192)
            if (memberFields.isEmpty() || memberFields.size > MAX_MEMBERS) {
                throw CryptoFailure("Malformed group state.")
            }
            val members = memberFields.map { ContactCard.fromBytes(it, verify = verifyMembers) }
            if (members.map { it.contactId }.distinct().size != members.size) {
                throw CryptoFailure("Malformed group state.")
            }
            return GroupState(f[0], name, Wire.toLong(f[2]), f[3], members, f[5])
        }
    }
}
