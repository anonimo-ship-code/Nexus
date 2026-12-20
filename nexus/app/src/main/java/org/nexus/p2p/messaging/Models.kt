package org.nexus.p2p.messaging

import java.security.MessageDigest
import java.util.Base64
import org.nexus.p2p.security.CryptoFailure
import org.nexus.p2p.security.IdentityVerifier
import org.nexus.p2p.security.Wire
import org.nexus.p2p.session.PrekeyBundle
import org.nexus.p2p.transport.Address

/**
 * What you share with a contact (as text or QR): alias, signed prekeys and where you can be reached.
 *
 * v2 cards (nexus2:/NEXUS2:) are signed whole: version, alias, prekey bundle,
 * addresses, issued-at, expiry and a monotonic generation are all covered by
 * the identity key, so nobody can rewrite the alias or the routes of a card
 * they merely hold. v1 cards (nexus1:/NEXUS1:) only authenticate the prekey
 * bundle; they are still readable for migration, but their alias and
 * addresses are unauthenticated and they must never replace a v2 card.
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

    /** Addresses pointing at loopback/private/link-local space: importing needs explicit user confirmation. */
    val privateAddresses: List<String> get() = addresses.filter { isPrivateAddress(it) }

    fun toBytes(): ByteArray = if (version >= 2) Wire.concat(
        byteArrayOf(2), Wire.utf8(alias), bundle.toBytes(), Wire.concat(addresses.map(Wire::utf8)),
        Wire.longBytes(issuedAtMillis), Wire.longBytes(expiresAtMillis), Wire.longBytes(generation), signature
    ) else Wire.concat(Wire.utf8(alias), bundle.toBytes(), Wire.concat(addresses.map(Wire::utf8)))

    fun toText(): String =
        (if (version >= 2) PREFIX else LEGACY_PREFIX) + Base64.getUrlEncoder().withoutPadding().encodeToString(toBytes())

    /** Text for a QR code: only upper-case alphanumerics, so QR alphanumeric mode (densest) applies. */
    fun toQrText(): String = (if (version >= 2) QR_PREFIX else LEGACY_QR_PREFIX) + Base45.encode(toBytes())

    fun addressList(kind: String): List<Address> = addresses.mapNotNull(Address::parse).filter { it.kind == kind }

    /** True when alias, routes or prekeys differ from [other] (identity is the same by construction). */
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

        /** Issues a signed v2 card. [sign] is the owner's identity signer. */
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

        /** Accepts the text from a scanned QR code (or the pasted text form), v2 or legacy v1. */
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
         * With [verify] false the card is only parsed (sizes/addresses still
         * checked); signatures are NOT checked. Group updates use this so the
         * admin can be authorised before paying for member-card verification.
         */
        internal fun fromBytes(data: ByteArray, verify: Boolean): ContactCard {
            val f = Wire.split(data, maxFields = 8, maxFieldBytes = 8192)
            // v2 starts with a 1-byte version field; v1 starts with the alias (never a single 0x02 field
            // followed by 7 more fields, because v1 has exactly 3 fields).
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

        /** tcp:/relay: scheme, sane host charset, port 1..65535, bounded length. */
        fun isValidAddress(text: String): Boolean {
            if (text.length > MAX_ADDRESS_LENGTH) return false
            val address = Address.parse(text) ?: return false
            val host = address.host
            if (host.isEmpty() || host.length > 253) return false
            if (!host.all { it.isLetterOrDigit() || it == '.' || it == '-' || it == '_' }) return false
            if (host.startsWith(".") || host.endsWith(".") || host.contains("..")) return false
            return true
        }

        /** Loopback, private, link-local, CGNAT, multicast or unspecified destinations. */
        fun isPrivateAddress(text: String): Boolean {
            val host = Address.parse(text)?.host?.lowercase() ?: return true
            if (host == "localhost" || host.endsWith(".local")) return true
            val parts = host.split(".")
            if (parts.size != 4) return false // a DNS name: cannot classify without resolving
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

class Contact(val id: String, var alias: String, var card: ContactCard, var verified: Boolean, val viaGroup: Boolean) {
    fun toBytes(): ByteArray = Wire.concat(
        Wire.utf8(alias), card.toBytes(), byteArrayOf(if (verified) 1 else 0), byteArrayOf(if (viaGroup) 1 else 0)
    )

    companion object {
        fun fromBytes(data: ByteArray): Contact {
            val f = Wire.split(data)
            val card = ContactCard.fromBytes(f[1])
            return Contact(card.contactId, Wire.string(f[0]), card, f[2][0].toInt() == 1, f[3][0].toInt() == 1)
        }
    }
}

// IN_RELAY is appended last so stored ordinals of the older states do not shift.
enum class MessageStatus { QUEUED, SENT, DELIVERED, READ, EXPIRED, RECEIVED, IN_RELAY }

/**
 * Explicit outcome of processing an incoming frame (phase 1C).
 * Only [AcceptedPersisted] and [Duplicate] may be ACKed positively over TCP
 * or deleted from a relay without further thought.
 */
enum class FrameResult {
    AcceptedPersisted,
    Duplicate,
    RejectedUnknown,
    RejectedInvalid,
    RejectedExpired,
    InternalError;

    val consumed: Boolean get() = this == AcceptedPersisted || this == Duplicate
}

class ChatMessage(
    val id: String,
    val outgoing: Boolean,
    val senderId: String,
    val text: String,
    val timestamp: Long,
    var status: MessageStatus
) {
    fun toBytes(): ByteArray = Wire.concat(
        Wire.utf8(id), byteArrayOf(if (outgoing) 1 else 0), Wire.utf8(senderId), Wire.utf8(text),
        Wire.longBytes(timestamp), byteArrayOf(status.ordinal.toByte())
    )

    companion object {
        fun fromBytes(data: ByteArray): ChatMessage {
            val f = Wire.split(data)
            return ChatMessage(
                Wire.string(f[0]), f[1][0].toInt() == 1, Wire.string(f[2]), Wire.string(f[3]),
                Wire.toLong(f[4]), MessageStatus.values()[f[5][0].toInt()]
            )
        }
    }
}

/** Group state signed by its admin. Every membership change creates a new epoch. */
class GroupState(
    val id: ByteArray,
    val name: String,
    val epoch: Long,
    val adminKey: ByteArray,
    val members: List<ContactCard>,
    val signature: ByteArray
) {
    val idHex: String get() = Wire.hex(id)

    /** Hash of the exact signed state; group texts must carry it (phase 3). */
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
         * With [verifyMembers] false, member cards are parsed but their
         * signatures are not checked yet; the caller must authorise the admin
         * first and then verify every card (see Messenger.handleGroupUpdate).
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
