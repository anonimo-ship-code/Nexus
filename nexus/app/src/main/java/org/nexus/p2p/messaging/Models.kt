package org.nexus.p2p.messaging

import java.security.MessageDigest
import java.util.Base64
import org.nexus.p2p.security.CryptoFailure
import org.nexus.p2p.security.Wire
import org.nexus.p2p.session.PrekeyBundle
import org.nexus.p2p.transport.Address

/** What you share with a contact (as text or QR): alias, signed prekeys and where you can be reached. */
class ContactCard(val alias: String, val bundle: PrekeyBundle, val addresses: List<String>) {
    val identityKey: ByteArray get() = bundle.identityKey
    val contactId: String get() = idOf(bundle.identityKey)

    fun toBytes(): ByteArray = Wire.concat(Wire.utf8(alias), bundle.toBytes(), Wire.concat(addresses.map(Wire::utf8)))

    fun toText(): String = PREFIX + Base64.getUrlEncoder().withoutPadding().encodeToString(toBytes())

    /** Text for a QR code: only upper-case alphanumerics, so QR alphanumeric mode (densest) applies. */
    fun toQrText(): String = QR_PREFIX + Base45.encode(toBytes())

    fun addressList(kind: String): List<Address> = addresses.mapNotNull(Address::parse).filter { it.kind == kind }

    companion object {
        const val PREFIX = "nexus1:"
        const val QR_PREFIX = "NEXUS1:"

        /** Accepts the text from a scanned QR code (or the pasted text form). */
        fun fromAnyText(text: String): ContactCard {
            val t = text.trim()
            return if (t.startsWith(QR_PREFIX)) fromBytes(Base45.decode(t.removePrefix(QR_PREFIX))) else fromText(t)
        }

        fun idOf(identityKey: ByteArray): String {
            val digest = MessageDigest.getInstance("SHA-512")
            digest.update(Wire.ascii("NEXUS-ID"))
            return Wire.hex(digest.digest(identityKey).copyOf(16))
        }

        fun fromBytes(data: ByteArray): ContactCard {
            val f = Wire.split(data)
            if (f.size != 3) throw CryptoFailure("Malformed contact card.")
            val card = ContactCard(Wire.string(f[0]).take(64), PrekeyBundle.fromBytes(f[1]), Wire.split(f[2]).map(Wire::string))
            if (!card.bundle.isAuthentic()) throw CryptoFailure("Contact card signature is invalid.")
            return card
        }

        fun fromText(text: String): ContactCard {
            val clean = text.trim().filterNot { it.isWhitespace() }
            if (!clean.startsWith(PREFIX)) throw CryptoFailure("Not a NEXUS contact card.")
            return fromBytes(Base64.getUrlDecoder().decode(clean.removePrefix(PREFIX)))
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

        fun fromBytes(data: ByteArray): GroupState {
            val f = Wire.split(data)
            if (f.size != 6 || f[2].size != 8) throw CryptoFailure("Malformed group state.")
            return GroupState(
                f[0], Wire.string(f[1]), Wire.toLong(f[2]), f[3],
                Wire.split(f[4]).map(ContactCard::fromBytes), f[5]
            )
        }
    }
}
