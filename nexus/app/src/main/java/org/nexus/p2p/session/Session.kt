package org.nexus.p2p.session

import java.nio.ByteBuffer
import java.security.MessageDigest
import java.security.SecureRandom
import org.nexus.p2p.domain.MessagePolicy
import org.nexus.p2p.security.CryptoFailure
import org.nexus.p2p.security.Hkdf
import org.nexus.p2p.security.KalynaGcm
import org.nexus.p2p.security.Wire

class OpenedMessage(val messageId: ByteArray, val counter: Long, val plaintext: ByteArray)

/**
 * One established session: two symmetric ratchets (send / receive), one single-use Kalyna-512 key
 * per message, authenticated headers and bounded out-of-order tolerance.
 *
 * Wire format: header(51) | nonce(64) | Kalyna-512/512-GCM(ciphertext || tag).
 * header = "NX" | version | sessionId(16) | messageId(16) | counter(8) | expiresAtMillis(8),
 * authenticated as AAD (zero-padded to one 512-bit block).
 *
 * State is committed only after a packet authenticates, so forged packets cannot desynchronise it.
 * Anti-replay state lives in memory; persisting it belongs to the storage phase.
 */
class Session internal constructor(
    val sessionId: ByteArray,
    sendChain: ByteArray,
    receiveChain: ByteArray,
    private val mailboxSecret: ByteArray,
    val initiator: Boolean,
    val createdAtMillis: Long,
    private val policy: MessagePolicy,
    private val clock: () -> Long
) {
    private var sendKey = sendChain
    private var sendCounter = 0L
    private var receiveKey = receiveChain
    private var receiveNext = 0L
    private val skipped = LinkedHashMap<Long, ByteArray>()

    fun needsRekey(): Boolean =
        clock() - createdAtMillis > policy.mandatorySessionRekeyDays * DAY_MILLIS

    /** Relay mailbox tag for packets addressed to the peer (current day bucket). */
    fun tagToPeer(timeMillis: Long = clock()): ByteArray = tag(if (initiator) "r" else "i", timeMillis)

    /** Relay mailbox tags to poll for packets addressed to us (current and previous day bucket). */
    fun tagsToMe(timeMillis: Long = clock()): List<ByteArray> {
        val label = if (initiator) "i" else "r"
        return listOf(tag(label, timeMillis), tag(label, timeMillis - DAY_MILLIS))
    }

    private fun tag(label: String, timeMillis: Long): ByteArray = Hkdf.sha512(
        mailboxSecret, ByteArray(0), Wire.ascii("NEXUS/v1/mailbox/$label/${timeMillis / DAY_MILLIS}"), 16
    )

    @Synchronized
    fun export(): ByteArray {
        val skippedBytes = java.io.ByteArrayOutputStream()
        for ((counter, key) in skipped) {
            skippedBytes.write(Wire.longBytes(counter))
            skippedBytes.write(key)
        }
        return Wire.concat(
            sessionId, sendKey, receiveKey, mailboxSecret, byteArrayOf(if (initiator) 1 else 0),
            Wire.longBytes(createdAtMillis), Wire.longBytes(sendCounter), Wire.longBytes(receiveNext),
            skippedBytes.toByteArray()
        )
    }

    @Synchronized
    fun seal(plaintext: ByteArray, ttlMillis: Long = DEFAULT_TTL_MILLIS): ByteArray {
        if (needsRekey()) throw SessionFailure(SessionFailureReason.SESSION_EXPIRED)
        require(ttlMillis in 1..DEFAULT_TTL_MILLIS) { "ttl out of range." }
        val now = clock()
        val messageId = ByteArray(ID_BYTES).also(random::nextBytes)
        val header = header(sessionId, messageId, sendCounter, now + ttlMillis)
        val messageKey = deriveMessageKey(sendKey)
        try {
            val packet = KalynaGcm.encrypt(messageKey, padAad(header), plaintext)
            val next = deriveNextChain(sendKey)
            sendKey.fill(0)
            sendKey = next
            sendCounter++
            return header + packet.nonce + packet.ciphertextAndTag
        } finally {
            messageKey.fill(0)
        }
    }

    @Synchronized
    fun open(wire: ByteArray): OpenedMessage {
        if (wire.size < HEADER_BYTES + KalynaGcm.NONCE_BYTES + 128) fail(SessionFailureReason.MALFORMED)
        val buffer = ByteBuffer.wrap(wire)
        if (wire[0] != 'N'.code.toByte() || wire[1] != 'X'.code.toByte() || wire[2] != VERSION) {
            fail(SessionFailureReason.MALFORMED)
        }
        val header = wire.copyOfRange(0, HEADER_BYTES)
        val wireSessionId = wire.copyOfRange(3, 3 + ID_BYTES)
        if (!MessageDigest.isEqual(wireSessionId, sessionId)) fail(SessionFailureReason.WRONG_SESSION)
        val messageId = wire.copyOfRange(3 + ID_BYTES, 3 + 2 * ID_BYTES)
        val counter = buffer.getLong(3 + 2 * ID_BYTES)
        val expiresAt = buffer.getLong(3 + 2 * ID_BYTES + 8)
        if (counter < 0) fail(SessionFailureReason.MALFORMED)
        val now = clock()
        // Sessions expire on open too, not only on seal: a packet for a
        // long-dead session must not resurrect it.
        if (now - createdAtMillis > MAX_SESSION_AGE_MILLIS) fail(SessionFailureReason.SESSION_EXPIRED)
        if (now > expiresAt) fail(SessionFailureReason.MESSAGE_EXPIRED)
        // Sender-chosen expiry is bounded: no packet may claim a TTL beyond
        // the protocol maximum, however it was sealed.
        if (expiresAt - now > DEFAULT_TTL_MILLIS + MAX_FUTURE_MILLIS) fail(SessionFailureReason.MALFORMED)

        val nonce = wire.copyOfRange(HEADER_BYTES, HEADER_BYTES + KalynaGcm.NONCE_BYTES)
        val body = wire.copyOfRange(HEADER_BYTES + KalynaGcm.NONCE_BYTES, wire.size)
        val packet = KalynaGcm.Packet(nonce, body)
        val aad = padAad(header)

        // Case 1: older counter -> must be a stored skipped key, otherwise it is a replay.
        if (counter < receiveNext) {
            val stored = skipped[counter] ?: fail(SessionFailureReason.REPLAY)
            val plaintext = decrypt(stored, aad, packet)
            skipped.remove(counter)?.fill(0)
            return OpenedMessage(messageId, counter, plaintext)
        }

        // Case 2: current or future counter -> derive on a copy, commit only after authentication.
        if (counter - receiveNext > MAX_SKIP) fail(SessionFailureReason.TOO_FAR_AHEAD)
        var chain = receiveKey.copyOf()
        val newSkipped = ArrayList<Pair<Long, ByteArray>>()
        for (index in receiveNext until counter) {
            newSkipped += index to deriveMessageKey(chain)
            val next = deriveNextChain(chain)
            chain.fill(0)
            chain = next
        }
        val messageKey = deriveMessageKey(chain)
        val chainAfter = deriveNextChain(chain)
        chain.fill(0)
        try {
            val plaintext = decrypt(messageKey, aad, packet)
            receiveKey.fill(0)
            receiveKey = chainAfter
            receiveNext = counter + 1
            for ((index, key) in newSkipped) skipped[index] = key
            while (skipped.size > MAX_SKIP) {
                val oldest = skipped.keys.first()
                skipped.remove(oldest)?.fill(0)
            }
            return OpenedMessage(messageId, counter, plaintext)
        } catch (error: SessionFailure) {
            chainAfter.fill(0)
            newSkipped.forEach { it.second.fill(0) }
            throw error
        } finally {
            messageKey.fill(0)
        }
    }

    /** Wipes all key material. The session is unusable afterwards. */
    @Synchronized
    fun close() {
        sendKey.fill(0)
        receiveKey.fill(0)
        mailboxSecret.fill(0)
        skipped.values.forEach { it.fill(0) }
        skipped.clear()
    }

    private fun decrypt(key: ByteArray, aad: ByteArray, packet: KalynaGcm.Packet): ByteArray =
        try {
            KalynaGcm.decrypt(key, aad, packet)
        } catch (error: CryptoFailure) {
            throw SessionFailure(SessionFailureReason.AUTHENTICATION_FAILED, error)
        }

    private fun fail(reason: SessionFailureReason): Nothing = throw SessionFailure(reason)

    companion object {
        fun restore(data: ByteArray, policy: MessagePolicy, clock: () -> Long): Session {
            val f = Wire.split(data, maxFields = 9, maxFieldBytes = 72 * MAX_SKIP)
            if (f.size != 9 || f[0].size != ID_BYTES || f[1].size != 64 || f[2].size != 64 ||
                f[3].size != 32 || f[4].size != 1 || f[5].size != 8 || f[6].size != 8 || f[7].size != 8 ||
                f[8].size % 72 != 0 || f[8].size / 72 > MAX_SKIP
            ) throw SessionFailure(SessionFailureReason.MALFORMED)
            val createdAt = Wire.toLong(f[5])
            val sendCounter = Wire.toLong(f[6])
            val receiveNext = Wire.toLong(f[7])
            if (createdAt <= 0 || sendCounter < 0 || receiveNext < 0) {
                throw SessionFailure(SessionFailureReason.MALFORMED)
            }
            val session = Session(f[0], f[1], f[2], f[3], f[4][0].toInt() == 1, createdAt, policy, clock)
            session.sendCounter = sendCounter
            session.receiveNext = receiveNext
            var pos = 0
            while (pos + 72 <= f[8].size) {
                val counter = Wire.toLong(f[8].copyOfRange(pos, pos + 8))
                if (counter < 0 || counter >= receiveNext) throw SessionFailure(SessionFailureReason.MALFORMED)
                session.skipped[counter] = f[8].copyOfRange(pos + 8, pos + 72)
                pos += 72
            }
            return session
        }

        /** Message id of a sealed wire packet (authenticated header field). */
        fun messageIdOf(wire: ByteArray): ByteArray = wire.copyOfRange(3 + ID_BYTES, 3 + 2 * ID_BYTES)

        /** Session id carried by a sealed wire packet, or null if too short. */
        fun sessionIdOf(wire: ByteArray): ByteArray? =
            if (wire.size < 3 + ID_BYTES) null else wire.copyOfRange(3, 3 + ID_BYTES)

        const val ID_BYTES = 16
        const val VERSION: Byte = 1
        const val HEADER_BYTES = 3 + 2 * ID_BYTES + 16
        const val MAX_SKIP = 64
        const val DEFAULT_TTL_MILLIS = 7L * 24 * 60 * 60 * 1000
        /** Hard session lifetime for opening packets (sealing stops at the rekey policy). */
        const val MAX_SESSION_AGE_MILLIS = 14L * 24 * 60 * 60 * 1000
        private const val MAX_FUTURE_MILLIS = 5L * 60 * 1000
        private const val DAY_MILLIS = 24L * 60 * 60 * 1000
        private val random = SecureRandom()

        private fun header(sessionId: ByteArray, messageId: ByteArray, counter: Long, expiresAt: Long): ByteArray =
            ByteBuffer.allocate(HEADER_BYTES)
                .put('N'.code.toByte()).put('X'.code.toByte()).put(VERSION)
                .put(sessionId).put(messageId).putLong(counter).putLong(expiresAt)
                .array()

        private fun padAad(header: ByteArray): ByteArray {
            val padded = ((header.size + 63) / 64) * 64
            return header.copyOf(padded)
        }

        private fun deriveMessageKey(chain: ByteArray) =
            Hkdf.sha512(chain, ByteArray(0), Wire.ascii("NEXUS/v1/message-key"), KalynaGcm.KEY_BYTES)

        private fun deriveNextChain(chain: ByteArray) =
            Hkdf.sha512(chain, ByteArray(0), Wire.ascii("NEXUS/v1/next-chain"), 64)
    }
}
