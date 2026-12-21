package org.nexus.p2p.session

import java.nio.ByteBuffer
import java.security.MessageDigest
import java.security.SecureRandom
import org.bouncycastle.crypto.params.X25519PrivateKeyParameters
import org.bouncycastle.crypto.params.X25519PublicKeyParameters
import org.nexus.p2p.domain.MessagePolicy
import org.nexus.p2p.security.CryptoFailure
import org.nexus.p2p.security.Hkdf
import org.nexus.p2p.security.KalynaGcm
import org.nexus.p2p.security.MlKem1024
import org.nexus.p2p.security.PaddingPolicy
import org.nexus.p2p.security.Wire

class OpenedMessage(val messageId: ByteArray, val counter: Long, val plaintext: ByteArray)

/**
 * One established session: two symmetric ratchets (send / receive), one single-use Kalyna-512 key
 * per message, authenticated headers and bounded out-of-order tolerance.
 *
 * Phase 4B adds an epoch ratchet for post-compromise security: either side may
 * offer fresh ephemeral ML-KEM-1024 + X25519 keys inside the encrypted session
 * (REKEY_OFFER), the peer answers with an encapsulation and its own ephemeral
 * (REKEY_ACCEPT), and both derive a new root and fresh chains. The new chains
 * only take over after a confirmation packet sealed under them authenticates
 * (REKEY_CONFIRM/ACK), so asynchronous delivery, relay queues and packets
 * already in flight keep working: the previous receive chain is retained for
 * one epoch and every packet is tried against pending, current and previous
 * receive state, committing only the state that authenticates.
 *
 * Wire format: header(51) | nonce(64) | Kalyna-512/512-GCM(ciphertext || tag).
 * header = "NX" | version | sessionId(16) | messageId(16) | counter(8) | expiresAtMillis(8),
 * authenticated as AAD (zero-padded to one 512-bit block).
 */
class Session internal constructor(
    val sessionId: ByteArray,
    sendChain: ByteArray,
    receiveChain: ByteArray,
    private val mailboxSecret: ByteArray,
    val initiator: Boolean,
    val createdAtMillis: Long,
    private val policy: MessagePolicy,
    private val clock: () -> Long,
    rootKey: ByteArray = ByteArray(64)
) {
    private class SendState(var key: ByteArray, var counter: Long = 0)
    private class RecvState(var key: ByteArray, var next: Long = 0) {
        val skipped = LinkedHashMap<Long, ByteArray>()
        fun wipe() { key.fill(0); skipped.values.forEach { it.fill(0) }; skipped.clear() }
    }
    private class Pending(
        val epoch: Long,
        val createdAt: Long,
        val offerer: Boolean,
        var kemPrivate: ByteArray?,
        var xPrivate: ByteArray?,
        var transcript: ByteArray,
        var newRoot: ByteArray? = null,
        var newSend: SendState? = null,
        var newRecv: RecvState? = null
    ) {
        fun wipe() {
            kemPrivate?.fill(0); xPrivate?.fill(0); newRoot?.fill(0)
            newSend?.key?.fill(0); newRecv?.wipe()
        }
    }

    private var send = SendState(sendChain)
    private var recv = RecvState(receiveChain)
    private var prevRecv: RecvState? = null
    private var root: ByteArray = if (rootKey.any { it != 0.toByte() }) rootKey else legacyRoot(sessionId, mailboxSecret)
    var epoch: Long = 0
        private set
    private var epochStartedAt: Long = createdAtMillis
    private var epochMessages: Long = 0
    private var pending: Pending? = null
    private var confirmTranscript: ByteArray? = null
    private var lastAcceptEpoch: Long = -1
    private var lastAcceptPayload: ByteArray? = null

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

    // ---------------------------------------------------------- epoch ratchet

    /** True when a fresh epoch is due (age or volume) and none is pending. */
    @Synchronized
    fun rekeyDue(force: Boolean = false): Boolean {
        prunePending()
        if (pending != null || needsRekey()) return false
        return force || epochMessages >= REKEY_AFTER_MESSAGES ||
            clock() - epochStartedAt >= REKEY_AFTER_MILLIS
    }

    /**
     * Starts an epoch change: returns the offer payload to seal and send, or
     * null if one is already pending or not due. The private halves stay in
     * this session (persisted in the Vault via [export]) until the accept
     * arrives or the pending epoch expires.
     */
    @Synchronized
    fun makeRekeyOffer(force: Boolean = false): ByteArray? {
        if (!rekeyDue(force)) return null
        val kem = MlKem1024.generateKeyPair()
        val x = X25519PrivateKeyParameters(random)
        val xPublic = x.generatePublicKey().encoded
        val nextEpoch = epoch + 1
        val offerHash = MessageDigest.getInstance("SHA-512").digest(kem.publicKey + xPublic)
        pending = Pending(nextEpoch, clock(), true, kem.privateKey, x.encoded, offerHash)
        return Wire.concat(Wire.longBytes(nextEpoch), kem.publicKey, xPublic)
    }

    /**
     * Handles a peer offer: returns the accept payload to seal under the
     * current chain, a re-sent accept for a duplicate offer, or null to ignore
     * (stale epoch, malformed, small-order key). State only advances to
     * pending; the current chains keep working until confirmation.
     */
    @Synchronized
    fun handleRekeyOffer(payload: ByteArray): ByteArray? {
        val f = try { Wire.split(payload, maxFields = 3, maxFieldBytes = KEM_BYTES) }
            catch (_: Exception) { return null }
        if (f.size != 3 || f[0].size != 8 || f[1].size != KEM_BYTES || f[2].size != 32) return null
        val offerEpoch = Wire.toLong(f[0])
        if (offerEpoch <= epoch) return null
        if (offerEpoch != epoch + 1) return null
        prunePending()
        pending?.let { current ->
            if (!current.offerer && current.epoch == offerEpoch) return lastAcceptPayload
            if (current.offerer) {
                // Simultaneous offers: the session initiator keeps the offerer
                // role, the other side abandons its offer and accepts.
                if (initiator) return null
                current.wipe(); pending = null
            } else return null
        }
        val x = X25519PrivateKeyParameters(random)
        val xPublic = x.generatePublicKey().encoded
        val dh = ByteArray(32)
        val encapsulation = try {
            x.generateSecret(X25519PublicKeyParameters(f[2], 0), dh, 0)
            if (dh.all { it == 0.toByte() }) return null
            MlKem1024.encapsulate(f[1])
        } catch (_: Exception) {
            dh.fill(0); return null
        }
        val offerHash = MessageDigest.getInstance("SHA-512").digest(f[1] + f[2])
        val transcript = transcript(offerEpoch, offerHash, encapsulation.ciphertext, xPublic)
        val secret = encapsulation.sharedSecret + dh
        dh.fill(0); encapsulation.clear()
        val (newRoot, newSend, newRecv) = deriveEpoch(secret, transcript, offerEpoch)
        secret.fill(0)
        pending = Pending(offerEpoch, clock(), false, null, null, transcript, newRoot, newSend, newRecv)
        confirmTranscript = transcript
        val accept = Wire.concat(Wire.longBytes(offerEpoch), encapsulation.ciphertext, xPublic)
        lastAcceptEpoch = offerEpoch
        lastAcceptPayload = accept
        return accept
    }

    /**
     * Handles the peer accept for our offer: derives the pending epoch and
     * returns the confirmation payload, which must be sealed with
     * [sealPending]. Null if malformed, stale or unauthenticatable; the
     * pending offer is kept so a genuine accept can still arrive.
     */
    @Synchronized
    fun handleRekeyAccept(payload: ByteArray): ByteArray? {
        val current = pending?.takeIf { it.offerer } ?: return null
        val f = try { Wire.split(payload, maxFields = 3, maxFieldBytes = KEM_BYTES) }
            catch (_: Exception) { return null }
        if (f.size != 3 || f[0].size != 8 || f[1].size != KEM_BYTES || f[2].size != 32) return null
        if (Wire.toLong(f[0]) != current.epoch) return null
        if (current.newRoot != null) return null // duplicate accept; confirm already sent
        val kemPrivate = current.kemPrivate ?: return null
        val xPrivate = current.xPrivate ?: return null
        // Transcript binds session, epoch, the stored offer hash and the
        // accept fields; the accepter computes the same hash from the offer.
        val dh = ByteArray(32)
        val kemSecret = try {
            X25519PrivateKeyParameters(xPrivate, 0)
                .generateSecret(X25519PublicKeyParameters(f[2], 0), dh, 0)
            if (dh.all { it == 0.toByte() }) { dh.fill(0); return null }
            MlKem1024.decapsulate(kemPrivate, f[1])
        } catch (_: Exception) {
            dh.fill(0); return null
        }
        val transcript = transcript(current.epoch, current.transcript, f[1], f[2])
        val secret = kemSecret + dh
        kemSecret.fill(0); dh.fill(0)
        val (newRoot, newSend, newRecv) = deriveEpoch(secret, transcript, current.epoch)
        secret.fill(0)
        current.kemPrivate?.fill(0); current.kemPrivate = null
        current.xPrivate?.fill(0); current.xPrivate = null
        current.transcript = transcript
        current.newRoot = newRoot; current.newSend = newSend; current.newRecv = newRecv
        confirmTranscript = transcript
        return confirmPayload(current.epoch, CONFIRM_ROLE, newRoot, transcript)
    }

    /** Verifies a confirmation/ack MAC against the (possibly just switched) root. */
    @Synchronized
    fun verifyRekeyConfirm(payload: ByteArray): ByteArray? {
        val f = try { Wire.split(payload, maxFields = 3, maxFieldBytes = 64) }
            catch (_: Exception) { return null }
        if (f.size != 3 || f[0].size != 8 || f[1].size != 1 || f[2].size != 32) return null
        val confirmEpoch = Wire.toLong(f[0])
        val transcript = confirmTranscript ?: return null
        if (confirmEpoch != epoch) return null
        val role = f[1][0]
        val expected = confirmMac(root, transcript, role)
        if (!MessageDigest.isEqual(expected, f[2])) return null
        return if (role == CONFIRM_ROLE) {
            // Peer proved the new root; acknowledge under the new chain.
            confirmPayload(epoch, ACK_ROLE, root, transcript)
        } else {
            confirmTranscript = null
            null
        }
    }

    private fun confirmPayload(epoch: Long, role: Byte, rootKey: ByteArray, transcript: ByteArray): ByteArray =
        Wire.concat(Wire.longBytes(epoch), byteArrayOf(role), confirmMac(rootKey, transcript, role))

    private fun confirmMac(rootKey: ByteArray, transcript: ByteArray, role: Byte): ByteArray =
        Hkdf.sha512(rootKey, transcript, Wire.ascii("NEXUS/v3/confirm/$role"), 32)

    private fun transcript(epoch: Long, vararg parts: ByteArray): ByteArray =
        MessageDigest.getInstance("SHA-512").digest(
            Wire.concat(Wire.ascii("NEXUS/v3/ratchet-transcript"), sessionId, Wire.longBytes(epoch), *parts)
        )

    private fun deriveEpoch(secret: ByteArray, transcript: ByteArray, nextEpoch: Long): Triple<ByteArray, SendState, RecvState> {
        val newRoot = Hkdf.sha512(
            secret, root,
            Wire.concat(Wire.ascii("NEXUS/v3/ratchet-root"), sessionId, Wire.longBytes(nextEpoch), transcript), 64
        )
        val material = Hkdf.sha512(newRoot, transcript, Wire.ascii("NEXUS/v3/epoch-chains"), 128)
        val chainA = material.copyOfRange(0, 64)
        val chainB = material.copyOfRange(64, 128)
        material.fill(0)
        return Triple(
            newRoot,
            SendState(if (initiator) chainA else chainB),
            RecvState(if (initiator) chainB else chainA)
        )
    }

    private fun prunePending() {
        val current = pending ?: return
        if (clock() - current.createdAt > PENDING_TTL_MILLIS) {
            current.wipe(); pending = null
            if (lastAcceptEpoch == current.epoch) { lastAcceptEpoch = -1; lastAcceptPayload = null }
        }
    }

    private fun switchToPending() {
        val current = pending ?: return
        val newRoot = current.newRoot ?: return
        val newSend = current.newSend ?: return
        val newRecv = current.newRecv ?: return
        prevRecv?.wipe()
        prevRecv = recv
        recv = newRecv
        send.key.fill(0)
        send = newSend
        root.fill(0)
        root = newRoot
        epoch = current.epoch
        epochStartedAt = clock()
        epochMessages = 0
        current.newRoot = null; current.newSend = null; current.newRecv = null
        current.wipe()
        pending = null
        lastAcceptEpoch = -1; lastAcceptPayload = null
    }

    // ------------------------------------------------------------ persistence

    @Synchronized
    fun export(): ByteArray {
        return Wire.concat(
            sessionId, send.key, recv.key, mailboxSecret, byteArrayOf(if (initiator) 1 else 0),
            Wire.longBytes(createdAtMillis), Wire.longBytes(send.counter), Wire.longBytes(recv.next),
            skippedBytes(recv),
            Wire.longBytes(epoch), root, Wire.longBytes(epochStartedAt), Wire.longBytes(epochMessages),
            prevRecv?.let { recvBytes(it) } ?: ByteArray(0),
            pending?.let { pendingBytes(it) } ?: ByteArray(0),
            confirmTranscript ?: ByteArray(0),
            lastAcceptPayload?.let { Wire.concat(Wire.longBytes(lastAcceptEpoch), it) } ?: ByteArray(0)
        )
    }

    private fun skippedBytes(state: RecvState): ByteArray {
        val out = java.io.ByteArrayOutputStream()
        for ((counter, key) in state.skipped) {
            out.write(Wire.longBytes(counter)); out.write(key)
        }
        return out.toByteArray()
    }

    private fun recvBytes(state: RecvState): ByteArray =
        Wire.concat(state.key, Wire.longBytes(state.next), skippedBytes(state))

    private fun pendingBytes(p: Pending): ByteArray = Wire.concat(
        Wire.longBytes(p.epoch), Wire.longBytes(p.createdAt), byteArrayOf(if (p.offerer) 1 else 0),
        p.kemPrivate ?: ByteArray(0), p.xPrivate ?: ByteArray(0), p.transcript,
        p.newRoot ?: ByteArray(0),
        p.newSend?.let { Wire.concat(it.key, Wire.longBytes(it.counter)) } ?: ByteArray(0),
        p.newRecv?.let { recvBytes(it) } ?: ByteArray(0)
    )

    // ------------------------------------------------------------------ seal

    @Synchronized
    fun seal(plaintext: ByteArray, ttlMillis: Long = DEFAULT_TTL_MILLIS): ByteArray =
        sealWith(send, plaintext, ttlMillis, countEpoch = true)

    /** Seals the confirmation under the pending epoch send chain. */
    @Synchronized
    fun sealPending(plaintext: ByteArray, ttlMillis: Long = DEFAULT_TTL_MILLIS): ByteArray {
        val state = pending?.newSend ?: throw SessionFailure(SessionFailureReason.MALFORMED)
        return sealWith(state, plaintext, ttlMillis, countEpoch = false)
    }

    private fun sealWith(state: SendState, plaintext: ByteArray, ttlMillis: Long, countEpoch: Boolean): ByteArray {
        if (needsRekey()) throw SessionFailure(SessionFailureReason.SESSION_EXPIRED)
        require(ttlMillis in 1..DEFAULT_TTL_MILLIS) { "ttl out of range." }
        val now = clock()
        val messageId = ByteArray(ID_BYTES).also(random::nextBytes)
        val header = header(sessionId, messageId, state.counter, now + ttlMillis)
        val messageKey = deriveMessageKey(state.key)
        try {
            val packet = KalynaGcm.encrypt(
                messageKey, padAad(header), plaintext,
                padBucketBytes = PaddingPolicy.bucketFor(plaintext.size)
            )
            val next = deriveNextChain(state.key)
            state.key.fill(0)
            state.key = next
            state.counter++
            if (countEpoch) epochMessages++
            return header + packet.nonce + packet.ciphertextAndTag
        } finally {
            messageKey.fill(0)
        }
    }

    // ------------------------------------------------------------------ open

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

        // Try pending (confirmation / first new-epoch packet), then current,
        // then previous epoch for packets already in flight at the switch.
        // Only the state that authenticates commits.
        val candidates = ArrayList<Pair<RecvState, Boolean>>()
        pending?.newRecv?.let { candidates += it to true }
        candidates += recv to false
        prevRecv?.let { candidates += it to false }
        var lastFailure: SessionFailure? = null
        for ((state, isPending) in candidates) {
            try {
                val plaintext = openWith(state, counter, aad, packet)
                if (isPending) switchToPending() else if (state === recv) epochMessages++
                return OpenedMessage(messageId, counter, plaintext)
            } catch (error: SessionFailure) {
                lastFailure = error
            }
        }
        throw lastFailure ?: SessionFailure(SessionFailureReason.AUTHENTICATION_FAILED)
    }

    private fun openWith(state: RecvState, counter: Long, aad: ByteArray, packet: KalynaGcm.Packet): ByteArray {
        // Older counter -> must be a stored skipped key, otherwise it is a replay.
        if (counter < state.next) {
            val stored = state.skipped[counter] ?: fail(SessionFailureReason.REPLAY)
            val plaintext = decrypt(stored, aad, packet)
            state.skipped.remove(counter)?.fill(0)
            return plaintext
        }
        // Current or future counter -> derive on a copy, commit only after authentication.
        if (counter - state.next > MAX_SKIP) fail(SessionFailureReason.TOO_FAR_AHEAD)
        var chain = state.key.copyOf()
        val newSkipped = ArrayList<Pair<Long, ByteArray>>()
        for (index in state.next until counter) {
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
            state.key.fill(0)
            state.key = chainAfter
            state.next = counter + 1
            for ((index, key) in newSkipped) state.skipped[index] = key
            while (state.skipped.size > MAX_SKIP) {
                val oldest = state.skipped.keys.first()
                state.skipped.remove(oldest)?.fill(0)
            }
            return plaintext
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
        send.key.fill(0)
        recv.wipe()
        prevRecv?.wipe(); prevRecv = null
        pending?.wipe(); pending = null
        root.fill(0)
        mailboxSecret.fill(0)
        lastAcceptPayload = null
        confirmTranscript = null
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
            val f = Wire.split(data, maxFields = 17, maxFieldBytes = 16 * 1024)
            if ((f.size != 9 && f.size != 17) || f[0].size != ID_BYTES || f[1].size != 64 || f[2].size != 64 ||
                f[3].size != 32 || f[4].size != 1 || f[5].size != 8 || f[6].size != 8 || f[7].size != 8 ||
                f[8].size % 72 != 0 || f[8].size / 72 > MAX_SKIP
            ) throw SessionFailure(SessionFailureReason.MALFORMED)
            val createdAt = Wire.toLong(f[5])
            val sendCounter = Wire.toLong(f[6])
            val receiveNext = Wire.toLong(f[7])
            if (createdAt <= 0 || sendCounter < 0 || receiveNext < 0) {
                throw SessionFailure(SessionFailureReason.MALFORMED)
            }
            // 9-field exports are phase 4A sessions: migrate with a legacy
            // root both sides derive identically, epoch 0, ratchet from there.
            val rootKey = if (f.size == 17) {
                if (f[9].size != 8 || f[10].size != 64 || f[11].size != 8 || f[12].size != 8) {
                    throw SessionFailure(SessionFailureReason.MALFORMED)
                }
                f[10]
            } else ByteArray(64)
            val session = Session(f[0], f[1], f[2], f[3], f[4][0].toInt() == 1, createdAt, policy, clock, rootKey)
            session.send.counter = sendCounter
            session.recv.next = receiveNext
            fillSkipped(session.recv, f[8])
            if (f.size == 17) {
                session.epoch = Wire.toLong(f[9])
                session.epochStartedAt = Wire.toLong(f[11])
                session.epochMessages = Wire.toLong(f[12])
                if (session.epoch < 0 || session.epochStartedAt <= 0 || session.epochMessages < 0) {
                    throw SessionFailure(SessionFailureReason.MALFORMED)
                }
                if (f[13].isNotEmpty()) session.prevRecv = parseRecv(f[13])
                if (f[14].isNotEmpty()) session.pending = parsePending(f[14])
                if (f[15].isNotEmpty()) {
                    if (f[15].size != 64) throw SessionFailure(SessionFailureReason.MALFORMED)
                    session.confirmTranscript = f[15]
                }
                if (f[16].isNotEmpty()) {
                    val a = Wire.split(f[16], maxFields = 2, maxFieldBytes = KEM_BYTES + 64)
                    if (a.size != 2 || a[0].size != 8) throw SessionFailure(SessionFailureReason.MALFORMED)
                    session.lastAcceptEpoch = Wire.toLong(a[0])
                    session.lastAcceptPayload = a[1]
                }
            }
            return session
        }

        private fun fillSkipped(state: RecvState, bytes: ByteArray) {
            var pos = 0
            while (pos + 72 <= bytes.size) {
                val counter = Wire.toLong(bytes.copyOfRange(pos, pos + 8))
                if (counter < 0 || counter >= state.next) throw SessionFailure(SessionFailureReason.MALFORMED)
                state.skipped[counter] = bytes.copyOfRange(pos + 8, pos + 72)
                pos += 72
            }
        }

        private fun parseRecv(data: ByteArray): RecvState {
            val f = Wire.split(data, maxFields = 3, maxFieldBytes = 72 * MAX_SKIP)
            if (f.size != 3 || f[0].size != 64 || f[1].size != 8 || f[2].size % 72 != 0 ||
                f[2].size / 72 > MAX_SKIP
            ) throw SessionFailure(SessionFailureReason.MALFORMED)
            val state = RecvState(f[0], Wire.toLong(f[1]))
            if (state.next < 0) throw SessionFailure(SessionFailureReason.MALFORMED)
            fillSkipped(state, f[2])
            return state
        }

        private fun parsePending(data: ByteArray): Pending {
            val f = Wire.split(data, maxFields = 9, maxFieldBytes = 16 * 1024)
            if (f.size != 9 || f[0].size != 8 || f[1].size != 8 || f[2].size != 1) {
                throw SessionFailure(SessionFailureReason.MALFORMED)
            }
            val pending = Pending(
                Wire.toLong(f[0]), Wire.toLong(f[1]), f[2][0].toInt() == 1,
                f[3].takeIf { it.isNotEmpty() }, f[4].takeIf { it.isNotEmpty() }, f[5]
            )
            if (pending.epoch < 1 || pending.createdAt <= 0) {
                throw SessionFailure(SessionFailureReason.MALFORMED)
            }
            if (f[6].isNotEmpty()) {
                if (f[6].size != 64) throw SessionFailure(SessionFailureReason.MALFORMED)
                pending.newRoot = f[6]
            }
            if (f[7].isNotEmpty()) {
                val s = Wire.split(f[7], maxFields = 2, maxFieldBytes = 64)
                if (s.size != 2 || s[0].size != 64 || s[1].size != 8) {
                    throw SessionFailure(SessionFailureReason.MALFORMED)
                }
                pending.newSend = SendState(s[0], Wire.toLong(s[1]))
            }
            if (f[8].isNotEmpty()) pending.newRecv = parseRecv(f[8])
            return pending
        }

        private fun legacyRoot(sessionId: ByteArray, mailboxSecret: ByteArray): ByteArray =
            Hkdf.sha512(mailboxSecret, sessionId, Wire.ascii("NEXUS/v3/legacy-root"), 64)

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
        /** Epoch ratchet cadence: whichever comes first. */
        const val REKEY_AFTER_MESSAGES = 100L
        const val REKEY_AFTER_MILLIS = 24L * 60 * 60 * 1000
        const val PENDING_TTL_MILLIS = 7L * 24 * 60 * 60 * 1000
        private const val KEM_BYTES = 1568
        private const val CONFIRM_ROLE: Byte = 1
        private const val ACK_ROLE: Byte = 2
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
