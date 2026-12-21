package org.nexus.p2p.session

import java.security.MessageDigest
import java.security.SecureRandom
import org.bouncycastle.crypto.params.X25519PrivateKeyParameters
import org.bouncycastle.crypto.params.X25519PublicKeyParameters
import org.nexus.p2p.domain.MessagePolicy
import org.nexus.p2p.security.CryptoFailure
import org.nexus.p2p.security.Hkdf
import org.nexus.p2p.security.IdentityVerifier
import org.nexus.p2p.security.KalynaGcm
import org.nexus.p2p.security.LocalIdentity
import org.nexus.p2p.security.MlKem1024
import org.nexus.p2p.security.Wire

/**
 * Public prekeys published (e.g. inside the contact QR); signed by the owner's identity key.
 *
 * Phase 4A bundle (v2): generation, issued-at, expiry (max 14 days) and a random
 * bundle id are inside the identity signature, so an old bundle cannot be
 * replayed as current and an initiation names the exact bundle it used.
 * Legacy v1 bundles (no generation/expiry) still parse so stored contacts keep
 * their history, but [isUsableAt] is always false for them: no new session may
 * start against a bundle that never expires.
 */
class PrekeyBundle(
    val identityKey: ByteArray,
    val kemPublicKey: ByteArray,
    val x25519PublicKey: ByteArray,
    val signature: ByteArray,
    val generation: Long = 0,
    val issuedAtMillis: Long = 0,
    val expiresAtMillis: Long = 0,
    val bundleId: ByteArray = ByteArray(0)
) {
    val isLegacy: Boolean get() = generation < 1

    internal fun signedBytes(): ByteArray = if (isLegacy) {
        signedBytes(identityKey, kemPublicKey, x25519PublicKey)
    } else {
        Wire.concat(
            Wire.ascii("NEXUS/v2/prekey"), identityKey, kemPublicKey, x25519PublicKey,
            Wire.longBytes(generation), Wire.longBytes(issuedAtMillis),
            Wire.longBytes(expiresAtMillis), bundleId
        )
    }

    fun isAuthentic(): Boolean = IdentityVerifier.verify(identityKey, signedBytes(), signature)

    /** Short-lived and current at [nowMillis] (5 minutes of clock skew allowed). */
    fun isUsableAt(nowMillis: Long): Boolean =
        !isLegacy && bundleId.size == ID_BYTES &&
            issuedAtMillis <= nowMillis + MAX_FUTURE_MILLIS &&
            expiresAtMillis > nowMillis &&
            expiresAtMillis - issuedAtMillis in 1..LIFETIME_MILLIS

    fun toBytes(): ByteArray = if (isLegacy) {
        Wire.concat(identityKey, kemPublicKey, x25519PublicKey, signature)
    } else {
        Wire.concat(
            identityKey, kemPublicKey, x25519PublicKey,
            Wire.longBytes(generation), Wire.longBytes(issuedAtMillis),
            Wire.longBytes(expiresAtMillis), bundleId, signature
        )
    }

    companion object {
        // ML-KEM-1024 encapsulation key is 1568 bytes; Ed25519/X25519 keys 32, signature 64.
        const val KEM_PUBLIC_BYTES = 1568
        const val ID_BYTES = 16
        const val LIFETIME_MILLIS = 14L * 24 * 3600 * 1000
        const val MAX_FUTURE_MILLIS = 5L * 60 * 1000

        fun fromBytes(data: ByteArray): PrekeyBundle {
            val f = Wire.split(data, maxFields = 8, maxFieldBytes = KEM_PUBLIC_BYTES)
            if (f.size == 8) {
                if (f[0].size != 32 || f[1].size != KEM_PUBLIC_BYTES || f[2].size != 32 ||
                    f[3].size != 8 || f[4].size != 8 || f[5].size != 8 ||
                    f[6].size != ID_BYTES || f[7].size != 64
                ) throw SessionFailure(SessionFailureReason.MALFORMED)
                val bundle = PrekeyBundle(
                    f[0], f[1], f[2], f[7],
                    Wire.toLong(f[3]), Wire.toLong(f[4]), Wire.toLong(f[5]), f[6]
                )
                if (bundle.generation < 1 || bundle.expiresAtMillis <= bundle.issuedAtMillis ||
                    bundle.expiresAtMillis - bundle.issuedAtMillis > LIFETIME_MILLIS
                ) throw SessionFailure(SessionFailureReason.MALFORMED)
                return bundle
            }
            if (f.size != 4 || f[0].size != 32 || f[1].size != KEM_PUBLIC_BYTES ||
                f[2].size != 32 || f[3].size != 64
            ) throw SessionFailure(SessionFailureReason.MALFORMED)
            return PrekeyBundle(f[0], f[1], f[2], f[3])
        }

        internal fun signedBytes(identityKey: ByteArray, kem: ByteArray, x25519: ByteArray): ByteArray =
            Wire.concat(Wire.ascii("NEXUS/v1/prekey"), identityKey, kem, x25519)
    }
}

/** Private half of a [PrekeyBundle]. Keep it only in Keystore-protected storage. */
class LocalPrekeys internal constructor(
    val bundle: PrekeyBundle,
    internal val kemPrivateKey: ByteArray,
    internal val x25519Private: X25519PrivateKeyParameters
) {
    fun clear() {
        kemPrivateKey.fill(0)
        // Best effort: Bouncy Castle may hand back a copy of the X25519
        // private key, so this wipe is defence in depth, not a guarantee.
        runCatching { x25519Private.encoded.fill(0) }
    }

    fun toBytes(): ByteArray = Wire.concat(bundle.toBytes(), kemPrivateKey, x25519Private.encoded)

    companion object {
        fun fromBytes(data: ByteArray): LocalPrekeys {
            val f = Wire.split(data)
            if (f.size != 3) throw SessionFailure(SessionFailureReason.MALFORMED)
            return LocalPrekeys(PrekeyBundle.fromBytes(f[0]), f[1], X25519PrivateKeyParameters(f[2], 0))
        }
    }
}

/**
 * First message of a session, sent by the initiator. Names the exact prekey
 * bundle used.
 *
 * Phase 5D (sealed sender): the initiator identity, creation time and the
 * initiation signature no longer travel in clear. They are inside
 * [sealedCiphertext], an AEAD envelope keyed from the same ML-KEM-1024 +
 * X25519 secrets as the session (separate HKDF label), bound as AAD to the
 * bundle id/generation and the ephemeral/KEM values. A relay or LAN observer
 * sees only the recipient bundle it was addressed to — which the mailbox tag
 * already revealed — not who opened the session. The old clear format is not
 * parsed at all: no dual trust in a format that leaks the sender.
 */
class Initiation(
    val ephemeralX25519: ByteArray,
    val kemCiphertext: ByteArray,
    val bundleGeneration: Long,
    val bundleId: ByteArray,
    val sealedNonce: ByteArray,
    val sealedCiphertext: ByteArray
) {
    fun toBytes(): ByteArray = Wire.concat(
        ephemeralX25519, kemCiphertext, Wire.longBytes(bundleGeneration),
        bundleId, sealedNonce, sealedCiphertext
    )

    companion object {
        // Envelope plaintext is identity(32) + createdAt(8) + signature(64),
        // length-prefixed and framed to 128 bytes; plus the 64-byte tag.
        const val SEALED_BYTES = 192

        fun fromBytes(data: ByteArray): Initiation {
            // ML-KEM-1024 ciphertext is 1568 bytes; ephemeral 32, nonce 64.
            val f = try {
                Wire.split(data, maxFields = 6, maxFieldBytes = PrekeyBundle.KEM_PUBLIC_BYTES)
            } catch (error: CryptoFailure) {
                throw SessionFailure(SessionFailureReason.MALFORMED)
            }
            if (f.size != 6 || f[0].size != 32 ||
                f[1].size != PrekeyBundle.KEM_PUBLIC_BYTES || f[2].size != 8 ||
                f[3].size != PrekeyBundle.ID_BYTES || f[4].size != KalynaGcm.NONCE_BYTES ||
                f[5].size != SEALED_BYTES
            ) throw SessionFailure(SessionFailureReason.MALFORMED)
            return Initiation(f[0], f[1], Wire.toLong(f[2]), f[3], f[4], f[5])
        }
    }
}

/** Result of accepting a sealed initiation: the sender is known only now. */
class AcceptedInitiation(
    val session: Session,
    val identityKey: ByteArray,
    val createdAtMillis: Long
)

/**
 * Hybrid session establishment: ML-KEM-1024 + X25519, bound to the Ed25519 identities.
 * The root secret is derived from both shared secrets, so breaking only one of them is not enough.
 *
 * The caller MUST compare [org.nexus.p2p.security.IdentityVerifier.fingerprint] of the peer
 * out of band (or have it pinned) — this class only proves the keys belong to that identity.
 */
object HybridHandshake {
    /** Initiations older than this are rejected even if correctly signed. */
    const val MAX_INIT_AGE_MILLIS = 72L * 3600 * 1000
    /** A just-expired bundle still accepts initiations created while it was valid. */
    const val BUNDLE_GRACE_MILLIS = 48L * 3600 * 1000
    private val random = SecureRandom()

    fun createPrekeys(
        identity: LocalIdentity,
        generation: Long = 1,
        clock: () -> Long = System::currentTimeMillis
    ): LocalPrekeys {
        require(generation >= 1) { "Prekey generation must be positive." }
        val kem = MlKem1024.generateKeyPair()
        val x = X25519PrivateKeyParameters(random)
        val xPublic = x.generatePublicKey().encoded
        val issuedAt = clock()
        val unsigned = PrekeyBundle(
            identity.signingPublicKey, kem.publicKey, xPublic, ByteArray(64),
            generation, issuedAt, issuedAt + PrekeyBundle.LIFETIME_MILLIS,
            ByteArray(PrekeyBundle.ID_BYTES).also(random::nextBytes)
        )
        val bundle = PrekeyBundle(
            unsigned.identityKey, unsigned.kemPublicKey, unsigned.x25519PublicKey,
            identity.sign(unsigned.signedBytes()),
            unsigned.generation, unsigned.issuedAtMillis, unsigned.expiresAtMillis, unsigned.bundleId
        )
        return LocalPrekeys(bundle, kem.privateKey, x)
    }

    fun initiate(
        identity: LocalIdentity,
        remote: PrekeyBundle,
        policy: MessagePolicy = MessagePolicy(),
        clock: () -> Long = System::currentTimeMillis
    ): Pair<Initiation, Session> {
        if (!remote.isAuthentic()) throw SessionFailure(SessionFailureReason.BAD_SIGNATURE)
        val now = clock()
        if (!remote.isUsableAt(now)) throw SessionFailure(SessionFailureReason.SESSION_EXPIRED)
        val ephemeral = X25519PrivateKeyParameters(random)
        val ephemeralPublic = ephemeral.generatePublicKey().encoded
        val encapsulation = MlKem1024.encapsulate(remote.kemPublicKey)
        val dh = ByteArray(32)
        try {
            try {
                ephemeral.generateSecret(X25519PublicKeyParameters(remote.x25519PublicKey, 0), dh, 0)
            } catch (error: IllegalStateException) {
                // Bouncy Castle rejects small-order X25519 points this way.
                throw SessionFailure(SessionFailureReason.MALFORMED, error)
            }
            if (dh.all { it == 0.toByte() }) throw SessionFailure(SessionFailureReason.MALFORMED)
            val transcript = transcript(remote, identity.signingPublicKey, ephemeralPublic, encapsulation.ciphertext, now)
            val signature = identity.sign(initiationSigned(transcript))
            val session = deriveSession(encapsulation.sharedSecret, dh, transcript, true, now, policy, clock)
            // Phase 5D: seal identity + time + signature for the recipient.
            val coreHash = sealedCoreHash(remote, ephemeralPublic, encapsulation.ciphertext)
            val envelopeKey = envelopeKey(encapsulation.sharedSecret, dh, coreHash)
            val sealed = try {
                KalynaGcm.encrypt(
                    envelopeKey, coreHash,
                    Wire.concat(identity.signingPublicKey, Wire.longBytes(now), signature)
                )
            } finally {
                envelopeKey.fill(0)
            }
            return Initiation(
                ephemeralPublic, encapsulation.ciphertext,
                remote.generation, remote.bundleId, sealed.nonce, sealed.ciphertextAndTag
            ) to session
        } finally {
            dh.fill(0)
            encapsulation.clear()
        }
    }

    fun accept(
        prekeys: LocalPrekeys,
        initiation: Initiation,
        policy: MessagePolicy = MessagePolicy(),
        clock: () -> Long = System::currentTimeMillis
    ): Session = acceptDetailed(prekeys, initiation, policy, clock).session

    fun acceptDetailed(
        prekeys: LocalPrekeys,
        initiation: Initiation,
        policy: MessagePolicy = MessagePolicy(),
        clock: () -> Long = System::currentTimeMillis
    ): AcceptedInitiation {
        val now = clock()
        // The initiation must name this exact bundle, and the bundle must not
        // be past its in-flight grace. (Usability at creation time is checked
        // after opening the envelope, which carries the creation time.)
        if (initiation.bundleGeneration != prekeys.bundle.generation ||
            !initiation.bundleId.contentEquals(prekeys.bundle.bundleId) ||
            prekeys.bundle.expiresAtMillis <= now - BUNDLE_GRACE_MILLIS
        ) throw SessionFailure(SessionFailureReason.BAD_SIGNATURE)
        val dh = ByteArray(32)
        val kemSecret: ByteArray
        try {
            kemSecret = MlKem1024.decapsulate(prekeys.kemPrivateKey, initiation.kemCiphertext)
            try {
                prekeys.x25519Private.generateSecret(
                    X25519PublicKeyParameters(initiation.ephemeralX25519, 0), dh, 0
                )
            } catch (error: IllegalStateException) {
                throw SessionFailure(SessionFailureReason.MALFORMED, error)
            }
            if (dh.all { it == 0.toByte() }) throw SessionFailure(SessionFailureReason.MALFORMED)
        } catch (error: SessionFailure) {
            dh.fill(0)
            throw error
        } catch (error: CryptoFailure) {
            dh.fill(0)
            throw SessionFailure(SessionFailureReason.MALFORMED, error)
        } catch (error: Exception) {
            dh.fill(0)
            throw SessionFailure(SessionFailureReason.MALFORMED, error)
        }
        try {
            // Open the sealed sender envelope before trusting anything in it.
            val coreHash = sealedCoreHash(prekeys.bundle, initiation.ephemeralX25519, initiation.kemCiphertext)
            val envelopeKey = envelopeKey(kemSecret, dh, coreHash)
            val inner = try {
                KalynaGcm.decrypt(
                    envelopeKey, coreHash,
                    KalynaGcm.Packet(initiation.sealedNonce, initiation.sealedCiphertext)
                )
            } catch (error: CryptoFailure) {
                throw SessionFailure(SessionFailureReason.BAD_SIGNATURE, error)
            } finally {
                envelopeKey.fill(0)
            }
            val f = try {
                Wire.split(inner, maxFields = 3, maxFieldBytes = 64)
            } catch (error: CryptoFailure) {
                throw SessionFailure(SessionFailureReason.MALFORMED, error)
            }
            if (f.size != 3 || f[0].size != 32 || f[1].size != 8 || f[2].size != 64) {
                throw SessionFailure(SessionFailureReason.MALFORMED)
            }
            val identityKey = f[0]
            val createdAtMillis = Wire.toLong(f[1])
            val signature = f[2]
            // Freshness: small future skew, at most 72 h old. A captured
            // initiation replayed later is rejected here and by the caller's
            // persistent seen-hash registry.
            if (createdAtMillis > now + PrekeyBundle.MAX_FUTURE_MILLIS ||
                createdAtMillis < now - MAX_INIT_AGE_MILLIS
            ) throw SessionFailure(SessionFailureReason.MESSAGE_EXPIRED)
            if (!prekeys.bundle.isUsableAt(createdAtMillis)) {
                throw SessionFailure(SessionFailureReason.BAD_SIGNATURE)
            }
            val transcript = transcript(
                prekeys.bundle, identityKey, initiation.ephemeralX25519,
                initiation.kemCiphertext, createdAtMillis
            )
            if (!IdentityVerifier.verify(identityKey, initiationSigned(transcript), signature)) {
                throw SessionFailure(SessionFailureReason.BAD_SIGNATURE)
            }
            val session = deriveSession(kemSecret, dh, transcript, false, createdAtMillis, policy, clock)
            return AcceptedInitiation(session, identityKey, createdAtMillis)
        } finally {
            dh.fill(0)
            kemSecret.fill(0)
        }
    }

    /** AAD/salt binding the envelope to bundle, ephemeral and KEM ciphertext. */
    private fun sealedCoreHash(responder: PrekeyBundle, ephemeral: ByteArray, kemCt: ByteArray): ByteArray =
        MessageDigest.getInstance("SHA-512").digest(
            Wire.concat(
                Wire.ascii("NEXUS/v3/sealed-sender"), responder.bundleId,
                Wire.longBytes(responder.generation), ephemeral, kemCt
            )
        )

    private fun envelopeKey(kemSecret: ByteArray, dh: ByteArray, coreHash: ByteArray): ByteArray {
        val ikm = kemSecret + dh
        return try {
            Hkdf.sha512(ikm, coreHash, Wire.ascii("NEXUS/v3/sealed-sender-key"), KalynaGcm.KEY_BYTES)
        } finally {
            ikm.fill(0)
        }
    }

    private fun transcript(
        responder: PrekeyBundle, initiatorKey: ByteArray, ephemeral: ByteArray, kemCt: ByteArray, createdAt: Long
    ): ByteArray = MessageDigest.getInstance("SHA-512").digest(
        Wire.concat(
            Wire.ascii("NEXUS/v3/transcript"), responder.toBytes(), initiatorKey,
            ephemeral, kemCt, Wire.longBytes(createdAt),
            Wire.longBytes(responder.generation), responder.bundleId
        )
    )

    private fun initiationSigned(transcript: ByteArray) =
        Wire.concat(Wire.ascii("NEXUS/v3/init-sealed"), transcript)

    private fun deriveSession(
        kemSecret: ByteArray, dh: ByteArray, transcript: ByteArray, initiator: Boolean,
        createdAt: Long, policy: MessagePolicy, clock: () -> Long
    ): Session {
        val ikm = kemSecret + dh
        // Phase 4B: v3 root material also yields the epoch-ratchet root key.
        val material = Hkdf.sha512(ikm, transcript, Wire.ascii("NEXUS/v3/root"), 64 + 64 + Session.ID_BYTES + 32 + 64)
        ikm.fill(0)
        val chainA = material.copyOfRange(0, 64)
        val chainB = material.copyOfRange(64, 128)
        val sessionId = material.copyOfRange(128, 128 + Session.ID_BYTES)
        val mailboxSecret = material.copyOfRange(128 + Session.ID_BYTES, 128 + Session.ID_BYTES + 32)
        val rootKey = material.copyOfRange(128 + Session.ID_BYTES + 32, 128 + Session.ID_BYTES + 32 + 64)
        material.fill(0)
        return Session(
            sessionId,
            sendChain = if (initiator) chainA else chainB,
            receiveChain = if (initiator) chainB else chainA,
            mailboxSecret = mailboxSecret,
            initiator = initiator,
            createdAtMillis = createdAt,
            policy = policy,
            clock = clock,
            rootKey = rootKey
        )
    }
}
