package org.nexus.p2p.session

import java.security.MessageDigest
import java.security.SecureRandom
import org.bouncycastle.crypto.params.X25519PrivateKeyParameters
import org.bouncycastle.crypto.params.X25519PublicKeyParameters
import org.nexus.p2p.domain.MessagePolicy
import org.nexus.p2p.security.CryptoFailure
import org.nexus.p2p.security.Hkdf
import org.nexus.p2p.security.IdentityVerifier
import org.nexus.p2p.security.LocalIdentity
import org.nexus.p2p.security.MlKem1024
import org.nexus.p2p.security.Wire

/** Public prekeys published (e.g. inside the contact QR); signed by the owner's identity key. */
class PrekeyBundle(
    val identityKey: ByteArray,
    val kemPublicKey: ByteArray,
    val x25519PublicKey: ByteArray,
    val signature: ByteArray
) {
    internal fun signedBytes(): ByteArray = signedBytes(identityKey, kemPublicKey, x25519PublicKey)

    fun isAuthentic(): Boolean = IdentityVerifier.verify(identityKey, signedBytes(), signature)

    fun toBytes(): ByteArray = Wire.concat(identityKey, kemPublicKey, x25519PublicKey, signature)

    companion object {
        // ML-KEM-1024 encapsulation key is 1568 bytes; Ed25519/X25519 keys 32, signature 64.
        const val KEM_PUBLIC_BYTES = 1568

        fun fromBytes(data: ByteArray): PrekeyBundle {
            val f = Wire.split(data, maxFields = 4, maxFieldBytes = KEM_PUBLIC_BYTES)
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
    fun clear() = kemPrivateKey.fill(0)

    fun toBytes(): ByteArray = Wire.concat(bundle.toBytes(), kemPrivateKey, x25519Private.encoded)

    companion object {
        fun fromBytes(data: ByteArray): LocalPrekeys {
            val f = Wire.split(data)
            if (f.size != 3) throw SessionFailure(SessionFailureReason.MALFORMED)
            return LocalPrekeys(PrekeyBundle.fromBytes(f[0]), f[1], X25519PrivateKeyParameters(f[2], 0))
        }
    }
}

/** First message of a session, sent by the initiator. */
class Initiation(
    val identityKey: ByteArray,
    val ephemeralX25519: ByteArray,
    val kemCiphertext: ByteArray,
    val createdAtMillis: Long,
    val signature: ByteArray
) {
    fun toBytes(): ByteArray = Wire.concat(
        identityKey, ephemeralX25519, kemCiphertext, Wire.longBytes(createdAtMillis), signature
    )

    companion object {
        fun fromBytes(data: ByteArray): Initiation {
            // ML-KEM-1024 ciphertext is 1568 bytes; identity/ephemeral 32, signature 64.
            val f = Wire.split(data, maxFields = 5, maxFieldBytes = PrekeyBundle.KEM_PUBLIC_BYTES)
            if (f.size != 5 || f[0].size != 32 || f[1].size != 32 ||
                f[2].size != PrekeyBundle.KEM_PUBLIC_BYTES || f[3].size != 8 || f[4].size != 64
            ) throw SessionFailure(SessionFailureReason.MALFORMED)
            return Initiation(f[0], f[1], f[2], Wire.toLong(f[3]), f[4])
        }
    }
}

/**
 * Hybrid session establishment: ML-KEM-1024 + X25519, bound to the Ed25519 identities.
 * The root secret is derived from both shared secrets, so breaking only one of them is not enough.
 *
 * The caller MUST compare [org.nexus.p2p.security.IdentityVerifier.fingerprint] of the peer
 * out of band (or have it pinned) — this class only proves the keys belong to that identity.
 */
object HybridHandshake {
    private val random = SecureRandom()

    fun createPrekeys(identity: LocalIdentity): LocalPrekeys {
        val kem = MlKem1024.generateKeyPair()
        val x = X25519PrivateKeyParameters(random)
        val xPublic = x.generatePublicKey().encoded
        val signature = identity.sign(
            PrekeyBundle.signedBytes(identity.signingPublicKey, kem.publicKey, xPublic)
        )
        return LocalPrekeys(
            PrekeyBundle(identity.signingPublicKey, kem.publicKey, xPublic, signature),
            kem.privateKey,
            x
        )
    }

    fun initiate(
        identity: LocalIdentity,
        remote: PrekeyBundle,
        policy: MessagePolicy = MessagePolicy(),
        clock: () -> Long = System::currentTimeMillis
    ): Pair<Initiation, Session> {
        if (!remote.isAuthentic()) throw SessionFailure(SessionFailureReason.BAD_SIGNATURE)
        val now = clock()
        val ephemeral = X25519PrivateKeyParameters(random)
        val ephemeralPublic = ephemeral.generatePublicKey().encoded
        val encapsulation = MlKem1024.encapsulate(remote.kemPublicKey)
        val dh = ByteArray(32)
        try {
            ephemeral.generateSecret(X25519PublicKeyParameters(remote.x25519PublicKey, 0), dh, 0)
            val transcript = transcript(remote, identity.signingPublicKey, ephemeralPublic, encapsulation.ciphertext, now)
            val signature = identity.sign(initiationSigned(transcript))
            val session = deriveSession(encapsulation.sharedSecret, dh, transcript, true, now, policy, clock)
            return Initiation(identity.signingPublicKey, ephemeralPublic, encapsulation.ciphertext, now, signature) to session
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
    ): Session {
        val transcript = transcript(
            prekeys.bundle, initiation.identityKey, initiation.ephemeralX25519,
            initiation.kemCiphertext, initiation.createdAtMillis
        )
        if (!IdentityVerifier.verify(initiation.identityKey, initiationSigned(transcript), initiation.signature)) {
            throw SessionFailure(SessionFailureReason.BAD_SIGNATURE)
        }
        val dh = ByteArray(32)
        val kemSecret: ByteArray
        try {
            kemSecret = MlKem1024.decapsulate(prekeys.kemPrivateKey, initiation.kemCiphertext)
            prekeys.x25519Private.generateSecret(
                X25519PublicKeyParameters(initiation.ephemeralX25519, 0), dh, 0
            )
        } catch (error: CryptoFailure) {
            throw SessionFailure(SessionFailureReason.MALFORMED, error)
        } catch (error: Exception) {
            throw SessionFailure(SessionFailureReason.MALFORMED, error)
        }
        try {
            return deriveSession(kemSecret, dh, transcript, false, initiation.createdAtMillis, policy, clock)
        } finally {
            dh.fill(0)
            kemSecret.fill(0)
        }
    }

    private fun transcript(
        responder: PrekeyBundle, initiatorKey: ByteArray, ephemeral: ByteArray, kemCt: ByteArray, createdAt: Long
    ): ByteArray = MessageDigest.getInstance("SHA-512").digest(
        Wire.concat(
            Wire.ascii("NEXUS/v1/transcript"), responder.toBytes(), initiatorKey,
            ephemeral, kemCt, Wire.longBytes(createdAt)
        )
    )

    private fun initiationSigned(transcript: ByteArray) = Wire.concat(Wire.ascii("NEXUS/v1/init"), transcript)

    private fun deriveSession(
        kemSecret: ByteArray, dh: ByteArray, transcript: ByteArray, initiator: Boolean,
        createdAt: Long, policy: MessagePolicy, clock: () -> Long
    ): Session {
        val ikm = kemSecret + dh
        val material = Hkdf.sha512(ikm, transcript, Wire.ascii("NEXUS/v1/root"), 64 + 64 + Session.ID_BYTES + 32)
        ikm.fill(0)
        val chainA = material.copyOfRange(0, 64)
        val chainB = material.copyOfRange(64, 128)
        val sessionId = material.copyOfRange(128, 128 + Session.ID_BYTES)
        val mailboxSecret = material.copyOfRange(128 + Session.ID_BYTES, 128 + Session.ID_BYTES + 32)
        material.fill(0)
        return Session(
            sessionId,
            sendChain = if (initiator) chainA else chainB,
            receiveChain = if (initiator) chainB else chainA,
            mailboxSecret = mailboxSecret,
            initiator = initiator,
            createdAtMillis = createdAt,
            policy = policy,
            clock = clock
        )
    }
}
