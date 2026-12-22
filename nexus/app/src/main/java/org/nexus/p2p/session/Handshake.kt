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
 * Prekeys publicas publicadas (p. ej. dentro del QR de contacto); firmadas con la clave de identidad del dueño.
 *
 * Bundle de la fase 4A (v2): la generacion, cuando se emitio, la caducidad (maximo 14 dias) y un id de
 * bundle aleatorio van dentro de la firma de identidad, asi un bundle viejo no se puede
 * reproducir como si fuera el actual y una iniciacion nombra el bundle exacto que uso.
 * Los bundles v1 viejos (sin generacion/caducidad) todabia se parsean para que los contactos guardados conserven
 * su historial, pero [isUsableAt] siempre es false para ellos: ninguna sesion nueva puede
 * empezar contra un bundle que no caduca nunca.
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

    /** De vida corta y vigente en [nowMillis] (se permiten 5 minutos de desfase de reloj). */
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
        // La clave de encapsulacion ML-KEM-1024 son 1568 bytes; las claves Ed25519/X25519 32, la firma 64.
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

/** Mitad privada de un [PrekeyBundle]. Guardarla solo en almacenamiento protejido por Keystore. */
class LocalPrekeys internal constructor(
    val bundle: PrekeyBundle,
    internal val kemPrivateKey: ByteArray,
    internal val x25519Private: X25519PrivateKeyParameters
) {
    fun clear() {
        kemPrivateKey.fill(0)
        // Lo mejor que se puede: Bouncy Castle igual devuelve una copia de la clave privada
        // X25519, asi que este borrado es defensa en profundidad, no una garantia.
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
 * Primer mensaje de una sesion, lo manda el iniciador. Nombra el bundle de prekeys
 * exacto que se a usado.
 *
 * Fase 5D (sealed sender): la identidad del iniciador, la hora de creacion y la
 * firma de la iniciacion ya no viajan en claro. Van dentro de
 * [sealedCiphertext], un sobre AEAD con clave sacada de los mismos secretos ML-KEM-1024 +
 * X25519 de la sesion (etiqueta HKDF aparte), atado como AAD al
 * id/generacion del bundle y a los valores efimero/KEM. Un relay o alguien mirando la LAN
 * solo ve el bundle destinatario al que iba — que el tag del buzon
 * ya enseñaba — no quien a abierto la sesion. El formato viejo en claro ni se
 * parsea: nada de confiar en dos formatos si uno filtra quien manda.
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
        // El texto plano del sobre es identity(32) + createdAt(8) + signature(64),
        // con prefijo de longitud y encuadrado a 128 bytes; mas el tag de 64 bytes.
        const val SEALED_BYTES = 192

        fun fromBytes(data: ByteArray): Initiation {
            // El ciphertext ML-KEM-1024 son 1568 bytes; el efimero 32, el nonce 64.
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

/** Resultado de aceptar una iniciacion sellada: el que manda solo se conoce ahora. */
class AcceptedInitiation(
    val session: Session,
    val identityKey: ByteArray,
    val createdAtMillis: Long
)

/**
 * Establecimiento de sesion hibrida: ML-KEM-1024 + X25519, atado a las identidades Ed25519.
 * El secreto raiz se deriva de los dos secretos compartidos, asi que romper solo uno no basta.
 *
 * Quien llama TIENE que comparar [org.nexus.p2p.security.IdentityVerifier.fingerprint] del otro
 * por otro canal (o tenerla fijada) — esta clase solo demuestra que las claves son de esa identidad.
 */
object HybridHandshake {
    /** Las iniciaciones mas viejas que esto se rechazan aunque esten bien firmadas. */
    const val MAX_INIT_AGE_MILLIS = 72L * 3600 * 1000
    /** Un bundle recien caducado todabia acepta iniciaciones creadas cuando era valido. */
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
                // Bouncy Castle rechaza asi los puntos X25519 de orden pequeño.
                throw SessionFailure(SessionFailureReason.MALFORMED, error)
            }
            if (dh.all { it == 0.toByte() }) throw SessionFailure(SessionFailureReason.MALFORMED)
            val transcript = transcript(remote, identity.signingPublicKey, ephemeralPublic, encapsulation.ciphertext, now)
            val signature = identity.sign(initiationSigned(transcript))
            val session = deriveSession(encapsulation.sharedSecret, dh, transcript, true, now, policy, clock)
            // Fase 5D: sellar identidad + hora + firma para el destinatario.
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
        // La iniciacion tiene que nombrar este bundle exacto, y el bundle no puede
        // estar pasado de su gracia en vuelo. (Que fuera usable al crearse se comprueba
        // despues de abrir el sobre, que es el que lleva la hora de creacion.)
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
            // Abrir el sobre sealed sender antes de confiar en nada de lo que trae.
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
            // Frescura: poco desfase hacia el futuro, como mucho 72 h de viejo. Una iniciacion
            // capturada y reproducida luego se rechaza aqui y tambien por el registro persistente
            // de hashes vistos de quien llama.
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

    /** AAD/salt que ata el sobre al bundle, al efimero y al ciphertext KEM. */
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
        // Fase 4B: el material raiz v3 tambien da la clave raiz del ratchet de epoch.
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
