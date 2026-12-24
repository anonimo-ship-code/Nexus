package org.nexus.p2p.messaging

import java.security.SecureRandom
import org.nexus.p2p.domain.MessagePolicy
import org.nexus.p2p.recovery.AjustesCopias
import org.nexus.p2p.recovery.BackupManager
import org.nexus.p2p.recovery.EntornoCopias
import org.nexus.p2p.recovery.EstadoCopia
import org.nexus.p2p.recovery.EstadoVisibleCopias
import org.nexus.p2p.recovery.FuenteRestauracion
import org.nexus.p2p.recovery.NodoCopias
import org.nexus.p2p.recovery.TransporteCopias
import org.nexus.p2p.recovery.TransporteSemillaCopias
import org.nexus.p2p.security.CryptoFailure
import org.nexus.p2p.security.IdentityVerifier
import org.nexus.p2p.security.LocalIdentity
import org.nexus.p2p.security.Wire
import org.nexus.p2p.session.HybridHandshake
import org.nexus.p2p.session.Initiation
import org.nexus.p2p.session.LocalPrekeys
import org.nexus.p2p.session.Session
import org.nexus.p2p.session.SessionFailure
import org.nexus.p2p.session.SessionFailureReason
import org.nexus.p2p.storage.Vault
import org.nexus.p2p.transport.Address
import org.nexus.p2p.transport.FrameResult
import org.nexus.p2p.transport.RelayClient
import org.nexus.p2p.transport.TcpAck
import org.nexus.p2p.transport.TcpClient
import org.nexus.p2p.transport.TcpListener

/** Los callbacks corren en hilos de fondo; el codigo de la UI tiene que pasar al suyo. */
interface MessengerListener {
    fun onMessage(conversationId: String, message: ChatMessage) {}
    fun onMessageUpdated(conversationId: String, message: ChatMessage) {}
    fun onContactsChanged() {}
    fun onGroupsChanged() {}
    fun onUnknownSender(fingerprint: String) {}
    /** La tarjeta firmada de un contacto conocido a cambiado alias/rutas/prekeys; la verificacion quedo suspendida. */
    fun onContactCardChanged(contactId: String, alias: String) {}
    /** Un admin de grupo a intentado sustituir la identidad de un miembro; la actualizacion se bloqueo. */
    fun onGroupIdentityAlert(groupName: String, alias: String) {}
}

class Settings(
    var alias: String = "NEXUS",
    var listenPort: Int = 7777,
    /** Nodos relay "host:port" a los que preguntamos y que publicamos en nuestra tarjeta. */
    var relays: List<String> = emptyList(),
    /** Direcciones publicas "host:port" (con puerto abierto) publicadas en nuestra tarjeta. */
    var extraAddresses: List<String> = emptyList()
)

/**
 * Motor completo de mensajeria 1:1 y de grupos: identidad, contactos, sesiones hibridas, cola offline,
 * entrega directa por TCP con relay de reserva, recibos de entrega/lectura, grupos por epochs y copias.
 */
class Messenger(
    private val vault: Vault,
    private val localHosts: () -> List<String>,
    private val clock: () -> Long = System::currentTimeMillis,
    private val policy: MessagePolicy = MessagePolicy(),
    // Fase 7F: Vault separado para el estado de copias distribuidas, entorno
    // de red/bateria inyectado desde Android i transportes sustituibles en
    // tests. Sin Vault de copias se usa uno en memoria, como en los tests.
    vaultCopias: Vault? = null,
    entornoCopias: () -> EntornoCopias = { EntornoCopias(wifi = true, cargando = true) },
    transporteCopias: TransporteCopias? = null,
    semillaCopias: TransporteSemillaCopias? = null
) {
    var listener: MessengerListener? = null

    /** Pasa un frame a la mesh Bluetooth: (tag, ttlSeconds, frame) -> aceptado. Null mientras la mesh esta apagada. */
    @Volatile var meshPublisher: ((ByteArray, Int, ByteArray) -> Boolean)? = null
        set(value) {
            field = value
            if (::nodoCopias.isInitialized) nodoCopias.publicadorMesh = value
        }

    private lateinit var nodoCopias: NodoCopias
    private val vaultCopiasRef: Vault = vaultCopias ?: Vault(null, ByteArray(64) { 7 })
    private val entornoCopiasRef = entornoCopias
    private val transporteCopiasRef = transporteCopias
    private val semillaCopiasRef = semillaCopias

    // D3: la sesion es por par de dispositivos: contactId es la cuenta i
    // deviceKey el aparato concreto de esa cuenta (o de la mia, en copias).
    private class SessionEntry(
        val contactId: String, val deviceKey: ByteArray, val session: Session, var init: ByteArray?
    )
    private class OutboxItem(
        val contactId: String, val frame: ByteArray, val expiresAt: Long, val sessionHex: String,
        val isInit: Boolean, val conversationId: String, val chatMessageId: String,
        /** Los textos 1:1 se quedan en cola asta el recibo E2E; los frames de control no. */
        val awaitReceipt: Boolean = false,
        // D3: a k dispositivo concreto va esta copia, por donde, i su id en
        // el cable (distinto por copia; chatMessageId es el comun).
        val deviceKeyHex: String = "",
        val addresses: List<String> = emptyList(),
        val wireMessageId: String = "",
        // Etiqueta del buzon de sesion capturada al encolar. Normalmente
        // se recalcula de la sesion viva (rota por dia), pero si la sesion
        // se borra antes de depositar - el aviso de revocacion, k se
        // encola i acto seguido se corta la sesion con el revocado - sin
        // esto no ay etiqueta k calcular i el frame se keda en cola para
        // siempre sin salir nunca por el rele. Solo es el buzon, no
        // autentica nada: el frame ya va sellado.
        val mailboxTag: ByteArray = ByteArray(0)
    ) {
        @Volatile var meshedAt = 0L
        @Volatile var attempts = 0
        // Dos relojes i no mezclarlos: nextTry es el backoff local tras un
        // fallo de transporte i va con el reloj real (con el inyectado parado
        // en tests no se reintentaba nunca); receiptRetryAt es el reenvio por
        // falta de recibo E2E i va con el reloj de protocolo, como la
        // caducidad del mensaje.
        @Volatile var nextTry = 0L
        @Volatile var receiptRetryAt = 0L
        /** 0 = en cola, 1 = aceptado por TCP directo, 2 = guardado en relay/mesh. Nunca "entregado". */
        @Volatile var transportState = 0
    }
    private class PrekeySet(val createdAt: Long, val prekeys: LocalPrekeys, var deleteAfter: Long = 0)
    private class GroupRecord(var state: GroupState, var left: Boolean, var pending: Boolean = false)

    private val lock = Object()
    private val random = SecureRandom()
    private lateinit var identity: LocalIdentity
    private val prekeys = ArrayList<PrekeySet>()
    private var settings = Settings()
    private val contactMap = LinkedHashMap<String, Contact>()
    private val sessions = HashMap<String, SessionEntry>()
    private val conversations = HashMap<String, ArrayList<ChatMessage>>()
    private val groupMap = LinkedHashMap<String, GroupRecord>()
    private val outbox = ArrayList<OutboxItem>()
    // Fase D2: registro de dispositivos vinculados de esta cuenta (solo el
    // primario firma certificados) i, si este aparato es un ordenador
    // vinculado, su certificado i la tarjeta v3 de su cuenta.
    private val deviceRegistry = ArrayList<LinkedDevice>()
    private var revocationEpoch = 0L
    private var linkedCertificate: DeviceCertificate? = null
    private var linkedAccountCard: AccountCard? = null
    private var pendingPairingNonce: ByteArray? = null
    // D4: reloj logico de sincronizacion entre mis aparatos. Solo sube, se
    // guarda en el Vault i ordena eventos k llegan desordenados (borrados
    // contra altas viejas, alias ultimo-escritor-gana).
    private var syncClock = 0L
    private val notifiedUnknown = HashSet<String>()
    /** contactId -> [windowStart, count] para limitar el ritmo de sesiones nuevas. */
    private val initAttempts = HashMap<String, LongArray>()
    private val initGlobal = longArrayOf(0L, 0L)
    private var tcp: TcpListener? = null
    private var worker: Thread? = null
    @Volatile private var running = false
    private var wake = false

    val myId: String get() = synchronized(lock) { ContactCard.idOf(identity.signingPublicKey) }
    val myFingerprint: String get() = synchronized(lock) { IdentityVerifier.fingerprint(identity.signingPublicKey) }

    init {
        loadAll()
        nodoCopias = NodoCopias(
            vaultCopiasRef, identity,
            reles = { synchronized(lock) { settings.relays } },
            entorno = entornoCopiasRef,
            transporteBase = transporteCopiasRef
                ?: org.nexus.p2p.recovery.TransporteReleCopias(),
            semilla = semillaCopiasRef
                ?: org.nexus.p2p.recovery.TransporteSemillaRele(),
            reloj = clock
        )
        nodoCopias.publicadorMesh = meshPublisher
    }

    // ---------------------------------------------------------------- estado

    private fun loadAll() = synchronized(lock) {
        prekeys.clear(); contactMap.clear(); sessions.clear(); conversations.clear(); groupMap.clear(); outbox.clear()
        deviceRegistry.clear(); linkedCertificate = null; linkedAccountCard = null; pendingPairingNonce = null
        syncClock = vault.get("syncClock")?.let { runCatching { Wire.toLong(it) }.getOrNull() } ?: 0L
        val id = vault.get("identity")
        identity = if (id != null) {
            val f = Wire.split(id); LocalIdentity.restore(f[0], f[1])
        } else {
            LocalIdentity.generate().also { vault.put("identity", Wire.concat(it.id, it.exportSeed())) }
        }
        vault.get("settings")?.let { raw ->
            val f = Wire.split(raw)
            settings = Settings(
                Wire.string(f[0]), Wire.string(f[1]).toInt(),
                Wire.string(f[2]).split("\n").filter { it.isNotBlank() }, Wire.string(f[3]).split("\n").filter { it.isNotBlank() }
            )
        }
        vault.get("prekeys")?.let { raw ->
            for (entry in Wire.split(raw)) {
                val f = Wire.split(entry)
                val set = PrekeySet(
                    Wire.toLong(f[0]), LocalPrekeys.fromBytes(f[1]),
                    if (f.size > 2) Wire.toLong(f[2]) else 0L
                )
                // Las prekeys privadas viejas, caducadas o pasadas de gracia se
                // borran al cargar, nunca resucitan.
                val bundle = set.prekeys.bundle
                if (bundle.isLegacy || bundle.expiresAtMillis <= clock() ||
                    (set.deleteAfter in 1..clock())
                ) set.prekeys.clear() else prekeys += set
            }
        }
        prunePrekeysLocked()
        if (prekeys.isEmpty()) rotatePrekeysLocked()
        vault.get("devices")?.let { raw ->
            val f = Wire.split(raw)
            revocationEpoch = Wire.toLong(f[0])
            for (entry in Wire.split(f[1], maxFields = AccountCard.MAX_DEVICES, maxFieldBytes = 8192)) {
                deviceRegistry += LinkedDevice.fromBytes(entry)
            }
        }
        vault.get("linked")?.let { raw ->
            val f = Wire.split(raw)
            linkedCertificate = DeviceCertificate.fromBytes(f[0])
            linkedAccountCard = AccountCard.fromBytes(f[1], 0, checkValidity = false)
        }
        pendingPairingNonce = vault.get("pairingNonce")
        for (name in vault.names("contact/")) Contact.fromBytes(vault.get(name)!!).let { contactMap[it.id] = it }
        for (name in vault.names("session/")) {
            val f = Wire.split(vault.get(name)!!)
            val session = Session.restore(f[1], policy, clock)
            if (clock() - session.createdAtMillis > Session.MAX_SESSION_AGE_MILLIS) {
                session.close(); vault.delete(name) // las sesiones muertas no resucitan
            } else {
                val accountId = Wire.string(f[0])
                val deviceKey = if (f.size > 3 && f[3].size == 32) f[3]
                    else contactMap[accountId]?.card?.identityKey ?: ByteArray(32)
                sessions[Wire.hex(session.sessionId)] =
                    SessionEntry(accountId, deviceKey, session, f[2].takeIf { it.isNotEmpty() })
            }
        }
        for (name in vault.names("chat/")) {
            conversations[name.removePrefix("chat/")] = ArrayList(Wire.split(vault.get(name)!!).map(ChatMessage::fromBytes))
        }
        for (name in vault.names("group/")) {
            val f = Wire.split(vault.get(name)!!)
            val state = parseGroupState(f[0])
            groupMap[state.idHex] = GroupRecord(
                state, f[1][0].toInt() == 1,
                pending = f.size > 2 && f[2][0].toInt() == 1
            )
        }
        vault.get("outbox")?.let { raw ->
            for (entry in Wire.split(raw)) {
                val f = Wire.split(entry)
                val item = OutboxItem(
                    Wire.string(f[0]), f[1], Wire.toLong(f[2]), Wire.string(f[3]), f[4][0].toInt() == 1,
                    Wire.string(f[5]), Wire.string(f[6]),
                    awaitReceipt = if (f.size > 7) f[7][0].toInt() == 1 else Wire.string(f[5]) == Wire.string(f[0])
                )
                if (f.size > 9) {
                    item.transportState = f[8][0].toInt()
                    item.attempts = Wire.toInt(f[9])
                }
                outbox += if (f.size > 12) OutboxItem(
                    item.contactId, item.frame, item.expiresAt, item.sessionHex, item.isInit,
                    item.conversationId, item.chatMessageId, item.awaitReceipt,
                    Wire.string(f[10]),
                    Wire.string(f[11]).split("\n").filter { it.isNotBlank() },
                    Wire.string(f[12]),
                    // campo 14, de despues: un outbox viejo no lo trae i
                    // se lee igual k antes, sin etiqueta guardada
                    if (f.size > 13) f[13] else ByteArray(0)
                ).also { it.transportState = item.transportState; it.attempts = item.attempts }
                else item
            }
        }
    }

    /** Vuelve a leer todo del vault (despues de restaurar una copia). */
    fun reload() {
        loadAll()
        // El estado de copias vive en su Vault separado i no se sustituye;
        // solo se revisa si la identidad restaurada es otra persona.
        if (::nodoCopias.isInitialized) nodoCopias.rebind(identity)
        listener?.onContactsChanged(); listener?.onGroupsChanged()
    }

    // ------------------------------------------------- copias distribuidas

    fun ajustesCopias(): AjustesCopias = nodoCopias.ajustes()

    fun estadoCopias(): EstadoVisibleCopias = nodoCopias.estadoVisible()

    fun configurarCopias(guardarPartes: Boolean, cuotaBytes: Long, soloWifiOCargando: Boolean) =
        nodoCopias.configurar(guardarPartes, cuotaBytes, soloWifiOCargando)

    fun borrarPartesGuardadas(): Int = nodoCopias.borrarTodoGuardado()

    fun marcarOfertaCopias() = nodoCopias.marcarOfrecido()

    fun tieneCopiaDistribuidaPendiente(): Boolean = nodoCopias.tieneCopiaPendiente()

    fun completarCopiaDistribuida(frase: String, password: String) =
        nodoCopias.completarColocacion(frase, password)

    /** Intercambio de copias en una sesion de malla: 0 apagada, 1 solo-mios, 2 rele. */
    fun intercambioMeshCopias(payloadRemoto: ByteArray?, modo: Int): ByteArray? =
        nodoCopias.intercambioMesh(payloadRemoto, modo)

    /** Un blob de malla puede ser un sobre de copias o un frame de chat. */
    fun handleMeshBlob(frame: ByteArray): Boolean =
        nodoCopias.procesarSobreMesh(frame) || handleFrame(frame).consumed

    private fun saveSettings() = vault.put(
        "settings", Wire.concat(
            Wire.utf8(settings.alias), Wire.utf8(settings.listenPort.toString()),
            Wire.utf8(settings.relays.joinToString("\n")), Wire.utf8(settings.extraAddresses.joinToString("\n"))
        )
    )

    private fun savePrekeys() = vault.put("prekeys", Wire.concat(prekeys.map { Wire.concat(Wire.longBytes(it.createdAt), it.prekeys.toBytes(), Wire.longBytes(it.deleteAfter)) }))
    private fun saveContact(c: Contact) = vault.put("contact/${c.id}", c.toBytes())
    private fun saveSession(hex: String) = sessions[hex]?.let {
        vault.put("session/$hex", Wire.concat(Wire.utf8(it.contactId), it.session.export(), it.init ?: ByteArray(0), it.deviceKey))
    }
    private fun saveChat(conv: String) = vault.put("chat/$conv", Wire.concat((conversations[conv] ?: arrayListOf()).map { it.toBytes() }))
    private fun saveGroup(g: GroupRecord) = vault.put("group/${g.state.idHex}", Wire.concat(g.state.toBytes(), byteArrayOf(if (g.left) 1 else 0), byteArrayOf(if (g.pending) 1 else 0)))
    private fun saveOutbox() = vault.put("outbox", Wire.concat(outbox.map {
        Wire.concat(
            Wire.utf8(it.contactId), it.frame, Wire.longBytes(it.expiresAt), Wire.utf8(it.sessionHex),
            byteArrayOf(if (it.isInit) 1 else 0), Wire.utf8(it.conversationId), Wire.utf8(it.chatMessageId),
            byteArrayOf(if (it.awaitReceipt) 1 else 0), byteArrayOf(it.transportState.toByte()),
            Wire.intBytes(it.attempts), Wire.utf8(it.deviceKeyHex),
            Wire.utf8(it.addresses.joinToString("\n")), Wire.utf8(it.wireMessageId),
            it.mailboxTag
        )
    }))

    // ------------------------------------------------------------- ajustes

    fun settings(): Settings = synchronized(lock) { Settings(settings.alias, settings.listenPort, settings.relays, settings.extraAddresses) }

    fun updateSettings(alias: String, listenPort: Int, relays: List<String>, extraAddresses: List<String>) = synchronized(lock) {
        require(listenPort in 0..65535)
        val oldAlias = settings.alias
        settings = Settings(alias.trim().ifEmpty { "NEXUS" }.take(64), listenPort, relays, extraAddresses)
        saveSettings()
        // D4: el alias es de la cuenta i se sincroniza; puerto, reles i
        // direcciones son de cada aparato i no viajan.
        if (settings.alias != oldAlias) {
            val lamport = nextSyncLamport()
            vault.put("syncAliasMark", syncMarkBytes(lamport, identity.signingPublicKey))
            emitSyncEvent(SYNC_ALIAS, Wire.concat(Wire.utf8(settings.alias)), lamport)
        }
    }

    private fun relayAddresses(): List<Address> =
        settings.relays.mapNotNull { Address.parse("relay:$it") }

    // ------------------------------------------------------------- identidad

    /** Crea prekeys nuevas con la siguiente generacion monotonica. */
    fun rotatePrekeys() = synchronized(lock) { rotatePrekeysLocked() }

    private fun rotatePrekeysLocked() {
        val generation = maxOf(
            vault.get("prekeyGen")?.let { Wire.toLong(it) } ?: 0L,
            prekeys.maxOfOrNull { it.prekeys.bundle.generation } ?: 0L
        ) + 1
        vault.put("prekeyGen", Wire.longBytes(generation))
        prekeys.add(0, PrekeySet(clock(), HybridHandshake.createPrekeys(identity, generation, clock)))
        prunePrekeysLocked()
        while (prekeys.size > 3) prekeys.removeAt(prekeys.size - 1).prekeys.clear()
        savePrekeys()
    }

    /** Borra las prekeys privadas caducadas o pasadas de gracia (forward secrecy). */
    private fun prunePrekeysLocked() {
        val now = clock()
        val dead = prekeys.filter {
            it.prekeys.bundle.expiresAtMillis <= now || it.deleteAfter in 1..now
        }
        if (dead.isEmpty()) return
        dead.forEach { it.prekeys.clear() }
        prekeys.removeAll(dead)
        savePrekeys()
    }

    /**
     * Una sesion se a aceptado contra este bundle: se programa el borrado de su mitad privada
     * para cuando pase la ventana de gracia de lo que esta en vuelo y, si era el
     * bundle actual, se rota para que las tarjetas futuras lleven uno nuevo.
     */
    private fun markPrekeyUsedLocked(bundleId: ByteArray) {
        val set = prekeys.firstOrNull { it.prekeys.bundle.bundleId.contentEquals(bundleId) } ?: return
        if (set.deleteAfter == 0L) set.deleteAfter = clock() + HybridHandshake.BUNDLE_GRACE_MILLIS
        if (prekeys.firstOrNull() === set) rotatePrekeysLocked() else savePrekeys()
    }

    private fun initiationSeenKey(initiation: Initiation): String = Wire.hex(
        java.security.MessageDigest.getInstance("SHA-512").digest(
            Wire.ascii("NEXUS/v4/init-seen") + initiation.toBytes()
        ).copyOf(16)
    )

    private fun pruneInitiationSeenLocked() {
        val now = clock()
        for (name in vault.names("initSeen/")) {
            val expiry = vault.get(name)?.let { runCatching { Wire.toLong(it) }.getOrNull() } ?: 0L
            if (expiry <= now) vault.delete(name)
        }
    }

    /**
     * Mi tarjeta v2 firmada. La generacion es persistente y solo se mueve cuando cambia el
     * contenido de la tarjeta (alias, prekeys, direcciones) o la tarjeta caduca,
     * asi volver a compartir la misma tarjeta nunca parece un rollback a los contactos.
     */
    fun myCard(): ContactCard = synchronized(lock) {
        prunePrekeysLocked()
        if (prekeys.isEmpty() || clock() - prekeys[0].createdAt > 7L * 24 * 3600 * 1000) {
            rotatePrekeysLocked()
        }
        val port = tcp?.boundPort?.takeIf { it > 0 } ?: settings.listenPort
        val addresses = localHosts().map { "tcp:$it:$port" } +
            settings.extraAddresses.map { "tcp:$it" } +
            settings.relays.map { "relay:$it" }
        val bundle = prekeys[0].prekeys.bundle
        val contentHash = Wire.hex(
            java.security.MessageDigest.getInstance("SHA-512").digest(
                // D2: el registro de dispositivos entra en el hash para k
                // vincular un ordenador suba la generacion de la v2 i la v3
                // a la bez (comparten contador anti-rollback).
                Wire.concat(
                    Wire.utf8(settings.alias), bundle.toBytes(), Wire.concat(addresses.map(Wire::utf8)),
                    Wire.longBytes(revocationEpoch),
                    Wire.concat(deviceRegistry.map { it.toBytes() })
                )
            )
        )
        val now = clock()
        var generation = 1L
        var issuedAt = now
        vault.get("cardState")?.let { raw ->
            val f = Wire.split(raw)
            if (f.size == 4) {
                generation = Wire.toLong(f[0]) + 1
                if (Wire.string(f[3]) == contentHash && Wire.toLong(f[2]) > now) {
                    generation = Wire.toLong(f[0])
                    issuedAt = Wire.toLong(f[1])
                }
            }
        }
        val expiresAt = minOf(issuedAt + CARD_LIFETIME_MILLIS, bundle.expiresAtMillis)
        vault.put(
            "cardState",
            Wire.concat(Wire.longBytes(generation), Wire.longBytes(issuedAt), Wire.longBytes(expiresAt), Wire.utf8(contentHash))
        )
        ContactCard.issue(settings.alias, bundle, addresses, issuedAt, expiresAt, generation, identity::sign)
    }

    private fun myAddressesLocked(): List<String> {
        val port = tcp?.boundPort?.takeIf { it > 0 } ?: settings.listenPort
        return localHosts().map { "tcp:$it:$port" } +
            settings.extraAddresses.map { "tcp:$it" } +
            settings.relays.map { "relay:$it" }
    }

    private fun currentPrekeysLocked(): LocalPrekeys {
        prunePrekeysLocked()
        if (prekeys.isEmpty() || clock() - prekeys[0].createdAt > 7L * 24 * 3600 * 1000) {
            rotatePrekeysLocked()
        }
        return prekeys[0].prekeys
    }

    // ------------------------------------------------- dispositivos (D2)

    /** True si este aparato es un ordenador vinculado a la cuenta de un movil. */
    val isLinkedDevice: Boolean get() = synchronized(lock) { linkedCertificate != null }

    /** Id de la cuenta: el del primario, este aparato sea el primario o un vinculado. */
    val accountId: String get() = synchronized(lock) {
        ContactCard.idOf(linkedCertificate?.accountKey ?: identity.signingPublicKey)
    }

    /** Dispositivos vinculados a esta cuenta segun el registro del primario (sin contar el primario). */
    fun linkedDevices(): List<LinkedDevice> = synchronized(lock) {
        deviceRegistry.filter { !it.deviceKey.contentEquals(identity.signingPublicKey) }
    }

    /** Certificado de este aparato si esta vinculado, null si es el primario o no esta vinculado. */
    fun myDeviceCertificate(): DeviceCertificate? = synchronized(lock) { linkedCertificate }

    private fun saveDevicesLocked() = vault.put(
        "devices",
        Wire.concat(
            Wire.longBytes(revocationEpoch),
            Wire.concat(deviceRegistry.map { it.toBytes() })
        )
    )

    /**
     * Tarjeta de cuenta v3 firmada por el primario, con el primario i los
     * ordenadores vinculados vivos. La v2 de [myCard] se sigue publicando
     * para clientes viejos durante la migracion.
     */
    fun myAccountCard(): AccountCard = synchronized(lock) {
        require(linkedCertificate == null) {
            "Un dispositivo vinculado no firma tarjetas de cuenta: eso lo hace el móvil principal."
        }
        val now = clock()
        val primaryCard = myCard()
        val primaryCert = DeviceCertificate.issue(
            identity.signingPublicKey, identity.signingPublicKey, identity.id,
            "Móvil principal", "Android", primaryCard.bundle, now, revocationEpoch, identity::sign
        )
        val devices = ArrayList<LinkedDevice>()
        devices += LinkedDevice(primaryCert, primaryCard.bundle, primaryCard.addresses)
        for (device in deviceRegistry) {
            val cert = device.certificate ?: continue
            if (cert.isPrimary || !cert.isValidAt(now) || cert.revocationEpoch != revocationEpoch) continue
            if (devices.size >= AccountCard.MAX_DEVICES) break
            devices += device
        }
        AccountCard.issue(
            settings.alias, identity.signingPublicKey, devices,
            primaryCard.issuedAtMillis, primaryCard.expiresAtMillis,
            primaryCard.generation, revocationEpoch, identity::sign
        )
    }

    /**
     * Solicitud de emparejamiento de este ordenador para enseñarla al
     * movil (QR o texto). Vale 10 minutos i solo una vez.
     */
    fun pairingRequest(name: String, platform: String): PairingRequest = synchronized(lock) {
        require(linkedCertificate == null) { "Este ordenador ya está vinculado." }
        val request = PairingRequest.create(
            name, platform, currentPrekeysLocked().bundle, myAddressesLocked(), clock(), identity::sign
        )
        pendingPairingNonce = request.nonce
        vault.put("pairingNonce", request.nonce)
        request
    }

    /**
     * El primario aprueba una solicitud ya confirmada por el usuario en
     * pantalla: registra el ordenador i devuelve la respuesta sellada
     * para k la escanee o la pegue. Sin confirmacion no se llama a esto.
     */
    fun approvePairing(request: PairingRequest): String = synchronized(lock) {
        require(linkedCertificate == null) {
            "Solo el móvil principal puede vincular dispositivos."
        }
        require(!request.deviceKey.contentEquals(identity.signingPublicKey)) {
            "Esa solicitud es de este mismo móvil."
        }
        val now = clock()
        require(request.expiresAtMillis > now) { "La solicitud ha caducado: pide una nueva." }
        deviceRegistry.removeAll {
            it.deviceKey.contentEquals(request.deviceKey) ||
                it.certificate?.isValidAt(now) != true
        }
        require(deviceRegistry.size + 1 < AccountCard.MAX_DEVICES) {
            "Ya hay ${AccountCard.MAX_DEVICES - 1} dispositivos vinculados, que es el máximo."
        }
        val deviceId = java.security.MessageDigest.getInstance("SHA-512")
            .digest(Wire.concat(Wire.ascii("NEXUS/v3/device-id"), request.deviceKey)).copyOf(16)
        val cert = DeviceCertificate.issue(
            identity.signingPublicKey, request.deviceKey, deviceId,
            request.name, request.platform, request.bundle, now, revocationEpoch, identity::sign
        )
        val newDevice = LinkedDevice(cert, request.bundle, request.addresses)
        deviceRegistry += newDevice
        saveDevicesLocked()
        val accountCard = myAccountCard()
        // D4: el ordenador recien vinculado recibe contactos e historial
        // acotado sin añadir nada a mano, cifrado para el por la sesion de
        // ese par de aparatos. I los demas aparatos mios reciben la tarjeta
        // v3 nueba para k su fan-out incluya al recien llegado.
        sendSyncSnapshot(newDevice)
        emitSyncEvent(SYNC_ACCOUNT_CARD, Wire.concat(accountCard.toBytes()))
        PairingResponse.seal(request, cert, accountCard)
    }

    /**
     * El ordenador acepta la respuesta del movil: comprueba k el
     * certificado es para su clave, k encadena a la cuenta de la tarjeta
     * v3 i k responde a su solicitud pendiente. Desde ese momento queda
     * vinculado; el envio por fan-out llega en D3.
     */
    fun acceptPairing(responseText: String): AccountCard = synchronized(lock) {
        require(linkedCertificate == null) { "Este ordenador ya está vinculado." }
        val nonce = pendingPairingNonce
            ?: throw IllegalArgumentException("No hay una solicitud de vinculación pendiente.")
        val now = clock()
        val (cert, accountCard) = PairingResponse.open(
            responseText, currentPrekeysLocked(), nonce, now
        )
        require(cert.deviceKey.contentEquals(identity.signingPublicKey)) {
            "El certificado no es para este ordenador."
        }
        require(cert.isValidAt(now)) { "El certificado ha caducado." }
        require(accountCard.accountKey.contentEquals(cert.accountKey)) {
            "La tarjeta no es de la cuenta que firmó el certificado."
        }
        require(accountCard.devices.any {
            it.deviceKey.contentEquals(identity.signingPublicKey) &&
                it.certificate?.signature?.contentEquals(cert.signature) == true
        }) { "La tarjeta de cuenta no incluye este ordenador." }
        linkedCertificate = cert
        linkedAccountCard = accountCard
        pendingPairingNonce = null
        vault.delete("pairingNonce")
        vault.put("linked", Wire.concat(cert.toBytes(), accountCard.toBytes()))
        accountCard
    }


    // ------------------------------------------------- revocacion (D5a)

    /** Epoca de revocacion de mi cuenta (sube cada vez k se revoca un aparato). */
    fun revocationEpoch(): Long = synchronized(lock) {
        linkedAccountCard?.revocationEpoch ?: revocationEpoch
    }

    /**
     * Revoca un ordenador vinculado desde el primario: sube la epoca de
     * revocacion, reemite los certificados de los k kedan en la epoca nueba
     * (rotacion), borra sesiones i cola acia el revocado, rota la epoch de
     * los grupos k administro i reparte la tarjeta v3 nueba a mis otros
     * aparatos i a los contactos, para k su fan-out deje de incluirlo sin
     * k el revocado pueda impedirlo. Al revocado se le manda un ultimo
     * aviso con la tarjeta nueba: un cliente honesto se desvincula solo.
     * Revocar corta el futuro, no borra lo ya sincronizado alli.
     */
    fun revokeDevice(deviceKey: ByteArray): AccountCard = synchronized(lock) {
        require(linkedCertificate == null) {
            "Solo el móvil principal puede revocar dispositivos."
        }
        require(!deviceKey.contentEquals(identity.signingPublicKey)) {
            "El móvil principal no se puede revocar a sí mismo."
        }
        val target = deviceRegistry.firstOrNull { it.deviceKey.contentEquals(deviceKey) }
            ?: throw IllegalArgumentException("Ese dispositivo no está vinculado.")
        val now = clock()
        revocationEpoch++
        deviceRegistry.remove(target)
        // Rotacion: los k kedan reciben certificado nuebo en la epoca nueba;
        // uno viejo de la epoca anterior ya no vale en ninguna tarjeta.
        for (i in deviceRegistry.indices) {
            val device = deviceRegistry[i]
            val cert = device.certificate ?: continue
            deviceRegistry[i] = LinkedDevice(
                DeviceCertificate.issue(
                    identity.signingPublicKey, device.deviceKey, cert.deviceId,
                    cert.name, cert.platform, device.bundle, now, revocationEpoch,
                    identity::sign
                ),
                device.bundle, device.addresses
            )
        }
        saveDevicesLocked()
        val card = myAccountCard()
        // Ultimo aviso al revocado, sellado antes de borrar la sesion con el.
        var noticeWireId: String? = null
        try {
            val payload = byteArrayOf(SYNC) + Wire.concat(
                listOf(syncEventBytes(SYNC_ACCOUNT_CARD, Wire.concat(card.toBytes()), nextSyncLamport()))
            )
            noticeWireId = enqueue(
                selfContact(target), payload, "", null,
                sessionAccountId = accountId, awaitReceiptOverride = false
            )
        } catch (_: Exception) { /* si no se le puede avisar, la revocacion vale igual */ }
        // Corte local: sesiones i cola acia el revocado fuera (menos el aviso).
        val revokedHex = Wire.hex(deviceKey)
        sessions.entries.filter {
            it.value.contactId == accountId && it.value.deviceKey.contentEquals(deviceKey)
        }.forEach { sessions.remove(it.key)?.session?.close(); vault.delete("session/${it.key}") }
        outbox.removeAll { it.deviceKeyHex == revokedHex && it.wireMessageId != noticeWireId }
        saveOutbox()
        // Grupos k administro: epoch nueba, para k el revocado no lea lo k
        // venga despues aunke tubiera la epoch anterior guardada.
        for (record in groupMap.values.toList()) {
            if (!record.left && record.state.adminKey.contentEquals(identity.signingPublicKey)) {
                updateGroup(record, record.state.members.filter { it.contactId != accountId })
            }
        }
        // Mis otros aparatos i los contactos reciben la tarjeta nueba.
        emitSyncEvent(SYNC_ACCOUNT_CARD, Wire.concat(card.toBytes()))
        broadcastAccountCard(card)
        poke()
        card
    }

    /**
     * Renueva los certificados k caducan dentro de 30 dias (o todos con
     * [force]) i reparte la tarjeta nueba. Devuelve cuantos renovo. Solo el
     * primario firma; el vinculado adopta su certificado nuebo al recibir
     * la tarjeta por sincronizacion.
     */
    fun renewDeviceCertificates(force: Boolean = false): Int = synchronized(lock) {
        require(linkedCertificate == null) {
            "Solo el móvil principal renueva certificados."
        }
        val now = clock()
        var renewed = 0
        for (i in deviceRegistry.indices) {
            val device = deviceRegistry[i]
            val cert = device.certificate ?: continue
            if (!force && cert.expiresAtMillis - now > RENEW_WINDOW_MILLIS &&
                cert.revocationEpoch == revocationEpoch
            ) continue
            deviceRegistry[i] = LinkedDevice(
                DeviceCertificate.issue(
                    identity.signingPublicKey, device.deviceKey, cert.deviceId,
                    cert.name, cert.platform, device.bundle, now, revocationEpoch,
                    identity::sign
                ),
                device.bundle, device.addresses
            )
            renewed++
        }
        if (renewed > 0) {
            saveDevicesLocked()
            val card = myAccountCard()
            emitSyncEvent(SYNC_ACCOUNT_CARD, Wire.concat(card.toBytes()))
            broadcastAccountCard(card)
            poke()
        }
        renewed
    }

    /** Tarjeta v3 nueba a cada dispositivo de cada contacto (payload D5a). */
    private fun broadcastAccountCard(card: AccountCard) {
        val payload = byteArrayOf(ACCOUNT_CARD) + card.toBytes()
        for (contact in contactMap.values.toList()) {
            for (device in recipientDevices(contact)) {
                try {
                    enqueue(
                        deviceContact(contact, device), payload, "", null,
                        awaitReceiptOverride = false
                    )
                } catch (_: Exception) { /* un aparato caducado no bloquea al resto */ }
            }
        }
    }

    /**
     * Borra sesiones i cola acia dispositivos de [contact] k ya no estan en
     * su tarjeta nueba o kedaron en una epoca de revocacion vieja. Asi, en
     * cuanto llega la tarjeta tras una revocacion, ese aparato deja de
     * recibir fan-out i de poder iniciar sesion como la cuenta.
     */
    private fun purgeRevokedContactDevices(contact: Contact) {
        val card = contact.accountCard ?: return
        val alive = card.devices.filter {
            it.isPrimary || (it.certificate?.isValidAt(clock()) == true &&
                it.certificate.revocationEpoch == card.revocationEpoch)
        }.map { Wire.hex(it.deviceKey) }.toSet()
        sessions.entries.filter {
            it.value.contactId == contact.id && Wire.hex(it.value.deviceKey) !in alive
        }.forEach { sessions.remove(it.key)?.session?.close(); vault.delete("session/${it.key}") }
        if (outbox.removeAll {
                it.contactId == contact.id && it.deviceKeyHex.isNotEmpty() &&
                    it.deviceKeyHex !in alive
            }
        ) saveOutbox()
    }

    // ------------------------------------------------------------- contactos

    fun contacts(): List<Contact> = synchronized(lock) { contactMap.values.toList() }
    fun contact(id: String): Contact? = synchronized(lock) { contactMap[id] }

    fun contactFingerprint(id: String): String? = synchronized(lock) {
        contactMap[id]?.let { IdentityVerifier.fingerprint(it.card.identityKey) }
    }

    /**
     * Importa una tarjeta de contacto (QR o texto pegado).
     * Con [allowPrivateAddresses] a false, una tarjeta que apunta a direcciones
     * loopback/privadas se rechaza con un error "PRIVATE_ADDRESSES:..." para que la UI pueda
     * preguntar primero al usuario: una tarjeta nunca deve hacer que el movil sondee la LAN o
     * a si mismo sin confirmacion esplicita.
     */
    fun addContact(cardText: String, allowPrivateAddresses: Boolean = true): Contact = synchronized(lock) {
        if (AccountCard.isAccountText(cardText)) {
            val accountCard = AccountCard.fromAnyText(cardText, clock())
            require(accountCard.contactId != accountId) { "That is your own card." }
            if (!allowPrivateAddresses && accountCard.privateAddresses.isNotEmpty()) {
                throw IllegalArgumentException(
                    "PRIVATE_ADDRESSES:" + accountCard.privateAddresses.joinToString(",")
                )
            }
            val contact = upsertAccountContact(accountCard)
            emitSyncContact(contact)
            return@synchronized contact
        }
        val card = ContactCard.fromAnyText(cardText)
        require(card.contactId != accountId) { "That is your own card." }
        if (!allowPrivateAddresses && card.privateAddresses.isNotEmpty()) {
            throw IllegalArgumentException("PRIVATE_ADDRESSES:" + card.privateAddresses.joinToString(","))
        }
        val contact = upsertContact(card, viaGroup = false)
        emitSyncContact(contact)
        contact
    }

    /**
     * Importa una tarjeta v3: mismas reglas anti-rollback k la v2 (la
     * generacion comparte contador con la v2 del primario) i el contacto
     * queda con la vista del primario asta k D3 aga fan-out.
     */
    private fun upsertAccountContact(accountCard: AccountCard): Contact {
        val existing = contactMap[accountCard.contactId]
        val highest = maxOf(existing?.card?.generation ?: 0L, highestGenerationSeen(accountCard.contactId))
        require(accountCard.generation >= highest) { "Card generation is older than the one already known." }
        // D5a: una tarjeta de una epoca de revocacion vieja es rollback
        // aunke la generacion cuadre: revocar no se desace reenviando la
        // tarjeta anterior.
        require(
            accountCard.revocationEpoch >= (existing?.accountCard?.revocationEpoch ?: 0L)
        ) { "Card revocation epoch is older than the one already known." }
        if (existing != null && accountCard.generation == highest && accountCard.generation > 0 &&
            existing.accountCard != null &&
            !accountCard.toBytes().contentEquals(existing.accountCard!!.toBytes())
        ) throw IllegalArgumentException("Same card generation with different content.")
        require(accountCard.primary.bundle.isUsableAt(clock())) {
            "Contact card prekeys have expired; ask for a fresh card."
        }
        require(accountCard.expiresAtMillis > clock()) { "Contact card has expired; ask for a fresh one." }
        require(accountCard.issuedAtMillis <= clock() + 24L * 3600 * 1000) {
            "Contact card is dated in the future."
        }
        require(existing != null || contactMap.size < MAX_CONTACTS) { "Too many contacts." }
        val card = accountCard.primaryContactCard()
        val changed = existing != null &&
            (card.contentDiffersFrom(existing.card) ||
                existing.accountCard?.devices?.size != accountCard.devices.size)
        val contact = if (existing != null) {
            existing.card = card; existing.alias = accountCard.alias
            existing.accountCard = accountCard; existing
        } else Contact(accountCard.contactId, accountCard.alias, card, false, false, accountCard)
        if (changed && contact.verified) {
            contact.verified = false
            listener?.onContactCardChanged(contact.id, contact.alias)
        }
        contactMap[contact.id] = contact
        saveContact(contact)
        purgeRevokedContactDevices(contact)
        if (accountCard.generation > highestGenerationSeen(accountCard.contactId)) {
            vault.put("cardGen/${accountCard.contactId}", Wire.longBytes(accountCard.generation))
        }
        outbox.filter { it.contactId == contact.id }.forEach { it.nextTry = 0; it.receiptRetryAt = 0 }
        listener?.onContactsChanged()
        return contact
    }

    private fun highestGenerationSeen(contactId: String): Long =
        vault.get("cardGen/$contactId")?.let { Wire.toLong(it) } ?: 0L

    private fun upsertContact(card: ContactCard, viaGroup: Boolean): Contact {
        val existing = contactMap[card.contactId]
        if (!viaGroup) {
            // La importacion directa es estricta; las tarjetas que vienen por un grupo solo crean
            // contactos que no existen (mirar handleGroupUpdate/broadcast), nunca sustituyen.
            val highest = maxOf(existing?.card?.generation ?: 0L, highestGenerationSeen(card.contactId))
            require(!(card.isLegacy && highest > 0)) { "Legacy card cannot replace a signed v2 card." }
            require(card.generation >= highest) { "Card generation is older than the one already known." }
            if (existing != null && card.generation == highest && card.generation > 0 &&
                !card.toBytes().contentEquals(existing.card.toBytes())
            ) throw IllegalArgumentException("Same card generation with different content.")
            if (!card.isLegacy) {
                require(card.bundle.isUsableAt(clock())) {
                    "Contact card prekeys have expired; ask for a fresh card."
                }
                require(card.expiresAtMillis > clock()) { "Contact card has expired; ask for a fresh one." }
                require(card.issuedAtMillis <= clock() + 24L * 3600 * 1000) { "Contact card is dated in the future." }
            }
        }
        require(existing != null || contactMap.size < MAX_CONTACTS) { "Too many contacts." }
        val changed = existing != null && card.contentDiffersFrom(existing.card)
        val contact = if (existing != null) {
            existing.card = card; existing.alias = card.alias; existing
        } else Contact(card.contactId, card.alias, card, false, viaGroup)
        if (changed && contact.verified) {
            // Misma identidad, alias/rutas/prekeys nuevos: no se deja la marca de
            // verificado asta que el usuario vuelva a confirmar la huella.
            contact.verified = false
            listener?.onContactCardChanged(contact.id, contact.alias)
        }
        contactMap[contact.id] = contact
        saveContact(contact)
        if (card.generation > highestGenerationSeen(card.contactId)) {
            vault.put("cardGen/${card.contactId}", Wire.longBytes(card.generation))
        }
        outbox.filter { it.contactId == contact.id }.forEach { it.nextTry = 0; it.receiptRetryAt = 0 } // direcciones nuevas: reintentar ya
        listener?.onContactsChanged()
        return contact
    }

    fun setVerified(id: String, verified: Boolean) = synchronized(lock) {
        contactMap[id]?.let {
            it.verified = verified; saveContact(it); listener?.onContactsChanged()
            emitSyncContact(it)
        }
    }

    fun deleteContact(id: String, deleteHistory: Boolean = false) = synchronized(lock) {
        contactMap.remove(id)
        vault.delete("contact/$id")
        sessions.entries.filter { it.value.contactId == id }.forEach { sessions.remove(it.key); vault.delete("session/${it.key}") }
        outbox.removeAll { it.contactId == id || (it.conversationId == id && it.contactId.startsWith("self:")) }; saveOutbox()
        if (deleteHistory) {
            conversations.remove(id)
            vault.delete("chat/$id")
        }
        // cardGen/<id> se guarda a proposito: volver a añadir una tarjeta vieja no deve hacer rollback.
        listener?.onContactsChanged()
        // D4: el borrado viaja a mis otros aparatos con su marca de reloj,
        // para k una foto vieja no resucite el contacto alli.
        val lamport = nextSyncLamport()
        vault.put("syncTomb/$id", syncMarkBytes(lamport, identity.signingPublicKey))
        emitSyncEvent(
            SYNC_CONTACT_DELETE,
            Wire.concat(Wire.utf8(id), byteArrayOf(if (deleteHistory) 1 else 0)),
            lamport
        )
    }

    // --------------------------------------------------------- conversaciones

    fun conversation(id: String): List<ChatMessage> = synchronized(lock) { conversations[id]?.toList() ?: emptyList() }

    /** True si el mensaje era nuevo y se guardo; false si era un duplicado. */
    private fun addMessage(conv: String, msg: ChatMessage): Boolean {
        val list = conversations.getOrPut(conv) { ArrayList() }
        if (list.any { it.id == msg.id }) return false
        // D4: un estado sincronizado puede llegar antes k el mensaje (la
        // copia propia va por un camino i el leido por otro). Se guarda i
        // se aplica al aparecer el mensaje, sin bajar nunca el estado.
        vault.get("syncState/$conv/${msg.id}")?.let { raw ->
            val pending = MessageStatus.values().getOrNull(raw.firstOrNull()?.toInt() ?: -1)
            if (pending != null) {
                vault.delete("syncState/$conv/${msg.id}")
                if (msg.outgoing && statusRank(pending) > statusRank(msg.status)) msg.status = pending
                if (!msg.outgoing && pending == MessageStatus.READ) msg.status = MessageStatus.READ
            }
        }
        list += msg
        while (list.size > MAX_CHAT_MESSAGES) list.removeAt(0)
        var bytes = list.sumOf { it.text.length }
        while (bytes > MAX_CHAT_BYTES && list.size > 1) bytes -= list.removeAt(0).text.length
        saveChat(conv)
        listener?.onMessage(conv, msg)
        return true
    }

    private fun statusRank(status: MessageStatus): Int = when (status) {
        MessageStatus.QUEUED -> 0
        MessageStatus.IN_RELAY -> 1
        MessageStatus.SENT -> 2
        MessageStatus.DELIVERED -> 3
        MessageStatus.READ -> 4
        MessageStatus.EXPIRED -> 5
        MessageStatus.RECEIVED -> 0
    }

    private fun updateStatus(conv: String, id: String, status: MessageStatus) {
        val msg = conversations[conv]?.firstOrNull { it.id == id } ?: return
        if (msg.status == MessageStatus.EXPIRED) return
        if (status != MessageStatus.EXPIRED && statusRank(status) <= statusRank(msg.status)) return
        msg.status = status
        saveChat(conv)
        listener?.onMessageUpdated(conv, msg)
    }

    /**
     * Encola un texto para [contactId]. D3: una copia cifrada por
     * dispositivo del destinatario (maximo 5, sesion por par de aparatos)
     * mas una copia para mis otros dispositivos, todas con el mismo id de
     * mensaje. El 1:1 de siempre contra una tarjeta v2 no cambia de
     * formato: un cliente viejo ni se entera.
     */
    fun send(contactId: String, text: String): ChatMessage = synchronized(lock) {
        require(text.isNotEmpty() && text.length <= MAX_TEXT_CHARS) { "Invalid message length." }
        requireOutboxRoom()
        val contact = contactMap[contactId] ?: throw IllegalArgumentException("Unknown contact.")
        val devices = recipientDevices(contact)
        val own = ownOtherDevices()
        val now = clock()
        if (devices.size == 1 && own.isEmpty() && linkedCertificate == null) {
            val id = enqueue(contact, byteArrayOf(TEXT) + Wire.utf8(text), contactId, null)
            val msg = ChatMessage(id, true, accountId, text, now, MessageStatus.QUEUED)
            addMessage(contactId, msg)
            poke()
            return@synchronized msg
        }
        val chatIdBytes = ByteArray(16).also(random::nextBytes)
        val chatId = Wire.hex(chatIdBytes)
        val payload = byteArrayOf(TEXT2) + Wire.concat(chatIdBytes, Wire.longBytes(now), Wire.utf8(text))
        var queued = 0
        var lastError: Exception? = null
        val wireIds = ArrayList<String>()
        for (device in devices) {
            try {
                wireIds += enqueue(
                    deviceContact(contact, device), payload, contactId, chatId,
                    awaitReceiptOverride = true
                )
                queued++
            } catch (e: Exception) { lastError = e }
        }
        if (queued == 0) throw lastError ?: IllegalArgumentException("Unknown contact.")
        // Copia para mis otros aparatos: k el mensaje aparezca tambien alli.
        // Sin recibo: sale de la cola al aceptarla el transporte o el rele.
        val cardKind: Byte
        val cardBytes: ByteArray
        when {
            contact.accountCard != null -> { cardKind = 3; cardBytes = contact.accountCard!!.toBytes() }
            contact.card.signature.isNotEmpty() -> { cardKind = 2; cardBytes = contact.card.toBytes() }
            else -> { cardKind = 0; cardBytes = ByteArray(0) }
        }
        val selfPayload = byteArrayOf(SELF_COPY) + Wire.concat(
            Wire.utf8(contactId), Wire.utf8(contact.alias), chatIdBytes,
            Wire.longBytes(now), Wire.utf8(text), byteArrayOf(cardKind), cardBytes
        )
        for (device in own) {
            try {
                enqueue(
                    selfContact(device), selfPayload, contactId, chatId,
                    sessionAccountId = accountId, awaitReceiptOverride = false
                )
            } catch (_: Exception) { /* un aparato mio caducado no bloquea el envio */ }
        }
        val msg = ChatMessage(chatId, true, accountId, text, now, MessageStatus.QUEUED)
        // Los ids de cada copia en el cable se guardan con el mensaje: los
        // recibos nombran la copia, i cuando llega el READ los DELIVERED
        // ya an sacado las copias del outbox, asi k sin esta lista no ay
        // forma de saber de k mensaje comun era esa copia.
        msg.wireId = wireIds.joinToString(",")
        addMessage(contactId, msg)
        poke()
        msg
    }

    /** Dispositivos del destinatario a los k se puede mandar ahora (maximo 5). */
    private fun recipientDevices(contact: Contact): List<LinkedDevice> {
        val now = clock()
        val all = contact.accountCard?.devices
            ?: listOf(LinkedDevice(null, contact.card.bundle, contact.card.addresses))
        val usable = all.filter { device ->
            val cert = device.certificate
            (device.isPrimary || (cert != null && cert.isValidAt(now) &&
                cert.revocationEpoch == (contact.accountCard?.revocationEpoch ?: 0L))) &&
                (activeSession(contact.id, device.deviceKey) != null || device.bundle.isUsableAt(now))
        }
        // Si ninguno sirve, se intenta el primario para k el error sea el de siempre.
        return (usable.ifEmpty { all.filter { it.isPrimary } }).take(AccountCard.MAX_DEVICES)
    }

    /** Mis otros dispositivos: el registro si soy el primario, la tarjeta v3 si soy vinculado. */
    private fun ownOtherDevices(): List<LinkedDevice> {
        val now = clock()
        val all = if (linkedCertificate != null) linkedAccountCard?.devices ?: emptyList()
            else deviceRegistry
        val epoch = linkedAccountCard?.revocationEpoch ?: revocationEpoch
        return all.filter {
            !it.deviceKey.contentEquals(identity.signingPublicKey) &&
                it.certificate?.isValidAt(now) == true &&
                it.certificate.revocationEpoch == epoch &&
                (activeSession(accountId, it.deviceKey) != null || it.bundle.isUsableAt(now))
        }.take(AccountCard.MAX_DEVICES - 1)
    }

    /** Vista interna de un dispositivo de un contacto para encolar su copia. No es tarjeta repartible. */
    private fun deviceContact(contact: Contact, device: LinkedDevice): Contact = Contact(
        contact.id, contact.alias,
        ContactCard(contact.alias, device.bundle, device.addresses, 2, 0, 0, 0, ByteArray(0)),
        contact.verified, contact.viaGroup, contact.accountCard
    )

    /** Vista interna de un dispositivo mio para encolar la copia propia. */
    private fun selfContact(device: LinkedDevice): Contact = Contact(
        "self:" + Wire.hex(device.deviceKey), device.name,
        ContactCard(device.name, device.bundle, device.addresses, 2, 0, 0, 0, ByteArray(0)),
        true, false
    )

    /** El dispositivo de [contact] (o mio, si contact es mi cuenta) con esa clave, si se conoce. */
    private fun deviceFor(contact: Contact, deviceKey: ByteArray): LinkedDevice? {
        val own = if (contact.id == accountId) {
            if (linkedCertificate != null) linkedAccountCard?.devices else deviceRegistry
        } else null
        val devices = own ?: contact.accountCard?.devices
            ?: listOf(LinkedDevice(null, contact.card.bundle, contact.card.addresses))
        return devices.firstOrNull { it.deviceKey.contentEquals(deviceKey) }
    }

    /**
     * De k cuenta es una clave de dispositivo k acaba de iniciar sesion:
     * la mia (otro aparato mio), la de un contacto (su primario o un
     * vinculado con certificado vivo en su tarjeta v3) o nadie conocido.
     */
    private fun resolveAccount(deviceKey: ByteArray): String? {
        if (deviceKey.contentEquals(identity.signingPublicKey)) return accountId
        val now = clock()
        val ownDevices = if (linkedCertificate != null) linkedAccountCard?.devices else deviceRegistry
        val ownEpoch = linkedAccountCard?.revocationEpoch ?: revocationEpoch
        if (ownDevices?.any {
                it.deviceKey.contentEquals(deviceKey) && it.certificate?.isValidAt(now) == true &&
                    it.certificate.revocationEpoch == ownEpoch
            } == true
        ) return accountId
        for (contact in contactMap.values) {
            if (contact.card.identityKey.contentEquals(deviceKey)) return contact.id
            val card = contact.accountCard ?: continue
            if (card.devices.any {
                    it.deviceKey.contentEquals(deviceKey) && !it.isPrimary &&
                        it.certificate?.isValidAt(now) == true &&
                        it.certificate.revocationEpoch == card.revocationEpoch
                }
            ) return contact.id
        }
        return null
    }

    /** Manda recibos de lectura de todo lo recibido de [conversationId] y lo marca leido en local. */
    fun markRead(contactId: String) = synchronized(lock) {
        val unread = conversations[contactId]?.filter { !it.outgoing && it.status == MessageStatus.RECEIVED } ?: return@synchronized
        val contact = contactMap[contactId] ?: return@synchronized
        // D3: el recibo va a cada aparato del remitente con el k aya sesion,
        // referenciando el id en el cable de la copia k llego aqui.
        val entries = sessions.values.filter { it.contactId == contactId }
            .groupBy { Wire.hex(it.deviceKey) }
            .values.mapNotNull { group -> group.maxByOrNull { it.session.createdAtMillis } }
        for (msg in unread) {
            msg.status = MessageStatus.READ
            val payload = byteArrayOf(RECEIPT) + Wire.concat(
                Wire.unhex(msg.wireId.ifEmpty { msg.id }), byteArrayOf(2)
            )
            if (entries.isEmpty()) {
                enqueue(contact, payload, "", null)
            } else {
                for (entry in entries) {
                    enqueue(contact, payload, "", null, entryOverride = entry,
                        target = deviceFor(contact, entry.deviceKey))
                }
            }
        }
        if (unread.isNotEmpty()) {
            saveChat(contactId); poke()
            // D4: leido en este aparato = leido en todos los mios.
            for (msg in unread) emitSyncState(contactId, msg.id, MessageStatus.READ)
        }
    }

    // ---------------------------------------------------------------- grupos

    fun groups(): List<GroupState> = synchronized(lock) { groupMap.values.filter { !it.left && !it.pending }.map { it.state } }

    /** Invitaciones (o reentradas) esperando a que se acepten esplicitamente. */
    fun pendingGroups(): List<GroupState> = synchronized(lock) { groupMap.values.filter { it.pending && !it.left }.map { it.state } }

    fun acceptGroup(groupHex: String) = synchronized(lock) {
        groupMap[groupHex]?.let {
            it.pending = false; it.left = false; saveGroup(it); listener?.onGroupsChanged()
            emitSyncGroup(it)
        }
    }

    fun declineGroup(groupHex: String) = synchronized(lock) {
        groupMap.remove(groupHex)
        vault.delete("group/$groupHex")
        conversations.remove("g:$groupHex"); vault.delete("chat/g:$groupHex")
        listener?.onGroupsChanged()
    }

    fun createGroup(name: String, memberContactIds: List<String>): String = synchronized(lock) {
        require(memberContactIds.distinct().size < GroupState.MAX_MEMBERS) { "Too many group members." }
        require(groupMap.size < MAX_GROUPS) { "Too many groups." }
        val cards = listOf(myCard()) + memberContactIds.distinct().map { contactMap[it]?.card ?: throw IllegalArgumentException("Unknown contact.") }
        val id = ByteArray(16).also(random::nextBytes)
        val state = signGroup(id, name.trim().ifEmpty { "Grupo" }.take(64), 1, cards)
        val record = GroupRecord(state, false)
        groupMap[state.idHex] = record
        saveGroup(record)
        emitSyncGroup(record)
        broadcast(state)
        listener?.onGroupsChanged()
        state.idHex
    }

    fun addGroupMember(groupHex: String, contactId: String) = synchronized(lock) {
        val g = adminGroup(groupHex)
        val card = contactMap[contactId]?.card ?: throw IllegalArgumentException("Unknown contact.")
        if (g.state.members.any { it.contactId == contactId }) return@synchronized
        updateGroup(g, g.state.members.filter { it.contactId != myId } + card)
    }

    fun removeGroupMember(groupHex: String, contactId: String) = synchronized(lock) {
        val g = adminGroup(groupHex)
        require(contactId != myId) { "The admin cannot be removed." }
        updateGroup(g, g.state.members.filter { it.contactId != myId && it.contactId != contactId })
    }

    fun leaveGroup(groupHex: String) = synchronized(lock) {
        groupMap[groupHex]?.let {
            it.left = true; saveGroup(it); listener?.onGroupsChanged(); emitSyncGroup(it)
        }
    }

    fun sendGroup(groupHex: String, text: String): ChatMessage = synchronized(lock) {
        val g = groupMap[groupHex]?.takeIf { !it.left && !it.pending } ?: throw IllegalArgumentException("Unknown group.")
        require(text.isNotEmpty() && text.length <= MAX_TEXT_CHARS) { "Invalid message length." }
        requireOutboxRoom()
        val conv = "g:$groupHex"
        val now = clock()
        // D5a: una copia por dispositivo de cada miembro (como el 1:1 de
        // D3), con id comun, mas la copia para mis otros aparatos por
        // sincronizacion. Si nadie tiene vinculados i yo tampoco, se manda
        // el GROUP_TEXT de siempre i un cliente viejo ni se entera.
        val targets = ArrayList<Pair<Contact, LinkedDevice>>()
        for (card in g.state.members) {
            if (card.contactId == accountId) continue
            val contact = contactFor(card.contactId) ?: continue
            for (device in recipientDevices(contact)) targets += contact to device
        }
        val own = ownOtherDevices()
        val single = targets.size == g.state.members.count { it.contactId != accountId } &&
            targets.all { it.second.isPrimary }
        if (single && own.isEmpty() && linkedCertificate == null) {
            val id = Wire.hex(ByteArray(16).also(random::nextBytes))
            val payload = byteArrayOf(GROUP_TEXT) + Wire.concat(
                g.state.id, Wire.longBytes(g.state.epoch), g.state.stateHash(), Wire.utf8(text)
            )
            for ((contact, _) in targets) enqueue(contact, payload, conv, id)
            val msg = ChatMessage(id, true, accountId, text, now, MessageStatus.QUEUED)
            addMessage(conv, msg)
            poke()
            return@synchronized msg
        }
        val chatIdBytes = ByteArray(16).also(random::nextBytes)
        val chatId = Wire.hex(chatIdBytes)
        val payload = byteArrayOf(GROUP_TEXT2) + Wire.concat(
            g.state.id, Wire.longBytes(g.state.epoch), g.state.stateHash(),
            chatIdBytes, Wire.longBytes(now), Wire.utf8(text)
        )
        var queued = 0
        var lastError: Exception? = null
        for ((contact, device) in targets) {
            try {
                enqueue(deviceContact(contact, device), payload, conv, chatId,
                    awaitReceiptOverride = false)
                queued++
            } catch (e: Exception) { lastError = e }
        }
        if (targets.isNotEmpty() && queued == 0) throw lastError ?: IllegalArgumentException("Unknown group.")
        val msg = ChatMessage(chatId, true, accountId, text, now, MessageStatus.QUEUED)
        addMessage(conv, msg)
        emitSyncHistory(conv, listOf(msg))
        poke()
        msg
    }

    private fun adminGroup(hex: String): GroupRecord {
        val g = groupMap[hex]?.takeIf { !it.left } ?: throw IllegalArgumentException("Unknown group.")
        require(g.state.adminKey.contentEquals(identity.signingPublicKey)) { "Only the admin can change members." }
        return g
    }

    private fun updateGroup(g: GroupRecord, others: List<ContactCard>) {
        val state = signGroup(g.state.id, g.state.name, g.state.epoch + 1, listOf(myCard()) + others)
        g.state = state
        saveGroup(g)
        emitSyncGroup(g)
        broadcast(state)
        listener?.onGroupsChanged()
        // A los miembros echados no se les avisa: simplemente ya no reciben nada desde la epoch nueva.
    }

    private fun signGroup(id: ByteArray, name: String, epoch: Long, members: List<ContactCard>): GroupState {
        val admin = identity.signingPublicKey
        // La vista del primario k sale de una tarjeta v3 (primaryContactCard)
        // no lleva firma v2: es solo una vista interna. Meterla tal cual en
        // el estado firmado acia k el receptor la rechazara al verificar las
        // tarjetas de los miembros i la invitacion nunca llegara a
        // pendiente. En el grupo va su forma v1 (alias, bundle autentico i
        // direcciones), k es lo k el receptor sabe verificar; la identidad
        // la autentica el bundle i el estado entero lo firma el admin.
        val clean = members.map { card ->
            if (card.version >= 2 && card.signature.isEmpty()) {
                ContactCard(card.alias, card.bundle, card.addresses)
            } else card
        }
        return GroupState(id, name, epoch, admin, clean, identity.sign(GroupState.signedBytes(id, name, epoch, admin, clean)))
    }

    /**
     * Tarjetas de miembro verificadas de un estado de grupo ya autorizado
     * por su admin, o null si alguna no verifica. Una tarjeta v2 sin firma
     * es la vista del primario de una v3 metida en estados firmados antes
     * de sanearla en signGroup: se acepta solo con el bundle autentico,
     * igual k una v1, por k el estado entero ya lo cubre la firma del
     * admin i la identidad es la del bundle. Fuera de un grupo firmado
     * esa vista sigue sin valer como tarjeta.
     */
    private fun verifiedGroupMembers(state: GroupState): List<ContactCard>? = try {
        state.members.map { card ->
            if (card.version >= 2 && card.signature.isEmpty()) {
                require(card.bundle.isAuthentic()) { "bundle no autentico" }
                card
            } else ContactCard.fromBytes(card.toBytes())
        }
    } catch (_: Exception) {
        null
    }

    /** Estado de grupo parseado i verificado entero: firma del admin i tarjetas de miembros. */
    private fun parseGroupState(data: ByteArray): GroupState {
        val state = GroupState.fromBytes(data, verifyMembers = false)
        require(IdentityVerifier.verify(state.adminKey, state.signedBytes(), state.signature)) {
            "firma del admin no valida"
        }
        val members = verifiedGroupMembers(state)
            ?: throw CryptoFailure("tarjeta de miembro no valida")
        return GroupState(state.id, state.name, state.epoch, state.adminKey, members, state.signature)
    }

    private fun broadcast(state: GroupState) {
        for (card in state.members) {
            if (card.contactId == accountId) continue
            // Nada de auto-contactos: a los miembros del grupo se llega solo por su tarjeta.
            val contact = contactMap[card.contactId] ?: Contact(card.contactId, card.alias, card, false, true)
            // D5a: la actualizacion llega a cada dispositivo del miembro,
            // no solo a su primario, para k el ordenador no se kede con una
            // epoch vieja i rechace los mensajes nuebos.
            for (device in recipientDevices(contact)) {
                try {
                    enqueue(
                        deviceContact(contact, device),
                        byteArrayOf(GROUP_UPDATE) + state.toBytes(), "", null,
                        awaitReceiptOverride = false
                    )
                } catch (_: Exception) { /* un aparato caducado no bloquea al resto */ }
            }
        }
        poke()
    }

    /** Estado de grupo a mis otros aparatos (D5a): alta, epoch nueba, salir. */
    private fun emitSyncGroup(record: GroupRecord) {
        emitSyncEvent(
            SYNC_GROUP,
            Wire.concat(
                record.state.toBytes(),
                byteArrayOf(if (record.left) 1 else 0),
                byteArrayOf(if (record.pending) 1 else 0)
            )
        )
    }

    /**
     * Contacto directo si existe; si no, un contacto efimero y sin guardar
     * sacado de la tarjeta de un miembro de un grupo aceptado. Estar en un grupo nunca crea por si solo un
     * contacto directo de confianza.
     */
    private fun contactFor(contactId: String): Contact? {
        contactMap[contactId]?.let { return it }
        if (contactId == accountId) {
            // Mi propia cuenta (copias entre mis aparatos): vista interna,
            // nunca un contacto guardado ni una tarjeta repartible.
            return Contact(
                accountId, settings.alias,
                ContactCard(settings.alias, currentPrekeysLocked().bundle, myAddressesLocked(), 2, 0, 0, 0, ByteArray(0)),
                true, false
            )
        }
        for (record in groupMap.values) {
            if (record.left || record.pending) continue
            record.state.members.firstOrNull { it.contactId == contactId }?.let {
                return Contact(it.contactId, it.alias, it, false, true)
            }
        }
        return null
    }

    /**
     * [state] llega con las tarjetas de los miembros parseadas pero SIN comprobar las firmas.
     * Primero la autorizacion (el que manda es el admin, firma del admin, continuidad de
     * epoch/admin, cuota del grupo); solo despues se verifican las tarjetas, para que un
     * no-admin no nos haga verificar asta 64 tarjetas con el lock global puesto.
     * Devuelve false cuando la actualizacion se rechaza.
     */
    private fun handleGroupUpdate(senderId: String, state: GroupState): Boolean {
        if (ContactCard.idOf(state.adminKey) != senderId) return false
        if (!IdentityVerifier.verify(state.adminKey, state.signedBytes(), state.signature)) return false
        val existing = groupMap[state.idHex]
        if (existing != null && (!existing.state.adminKey.contentEquals(state.adminKey) || state.epoch <= existing.state.epoch)) return false
        if (existing == null && groupMap.size >= MAX_GROUPS) return false
        val verified = verifiedGroupMembers(state) ?: return false
        val checked = GroupState(state.id, state.name, state.epoch, state.adminKey, verified, state.signature)
        // Sustitucion de identidad: mismo alias que un miembro/contacto conocido, clave nueva.
        val knownAliases = HashMap<String, String>()
        existing?.state?.members?.forEach { knownAliases[it.alias.lowercase()] = it.contactId }
        contactMap.values.forEach { knownAliases[it.alias.lowercase()] = it.id }
        for (card in checked.members) {
            val knownId = knownAliases[card.alias.lowercase()]
            if (knownId != null && knownId != card.contactId && card.contactId != accountId) {
                listener?.onGroupIdentityAlert(checked.name, card.alias)
                return false
            }
        }
        val member = checked.members.any { it.contactId == accountId }
        if (!member) {
            if (existing != null) {
                existing.state = checked; existing.left = true; existing.pending = false
                saveGroup(existing); listener?.onGroupsChanged(); emitSyncGroup(existing)
            }
            return true
        }
        // Grupo nuevo o reentrada despues de salir/ser echado: queda pendiente asta que el
        // usuario lo acepte. Las actualizaciones de un grupo ya aceptado se aplican directas.
        val needsConsent = existing == null || existing.left || existing.pending
        val record = existing ?: GroupRecord(checked, false).also { groupMap[checked.idHex] = it }
        record.state = checked
        record.left = false
        record.pending = needsConsent
        saveGroup(record)
        listener?.onGroupsChanged()
        // D5a: mis otros aparatos se enteran del grupo i de su epoch sin
        // esperar a k el admin les mande a ellos la actualizacion.
        emitSyncGroup(record)
        return true
    }

    // --------------------------------------------------- sesiones y outbox

    private fun activeSession(contactId: String): SessionEntry? =
        sessions.values.filter { it.contactId == contactId && !it.session.needsRekey() }.maxByOrNull { it.session.createdAtMillis }

    private fun activeSession(contactId: String, deviceKey: ByteArray): SessionEntry? =
        sessions.values.filter {
            it.contactId == contactId && it.deviceKey.contentEquals(deviceKey) && !it.session.needsRekey()
        }.maxByOrNull { it.session.createdAtMillis }

    /** Epoch de la sesion activa con [contactId], para diagnostico/tests. */
    fun sessionEpoch(contactId: String): Long? = synchronized(lock) {
        activeSession(contactId)?.session?.epoch
    }

    /** Sella [payload] para [contact] y encola el frame que sale. Devuelve el id del mensaje en el cable (hex). */
    private fun enqueue(
        contact: Contact, payload: ByteArray, conversationId: String, chatMessageId: String?,
        entryOverride: SessionEntry? = null, sealWithPending: Boolean = false,
        target: LinkedDevice? = null, sessionAccountId: String = contact.id,
        awaitReceiptOverride: Boolean? = null
    ): String {
        val deviceKey = target?.deviceKey ?: entryOverride?.deviceKey ?: contact.card.identityKey
        val entry = entryOverride ?: activeSession(sessionAccountId, deviceKey) ?: run {
            require(contact.card.bundle.isUsableAt(clock())) {
                "La tarjeta de ${contact.alias} ha caducado; pide una nueva para iniciar sesion."
            }
            val (initiation, session) = HybridHandshake.initiate(identity, contact.card.bundle, policy, clock)
            SessionEntry(sessionAccountId, deviceKey, session, initiation.toBytes())
                .also { sessions[Wire.hex(session.sessionId)] = it }
        }
// Disparo del ratchet de epoch: ofrecer claves efimeras nuevas antes de sellar
        // payloads del usuario cuando toca. La oferta en si se sella en la cadena actual
        // y se encola primero; el texto va detras en la misma cadena.
        if (entry.init == null && !sealWithPending && payload.isNotEmpty() &&
            (payload[0] == TEXT || payload[0] == TEXT2 || payload[0] == GROUP_TEXT) && entry.session.rekeyDue()
        ) {
            entry.session.makeRekeyOffer()?.let { offer ->
                enqueue(contact, byteArrayOf(REKEY_OFFER) + offer, "", null, entryOverride = entry, target = target)
            }
        }
        val wire = if (sealWithPending) entry.session.sealPending(payload) else entry.session.seal(payload)
        val messageId = Wire.hex(Session.messageIdOf(wire))
        val sessionHex = Wire.hex(entry.session.sessionId)
        val init = entry.init
        val frame = if (init != null) byteArrayOf(FRAME_INIT) + Wire.concat(init, wire) else byteArrayOf(FRAME_DATA) + wire
        saveSession(sessionHex)
        outbox += OutboxItem(
            contact.id, frame, clock() + Session.DEFAULT_TTL_MILLIS, sessionHex, init != null,
            conversationId, chatMessageId ?: messageId,
            awaitReceipt = awaitReceiptOverride
                ?: (conversationId == contact.id && payload.isNotEmpty() && payload[0] == TEXT),
            deviceKeyHex = Wire.hex(deviceKey),
            addresses = target?.addresses ?: contact.card.addresses,
            wireMessageId = messageId,
            mailboxTag = entry.session.tagToPeer()
        )
        saveOutbox()
        // Despertar aki, en el unico sitio donde nace un item del outbox, i
        // no en cada llamante: un encolado sin poke() (ya paso con la oferta
        // de rekey del INIT) dejaba el frame dormido asta el siguiente
        // sondeo, k en idle llega a 300 s. Los poke() de los llamantes se
        // kedan, no estorban.
        poke()
        return messageId
    }

    // -------------------------------------------------------------- recibiendo

    /**
     * Punto de entrada de cada frame que llega (TCP o relay).
     * AcceptedPersisted/Duplicate son los unicos resultados que un transporte puede confirmar con ACK
     * positivo o por los que se puede borrar un blob del relay sin pensarselo dos veces;
     * haber la politica de borrado en docs/relay-protocol-v2.md.
     */
    fun handleFrame(frame: ByteArray): FrameResult = synchronized(lock) {
        if (frame.size > org.nexus.p2p.transport.Frames.MAX_MESSAGE_BYTES) {
            return@synchronized FrameResult.RejectedInvalid
        }
        try { vault.batch { process(frame) } } catch (_: Exception) { FrameResult.InternalError }
    }

    /** Cuota del outbox para envios que hace el usuario; los recibos/control nunca se bloquean por ella. */
    private fun requireOutboxRoom() {
        require(outbox.size < MAX_OUTBOX_ITEMS && outbox.sumOf { it.frame.size } < MAX_OUTBOX_BYTES) {
            "Outbox is full; wait for delivery or expiry."
        }
    }

    /** Limite de ritmo de sesiones nuevas por contacto y global (ventana fija de una hora). */
    private fun allowInitiation(contactId: String, limit: Int = MAX_INIT_PER_CONTACT_HOUR): Boolean {
        val now = clock()
        if (initAttempts.size > 1024) initAttempts.entries.removeAll { now - it.value[0] > 3600_000 }
        val entry = initAttempts.getOrPut(contactId) { longArrayOf(now, 0) }
        if (now - entry[0] > 3600_000) { entry[0] = now; entry[1] = 0 }
        if (now - initGlobal[0] > 3600_000) { initGlobal[0] = now; initGlobal[1] = 0 }
        if (entry[1] >= limit || initGlobal[1] >= MAX_INIT_GLOBAL_HOUR) return false
        entry[1]++
        initGlobal[1]++
        return true
    }

    /** Tira las sesiones muertas hace mucho para que las cuotas midan el estado vivo, tambien en marcha. */
    private fun pruneSessions() {
        val cutoff = clock() - 14L * 24 * 3600 * 1000
        sessions.entries.filter { it.value.session.createdAtMillis < cutoff }
            .forEach { sessions.remove(it.key); vault.delete("session/${it.key}") }
    }

    private fun process(frame: ByteArray): FrameResult {
        if (frame.size < 2) return FrameResult.RejectedInvalid
        return when (frame[0]) {
            FRAME_INIT -> {
                val parts = try { Wire.split(frame.copyOfRange(1, frame.size)) }
                    catch (_: Exception) { return FrameResult.RejectedInvalid }
                if (parts.size != 2) return FrameResult.RejectedInvalid
                val initiation = try { Initiation.fromBytes(parts[0]) }
                    catch (_: Exception) { return FrameResult.RejectedInvalid }
                val packet = parts[1]
                // Fase 5D: sealed sender — el contacto solo se conoce despues de
                // abrir el sobre y verificar la firma de abajo.
                var contactId = ""
                var acceptedCreatedAt = 0L
                var acceptedIdentity = ByteArray(0)
                // Fase 5D2: el paquete ya no lleva sessionId; se enruta por la
                // etiqueta rotativa de su contador. Si alguna sesion viva la
                // reconoce, es un INIT repetido i se trata como paquete normal.
                val counter = Session.counterOf(packet) ?: return FrameResult.RejectedInvalid
                val known = sessions.values.firstOrNull { it.session.matchesRouteTag(packet, counter) }
                var pending: SessionEntry? = null
                if (known == null) {
                    // Anti-replay: una iniciacion ya aceptada una vez nunca
                    // crea una segunda sesion, ni despues de borrar/restaurar.
                    pruneInitiationSeenLocked()
                    if (vault.get("initSeen/" + initiationSeenKey(initiation)) != null) {
                        return FrameResult.Duplicate
                    }
                    pruneSessions()
                    if (sessions.size >= MAX_SESSIONS) return FrameResult.RejectedInvalid
                    if (!allowInitiation("sealed-preauth", MAX_INIT_GLOBAL_HOUR)) return FrameResult.RejectedInvalid
                    prunePrekeysLocked()
                    var session: Session? = null
                    for (set in prekeys) {
                        try { val accepted = HybridHandshake.acceptDetailed(set.prekeys, initiation, policy, clock); session = accepted.session; contactId = resolveAccount(accepted.identityKey) ?: ContactCard.idOf(accepted.identityKey); acceptedCreatedAt = accepted.createdAtMillis; acceptedIdentity = accepted.identityKey; break }
                        catch (e: SessionFailure) {
                            if (e.reason == SessionFailureReason.MESSAGE_EXPIRED) {
                                return FrameResult.RejectedExpired
                            }
                            if (e.reason != SessionFailureReason.BAD_SIGNATURE) return FrameResult.RejectedInvalid
                        }
                    }
                    if (session == null || !session.matchesRouteTag(packet, counter)) return FrameResult.RejectedInvalid
                    if (contactId != accountId && contactMap[contactId] == null) {
                        if (notifiedUnknown.size > 100) notifiedUnknown.clear()
                        if (notifiedUnknown.add(contactId)) {
                            listener?.onUnknownSender(IdentityVerifier.fingerprint(acceptedIdentity))
                        }
                        session.close()
                        // Se deja en el relay: igual el contacto se añade luego.
                        return FrameResult.RejectedUnknown
                    }
                    if (sessions.values.count { it.contactId == contactId } >= MAX_SESSIONS_PER_CONTACT) {
                        session.close()
                        return FrameResult.RejectedInvalid
                    }
                    // Todabia no se guarda: openPacket solo lo guarda si el primer
                    // paquete se autentica, para que los INIT de basura no llenen el vault.
                    pending = SessionEntry(contactId, acceptedIdentity, session, null)
                }
                val result = openPacket(packet, pending, known)
                if (pending != null) {
                    if (result == FrameResult.AcceptedPersisted || result == FrameResult.Duplicate) {
                        vault.put(
                            "initSeen/" + initiationSeenKey(initiation),
                            Wire.longBytes(acceptedCreatedAt + HybridHandshake.MAX_INIT_AGE_MILLIS)
                        )
                        markPrekeyUsedLocked(initiation.bundleId)
                        // Aportacion efimera del que responde: ofrecer una epoch nueva
                        // enseguida para que la raiz deje de depender solo
                        // del iniciador y del bundle (que dura poco).
                        val contact = contactFor(contactId)
                        if (contact != null) {
                            pending.session.makeRekeyOffer(force = true)?.let { offer ->
                                enqueue(contact, byteArrayOf(REKEY_OFFER) + offer, "", null,
                                    entryOverride = pending, target = deviceFor(contact, pending.deviceKey))
                                poke() // sin esto el worker dormido no la manda asta el siguiente sondeo
                            }
                        }
                    } else {
                        val pendingHex = Wire.hex(pending.session.sessionId)
                        sessions.remove(pendingHex)?.session?.close()
                        vault.delete("session/" + pendingHex)
                    }
                }
                result
            }
            FRAME_DATA -> openPacket(frame.copyOfRange(1, frame.size))
            else -> FrameResult.RejectedInvalid
        }
    }

    private fun openPacket(
        packet: ByteArray, pending: SessionEntry? = null, known: SessionEntry? = null
    ): FrameResult {
        val counter = Session.counterOf(packet) ?: return FrameResult.RejectedInvalid
        // Sin sessionId en el cable, la sesion se busca por su etiqueta de ruta
        // para ese contador. Son como mucho MAX_SESSIONS sesiones i unas pocas
        // derivaciones HKDF por sesion: acotado, i solo se abre la k coincide.
        val entry = pending ?: known
            ?: sessions.values.firstOrNull { it.session.matchesRouteTag(packet, counter) }
            ?: return FrameResult.RejectedUnknown
        val hex = Wire.hex(entry.session.sessionId)
        val opened = try { entry.session.open(packet) } catch (e: SessionFailure) {
            return when (e.reason) {
                SessionFailureReason.MESSAGE_EXPIRED -> FrameResult.RejectedExpired
                SessionFailureReason.REPLAY -> {
                    val contact = contactMap[entry.contactId]
                    val messageId = Session.messageIdOf(packet)
                    if (contact != null && conversations[contact.id]?.any {
                            it.wireId == Wire.hex(messageId) || it.id == Wire.hex(messageId)
                        } == true) {
                        enqueue(contact, byteArrayOf(RECEIPT) + Wire.concat(messageId, byteArrayOf(1)), "", null,
                            entryOverride = entry, target = deviceFor(contact, entry.deviceKey))
                        poke()
                    }
                    FrameResult.Duplicate
                }
                else -> FrameResult.RejectedInvalid
            }
        }
        // D5a: una sesion vieja con un aparato mio revocado o caducado ya
        // no autentica nada, aunke la sesion siga guardada: se borra i se
        // rechaza. (El aviso de revocacion va en sentido contrario.)
        if (entry.contactId == accountId &&
            !entry.deviceKey.contentEquals(identity.signingPublicKey) &&
            resolveAccount(entry.deviceKey) != accountId
        ) {
            sessions.remove(hex)?.session?.close()
            vault.delete("session/$hex")
            return FrameResult.RejectedInvalid
        }
        if (pending != null) sessions[hex] = pending // primer paquete autenticado: ahora si se guarda
        if (entry.init != null) entry.init = null
        saveSession(hex)
        if (opened.plaintext.isEmpty()) return FrameResult.RejectedInvalid
        val body = opened.plaintext.copyOfRange(1, opened.plaintext.size)
        val contact = contactFor(entry.contactId) ?: return FrameResult.RejectedUnknown
        return when (opened.plaintext[0]) {
            TEXT, TEXT2 -> {
                // TEXT es el 1:1 de siempre; TEXT2 (D3) lleva el id comun a
                // todas las copias i la hora de envio, para k el mismo
                // mensaje sea el mismo en cada aparato.
                val chatId: String
                val text: String
                val sentAt: Long
                if (opened.plaintext[0] == TEXT2) {
                    val f = try { Wire.split(body) } catch (_: Exception) { return FrameResult.RejectedInvalid }
                    if (f.size != 3 || f[0].size != 16 || f[1].size != 8 || f[2].size > MAX_TEXT_BYTES) {
                        if (pending != null) { sessions.remove(hex); vault.delete("session/$hex") }
                        return FrameResult.RejectedInvalid
                    }
                    chatId = Wire.hex(f[0]); text = Wire.string(f[2])
                    val claimed = Wire.toLong(f[1])
                    sentAt = if (claimed in (clock() - 30L * DAY_MILLIS)..(clock() + DAY_MILLIS)) claimed else clock()
                } else {
                    if (body.size > MAX_TEXT_BYTES) {
                        if (pending != null) { sessions.remove(hex); vault.delete("session/$hex") }
                        return FrameResult.RejectedInvalid
                    }
                    chatId = Wire.hex(opened.messageId); text = Wire.string(body); sentAt = clock()
                }
                if (text.isEmpty() || text.length > MAX_TEXT_CHARS || contact.id == accountId) {
                    if (pending != null) { sessions.remove(hex); vault.delete("session/$hex") }
                    return FrameResult.RejectedInvalid
                }
                val added = addMessage(
                    contact.id,
                    ChatMessage(chatId, false, contact.id, text, sentAt, MessageStatus.RECEIVED)
                        .also { it.wireId = Wire.hex(opened.messageId) }
                )
                enqueue(contact, byteArrayOf(RECEIPT) + Wire.concat(opened.messageId, byteArrayOf(1)), "", null,
                    entryOverride = entry, target = deviceFor(contact, entry.deviceKey))
                poke()
                // D4: si el remitente no hizo fan-out (tarjeta v2), mis otros
                // aparatos reciben el mensaje por sincronizacion. Si lo hizo,
                // el id comun deduplica i no pasa nada.
                if (added) emitSyncHistory(
                    contact.id,
                    listOf(ChatMessage(chatId, false, contact.id, text, sentAt, MessageStatus.RECEIVED)
                        .also { it.wireId = Wire.hex(opened.messageId) })
                )
                if (added) FrameResult.AcceptedPersisted else FrameResult.Duplicate
            }
            SELF_COPY -> {
                // Copia de un mensaje k mande desde otro aparato mio. Solo
                // vale si la sesion es con un dispositivo de mi cuenta i no
                // conmigo mismo; si no, es basura o suplantacion.
                if (entry.contactId != accountId ||
                    entry.deviceKey.contentEquals(identity.signingPublicKey)
                ) return FrameResult.RejectedInvalid
                val f = try { Wire.split(body) } catch (_: Exception) { return FrameResult.RejectedInvalid }
                if (f.size != 7 || f[2].size != 16 || f[3].size != 8 || f[4].size > MAX_TEXT_BYTES ||
                    f[5].size != 1
                ) return FrameResult.RejectedInvalid
                val convId = Wire.string(f[0])
                val text = Wire.string(f[4])
                if (convId.isEmpty() || convId == accountId || text.isEmpty() ||
                    text.length > MAX_TEXT_CHARS
                ) return FrameResult.RejectedInvalid
                // Si este aparato aun no conoce al contacto (la sincronizacion
                // de contactos es D4), la copia trae su tarjeta para poder
                // enseñar la conversacion i responder.
                if (contactMap[convId] == null && f[6].isNotEmpty()) {
                    try {
                        when (f[5][0].toInt()) {
                            3 -> upsertAccountContact(AccountCard.fromBytes(f[6], clock()))
                            2 -> upsertContact(ContactCard.fromBytes(f[6]), viaGroup = false)
                        }
                    } catch (_: Exception) { /* tarjeta vieja: el mensaje se guarda igual */ }
                }
                val claimed = Wire.toLong(f[3])
                val sentAt = if (claimed in (clock() - 30L * DAY_MILLIS)..(clock() + DAY_MILLIS)) claimed else clock()
                val added = addMessage(
                    convId,
                    ChatMessage(Wire.hex(f[2]), true, accountId, text, sentAt, MessageStatus.SENT)
                )
                if (added) FrameResult.AcceptedPersisted else FrameResult.Duplicate
            }
            RECEIPT -> {
                val f = try { Wire.split(body) } catch (_: Exception) { return FrameResult.RejectedInvalid }
                if (f.size != 2 || f[0].size != 16 || f[1].size != 1) return FrameResult.RejectedInvalid
                val receiptId = Wire.hex(f[0])
                // D3: el recibo nombra la copia en el cable; el estado es del
                // mensaje comun i solo sube (entregado/leido por cualkier aparato).
                val copies = outbox.filter {
                    it.wireMessageId == receiptId || (it.wireMessageId.isEmpty() && it.chatMessageId == receiptId)
                }
                if (copies.isNotEmpty()) { outbox.removeAll(copies); saveOutbox() }
                // Si la copia ya salio del outbox (el READ llega despues de
                // los DELIVERED de cada aparato), la correspondencia copia ->
                // mensaje comun esta en el wireId guardado con el mensaje.
                val chatId = copies.firstOrNull()?.chatMessageId
                    ?: conversations[contact.id]?.firstOrNull {
                        it.outgoing && receiptId in it.wireId.split(",")
                    }?.id
                    ?: receiptId
                val newStatus = if (f[1][0].toInt() == 2) MessageStatus.READ else MessageStatus.DELIVERED
                updateStatus(contact.id, chatId, newStatus)
                // D4: la copia propia en el ordenador deja de kedarse en
                // SENT: entregado/leido se refleja en todos mis aparatos.
                emitSyncState(contact.id, chatId, newStatus)
                FrameResult.AcceptedPersisted
            }
            SYNC -> {
                // D4: sincronizacion solo entre aparatos de mi cuenta con
                // certificado vivo (resolveAccount ya lo exigio al iniciar la
                // sesion; aki se repite por si el certificado caduco despues)
                // i nunca conmigo mismo. Un contacto normal k mande SYNC es
                // basura o suplantacion i se rechaza.
                if (entry.contactId != accountId ||
                    entry.deviceKey.contentEquals(identity.signingPublicKey) ||
                    resolveAccount(entry.deviceKey) != accountId
                ) return FrameResult.RejectedInvalid
                if (body.size > MAX_SYNC_PAYLOAD_BYTES) return FrameResult.RejectedInvalid
                val events = try { Wire.split(body, maxFields = 256, maxFieldBytes = MAX_SYNC_PAYLOAD_BYTES) }
                    catch (_: Exception) { return FrameResult.RejectedInvalid }
                var ok = true
                for (event in events) {
                    if (!applySyncEvent(entry, event)) ok = false
                }
                if (ok) FrameResult.AcceptedPersisted else FrameResult.RejectedInvalid
            }
            GROUP_TEXT -> {
                val f = try { Wire.split(body) } catch (_: Exception) { return FrameResult.RejectedInvalid }
                if (f.size != 4 || f[0].size != 16 || f[1].size != 8 || f[2].size != 16 || f[3].size > MAX_TEXT_BYTES) {
                    return FrameResult.RejectedInvalid
                }
                val groupText = Wire.string(f[3])
                if (groupText.isEmpty() || groupText.length > MAX_TEXT_CHARS) return FrameResult.RejectedInvalid
                val groupHex = Wire.hex(f[0])
                val g = groupMap[groupHex]?.takeIf { !it.left && !it.pending } ?: return FrameResult.RejectedUnknown
                if (Wire.toLong(f[1]) != g.state.epoch || !f[2].contentEquals(g.state.stateHash())) {
                    return FrameResult.RejectedInvalid // epoch vieja / otro conjunto de miembros
                }
                if (g.state.members.none { it.contactId == contact.id }) return FrameResult.RejectedInvalid
                val groupMsg = ChatMessage(
                    Wire.hex(opened.messageId), false, contact.id, groupText, clock(), MessageStatus.RECEIVED
                )
                val added = addMessage("g:$groupHex", groupMsg)
                if (added) emitSyncHistory("g:$groupHex", listOf(groupMsg))
                if (added) FrameResult.AcceptedPersisted else FrameResult.Duplicate
            }
            GROUP_TEXT2 -> {
                // D5a: texto de grupo con fan-out: id comun a todas las
                // copias i hora de envio, como TEXT2 en el 1:1.
                val f = try { Wire.split(body) } catch (_: Exception) { return FrameResult.RejectedInvalid }
                if (f.size != 6 || f[0].size != 16 || f[1].size != 8 || f[2].size != 16 ||
                    f[3].size != 16 || f[4].size != 8 || f[5].size > MAX_TEXT_BYTES
                ) return FrameResult.RejectedInvalid
                val groupText = Wire.string(f[5])
                if (groupText.isEmpty() || groupText.length > MAX_TEXT_CHARS) return FrameResult.RejectedInvalid
                val groupHex = Wire.hex(f[0])
                val g = groupMap[groupHex]?.takeIf { !it.left && !it.pending } ?: return FrameResult.RejectedUnknown
                if (Wire.toLong(f[1]) != g.state.epoch || !f[2].contentEquals(g.state.stateHash())) {
                    return FrameResult.RejectedInvalid
                }
                if (g.state.members.none { it.contactId == contact.id }) return FrameResult.RejectedInvalid
                val claimed = Wire.toLong(f[4])
                val sentAt = if (claimed in (clock() - 30L * DAY_MILLIS)..(clock() + DAY_MILLIS)) claimed else clock()
                val msg = ChatMessage(Wire.hex(f[3]), false, contact.id, groupText, sentAt, MessageStatus.RECEIVED)
                    .also { it.wireId = Wire.hex(opened.messageId) }
                val added = addMessage("g:$groupHex", msg)
                if (added) emitSyncHistory("g:$groupHex", listOf(msg))
                if (added) FrameResult.AcceptedPersisted else FrameResult.Duplicate
            }
            ACCOUNT_CARD -> {
                // D5a: tarjeta v3 nueba de un contacto (vinculo, revocacion o
                // renovacion). Solo vale si la manda esa misma cuenta por una
                // sesion ya autenticada i no es rollback de generacion ni de
                // epoca de revocacion; al aplicarla se purgan las sesiones
                // con los dispositivos k ya no esten.
                if (body.size > 64 * 1024 || contact.id == accountId) return FrameResult.RejectedInvalid
                val card = try { AccountCard.fromBytes(body, clock()) }
                    catch (_: Exception) { return FrameResult.RejectedInvalid }
                if (card.contactId != contact.id) return FrameResult.RejectedInvalid
                val existing = contactMap[contact.id]
                if (existing?.accountCard != null &&
                    (card.generation < existing.accountCard!!.generation ||
                        card.revocationEpoch < existing.accountCard!!.revocationEpoch)
                ) return FrameResult.AcceptedPersisted // vieja: se ignora, no es basura
                val oldEpoch = existing?.accountCard?.revocationEpoch ?: 0L
                val updated = try { upsertAccountContact(card) }
                    catch (_: Exception) { return FrameResult.RejectedInvalid }
                emitSyncContact(updated)
                // Si administro grupos con este miembro i su epoca de
                // revocacion a subido, roto la epoch del grupo: el aparato
                // revocado no deve seguir leyendo con la epoch anterior.
                if (card.revocationEpoch > oldEpoch) {
                    for (record in groupMap.values.toList()) {
                        if (!record.left &&
                            record.state.adminKey.contentEquals(identity.signingPublicKey) &&
                            record.state.members.any { it.contactId == contact.id }
                        ) {
                            updateGroup(
                                record,
                                record.state.members.filter { it.contactId != accountId }
                            )
                        }
                    }
                }
                FrameResult.AcceptedPersisted
            }
            GROUP_UPDATE -> {
                if (body.size > MAX_GROUP_UPDATE_BYTES) return FrameResult.RejectedInvalid
                val state = try { GroupState.fromBytes(body, verifyMembers = false) }
                    catch (_: Exception) { return FrameResult.RejectedInvalid }
                if (handleGroupUpdate(contact.id, state)) FrameResult.AcceptedPersisted
                else FrameResult.RejectedInvalid
            }
            REKEY_OFFER -> {
                val accept = entry.session.handleRekeyOffer(body)
                saveSession(hex)
                if (accept != null) {
                    enqueue(contact, byteArrayOf(REKEY_ACCEPT) + accept, "", null, entryOverride = entry, target = deviceFor(contact, entry.deviceKey))
                    poke()
                }
                FrameResult.AcceptedPersisted
            }
            REKEY_ACCEPT -> {
                val confirm = entry.session.handleRekeyAccept(body)
                saveSession(hex)
                if (confirm != null) {
                    enqueue(
                        contact, byteArrayOf(REKEY_CONFIRM) + confirm, "", null,
                        entryOverride = entry, sealWithPending = true,
                        target = deviceFor(contact, entry.deviceKey)
                    )
                    poke()
                }
                FrameResult.AcceptedPersisted
            }
            REKEY_CONFIRM -> {
                // open() ya a cambiado de epoch si este paquete se a autenticado
                // con la cadena pendiente; el MAC lo ata a la transcripcion.
                val ack = entry.session.verifyRekeyConfirm(body)
                saveSession(hex)
                if (ack != null) {
                    enqueue(contact, byteArrayOf(REKEY_CONFIRM) + ack, "", null, entryOverride = entry, target = deviceFor(contact, entry.deviceKey))
                    poke()
                }
                FrameResult.AcceptedPersisted
            }
            else -> FrameResult.RejectedInvalid
        }
    }


    // ------------------------------------------ sincronizacion (D4)

    // Tipos de evento SYNC. El evento lleva reloj logico i clave del aparato
    // k lo emite; la sesion por par de aparatos ya autentica k ese aparato
    // es de mi cuenta, i el campo tiene k coincidir con el de la sesion.
    private fun nextSyncLamport(): Long {
        syncClock++
        vault.put("syncClock", Wire.longBytes(syncClock))
        return syncClock
    }

    private fun syncMarkBytes(lamport: Long, deviceKey: ByteArray): ByteArray =
        Wire.concat(Wire.longBytes(lamport), deviceKey)

    /** Compara marcas (reloj, aparato): positivo si la primera gana. */
    private fun compareSyncMark(aLamport: Long, aDevice: ByteArray, raw: ByteArray?): Int {
        if (raw == null) return 1
        val f = try { Wire.split(raw) } catch (_: Exception) { return 1 }
        if (f.size != 2 || f[0].size != 8) return 1
        val bLamport = Wire.toLong(f[0])
        if (aLamport != bLamport) return if (aLamport > bLamport) 1 else -1
        return Wire.hex(aDevice).compareTo(Wire.hex(f[1]))
    }

    private fun syncEventBytes(type: Byte, body: ByteArray, lamport: Long): ByteArray =
        Wire.concat(
            Wire.longBytes(lamport), identity.signingPublicKey,
            byteArrayOf(type), body
        )

    /** Manda un evento a mis otros aparatos. Sin aparatos, no cuesta nada. */
    private fun emitSyncEvent(type: Byte, body: ByteArray, lamport: Long = nextSyncLamport()) {
        val own = ownOtherDevices()
        if (own.isEmpty()) return
        val payload = byteArrayOf(SYNC) + Wire.concat(listOf(syncEventBytes(type, body, lamport)))
        for (device in own) {
            try {
                enqueue(
                    selfContact(device), payload, "", null,
                    sessionAccountId = accountId, awaitReceiptOverride = false
                )
            } catch (_: Exception) { /* un aparato mio caducado no bloquea */ }
        }
    }

    private fun emitSyncContact(contact: Contact) {
        val kind: Byte
        val cardBytes: ByteArray
        when {
            contact.accountCard != null -> { kind = 3; cardBytes = contact.accountCard!!.toBytes() }
            contact.card.signature.isNotEmpty() -> { kind = 2; cardBytes = contact.card.toBytes() }
            else -> return // tarjeta v1 sin firma: no se reparte por sincronizacion
        }
        emitSyncEvent(
            SYNC_CONTACT,
            Wire.concat(
                byteArrayOf(kind), cardBytes,
                byteArrayOf(if (contact.verified) 1 else 0),
                byteArrayOf(if (contact.viaGroup) 1 else 0)
            )
        )
    }

    private fun emitSyncState(conv: String, msgId: String, status: MessageStatus) {
        if (ownOtherDevices().isEmpty()) return
        emitSyncEvent(
            SYNC_STATE,
            Wire.concat(Wire.utf8(conv), Wire.utf8(msgId), byteArrayOf(status.ordinal.toByte()))
        )
    }

    private fun emitSyncHistory(conv: String, messages: List<ChatMessage>) {
        if (messages.isEmpty() || ownOtherDevices().isEmpty()) return
        emitSyncEvent(
            SYNC_HISTORY,
            Wire.concat(listOf(Wire.utf8(conv)) + messages.map { it.toBytes() })
        )
    }

    /** Pide la foto inicial a mis otros aparatos (el primario la manda). */
    fun requestSync() = synchronized(lock) {
        emitSyncEvent(SYNC_REQUEST, Wire.concat(emptyList()))
    }

    /**
     * Foto inicial para un aparato mio: alias, contactos i historial
     * reciente acotado, en frames SYNC troceados. Idempotente: aplicarla
     * dos veces no duplica contactos ni mensajes.
     */
    private fun sendSyncSnapshot(device: LinkedDevice) {
        val lamport = nextSyncLamport()
        val events = ArrayList<ByteArray>()
        events += syncEventBytes(
            SYNC_ALIAS, Wire.concat(Wire.utf8(settings.alias)), lamport
        )
        for (contact in contactMap.values) {
            val kind: Byte
            val cardBytes: ByteArray
            when {
                contact.accountCard != null -> { kind = 3; cardBytes = contact.accountCard!!.toBytes() }
                contact.card.signature.isNotEmpty() -> { kind = 2; cardBytes = contact.card.toBytes() }
                else -> continue
            }
            events += syncEventBytes(
                SYNC_CONTACT,
                Wire.concat(
                    byteArrayOf(kind), cardBytes,
                    byteArrayOf(if (contact.verified) 1 else 0),
                    byteArrayOf(if (contact.viaGroup) 1 else 0)
                ),
                lamport
            )
        }
        var historyTotal = 0
        var snapshotBytes = events.sumOf { it.size }
        for (record in groupMap.values) {
            events += syncEventBytes(
                SYNC_GROUP,
                Wire.concat(
                    record.state.toBytes(),
                    byteArrayOf(if (record.left) 1 else 0),
                    byteArrayOf(if (record.pending) 1 else 0)
                ),
                lamport
            )
        }
        for ((conv, messages) in conversations) {
            val recent = messages.takeLast(MAX_SYNC_HISTORY_PER_CHAT)
            var chunk = ArrayList<ChatMessage>()
            var chunkBytes = 0
            fun flushChunk() {
                if (chunk.isEmpty()) return
                events += syncEventBytes(
                    SYNC_HISTORY,
                    Wire.concat(listOf(Wire.utf8(conv)) + chunk.map { it.toBytes() }),
                    lamport
                )
                chunk = ArrayList(); chunkBytes = 0
            }
            for (msg in recent) {
                if (historyTotal >= MAX_SYNC_HISTORY_TOTAL) break
                val size = msg.toBytes().size + 4
                if (snapshotBytes + size > MAX_SYNC_SNAPSHOT_BYTES) break
                if (chunkBytes + size > MAX_SYNC_CHUNK_BYTES) flushChunk()
                chunk += msg; chunkBytes += size; snapshotBytes += size; historyTotal++
            }
            flushChunk()
        }
        events += syncEventBytes(SYNC_SNAPSHOT_END, Wire.concat(emptyList()), lamport)
        // Trocear eventos en frames acotados, en orden: el fin de foto va
        // el ultimo i marca k ya no ay k pedirla al arrancar.
        var batch = ArrayList<ByteArray>()
        var batchBytes = 0
        fun flushBatch() {
            if (batch.isEmpty()) return
            val payload = byteArrayOf(SYNC) + Wire.concat(batch)
            try {
                enqueue(
                    selfContact(device), payload, "", null,
                    sessionAccountId = accountId, awaitReceiptOverride = false
                )
            } catch (_: Exception) { /* se puede volver a pedir con requestSync */ }
            batch = ArrayList(); batchBytes = 0
        }
        for (event in events) {
            if (batchBytes + event.size + 4 > MAX_SYNC_CHUNK_BYTES) flushBatch()
            batch += event; batchBytes += event.size + 4
        }
        flushBatch()
    }

    /** Aplica un evento de un aparato mio. False si viene mal formado. */
    private fun applySyncEvent(entry: SessionEntry, raw: ByteArray): Boolean {
        val f = try { Wire.split(raw, maxFields = 4, maxFieldBytes = MAX_SYNC_PAYLOAD_BYTES) }
            catch (_: Exception) { return false }
        if (f.size != 4 || f[0].size != 8 || f[1].size != 32 || f[2].size != 1) return false
        val lamport = Wire.toLong(f[0])
        val fromDevice = f[1]
        // El evento dice de k aparato viene i la sesion lo confirma: si no
        // coinciden, alguien esta reenviando eventos ajenos.
        if (!fromDevice.contentEquals(entry.deviceKey)) return false
        if (lamport > syncClock) {
            syncClock = lamport
            vault.put("syncClock", Wire.longBytes(syncClock))
        }
        val body = f[3]
        return try {
            when (f[2][0]) {
                SYNC_CONTACT -> {
                    val b = Wire.split(body, maxFields = 4, maxFieldBytes = 64 * 1024)
                    if (b.size != 4 || b[0].size != 1) return false
                    val contact = when (b[0][0].toInt()) {
                        3 -> AccountCard.fromBytes(b[1], clock()).let { card ->
                            if (card.contactId == accountId) return true
                            if (compareSyncMark(lamport, fromDevice, vault.get("syncTomb/${card.contactId}")) <= 0) {
                                return true // borrado mas nuevo: la foto vieja no resucita
                            }
                            upsertAccountContact(card)
                        }
                        2 -> ContactCard.fromBytes(b[1]).let { card ->
                            if (card.contactId == accountId) return true
                            if (compareSyncMark(lamport, fromDevice, vault.get("syncTomb/${card.contactId}")) <= 0) {
                                return true
                            }
                            upsertContact(card, viaGroup = b[3][0].toInt() == 1)
                        }
                        else -> return false
                    }
                    contact.verified = b[2][0].toInt() == 1
                    saveContact(contact)
                    listener?.onContactsChanged()
                    true
                }
                SYNC_CONTACT_DELETE -> {
                    val b = Wire.split(body, maxFields = 2)
                    if (b.size != 2 || b[1].size != 1) return false
                    val id = Wire.string(b[0])
                    if (id == accountId) return true
                    if (compareSyncMark(lamport, fromDevice, vault.get("syncTomb/$id")) <= 0) return true
                    vault.put("syncTomb/$id", syncMarkBytes(lamport, fromDevice))
                    contactMap.remove(id)
                    vault.delete("contact/$id")
                    sessions.entries.filter { it.value.contactId == id }
                        .forEach { sessions.remove(it.key); vault.delete("session/${it.key}") }
                    outbox.removeAll { it.contactId == id }
                    saveOutbox()
                    if (b[1][0].toInt() == 1) {
                        conversations.remove(id)
                        vault.delete("chat/$id")
                    }
                    listener?.onContactsChanged()
                    true
                }
                SYNC_ALIAS -> {
                    val b = Wire.split(body, maxFields = 1)
                    if (b.size != 1) return false
                    if (compareSyncMark(lamport, fromDevice, vault.get("syncAliasMark")) <= 0) return true
                    vault.put("syncAliasMark", syncMarkBytes(lamport, fromDevice))
                    val alias = Wire.string(b[0]).trim().ifEmpty { "NEXUS" }.take(64)
                    if (alias != settings.alias) {
                        settings.alias = alias
                        saveSettings()
                        listener?.onContactsChanged()
                    }
                    true
                }
                SYNC_STATE -> {
                    val b = Wire.split(body, maxFields = 3)
                    if (b.size != 3 || b[2].size != 1) return false
                    val conv = Wire.string(b[0])
                    val msgId = Wire.string(b[1])
                    val status = MessageStatus.values().getOrNull(b[2][0].toInt()) ?: return false
                    val msg = conversations[conv]?.firstOrNull { it.id == msgId }
                    if (msg == null) {
                        // Estado antes k el mensaje: se guarda i addMessage lo aplica.
                        vault.put("syncState/$conv/$msgId", byteArrayOf(status.ordinal.toByte()))
                    } else if (msg.outgoing) {
                        updateStatus(conv, msgId, status)
                    } else if (status == MessageStatus.READ && msg.status == MessageStatus.RECEIVED) {
                        msg.status = MessageStatus.READ
                        saveChat(conv)
                        listener?.onMessageUpdated(conv, msg)
                    }
                    true
                }
                SYNC_HISTORY -> {
                    val b = Wire.split(body, maxFields = 512, maxFieldBytes = 128 * 1024)
                    if (b.isEmpty()) return false
                    val conv = Wire.string(b[0])
                    if (conv.isEmpty() || conv == accountId) return true
                    var changed = false
                    for (rawMsg in b.drop(1)) {
                        val incoming = ChatMessage.fromBytes(rawMsg)
                        if (incoming.text.isEmpty() || incoming.text.length > MAX_TEXT_CHARS) continue
                        val existing = conversations[conv]?.firstOrNull { it.id == incoming.id }
                        if (existing == null) {
                            // addMessage ordena al final; el historial viejo se
                            // reordena por hora despues de meter el lote.
                            if (addMessage(conv, incoming)) changed = true
                        } else {
                            // Mismo mensaje: solo puede subir el estado.
                            val before = existing.status
                            if (existing.outgoing && statusRank(incoming.status) > statusRank(existing.status)) {
                                existing.status = incoming.status
                            }
                            if (!existing.outgoing && incoming.status == MessageStatus.READ &&
                                existing.status == MessageStatus.RECEIVED
                            ) existing.status = MessageStatus.READ
                            if (existing.status != before) {
                                changed = true
                                listener?.onMessageUpdated(conv, existing)
                            }
                        }
                    }
                    if (changed) {
                        conversations[conv]?.sortBy { it.timestamp }
                        saveChat(conv)
                    }
                    true
                }
                SYNC_REQUEST -> {
                    // Solo el primario manda la foto completa; un vinculado
                    // pide, no reparte el historial de la cuenta.
                    if (linkedCertificate != null) return true
                    val device = deviceFor(contactFor(accountId)!!, entry.deviceKey) ?: return true
                    // D5a: pedir foto tambien renueva certificados a punto de
                    // caducar; la tarjeta nueba llega por SYNC_ACCOUNT_CARD.
                    renewDeviceCertificates()
                    sendSyncSnapshot(device)
                    true
                }
                SYNC_GROUP -> {
                    val b = Wire.split(body, maxFields = 3, maxFieldBytes = MAX_GROUP_UPDATE_BYTES)
                    if (b.size != 3 || b[1].size != 1 || b[2].size != 1) return false
                    val state = try { parseGroupState(b[0]) } catch (_: Exception) { return false }
                    if (state.members.none { it.contactId == accountId }) return true
                    val existing = groupMap[state.idHex]
                    if (existing != null && state.epoch < existing.state.epoch) return true
                    if (existing == null && groupMap.size >= MAX_GROUPS) return true
                    val record = existing ?: GroupRecord(state, false).also { groupMap[state.idHex] = it }
                    record.state = state
                    record.left = b[1][0].toInt() == 1
                    // Pendiente solo si en este aparato aun no se acepto i el
                    // evento dice k sigue pendiente en el k lo manda.
                    record.pending = b[2][0].toInt() == 1 && (existing == null || existing.pending)
                    saveGroup(record)
                    listener?.onGroupsChanged()
                    true
                }
                SYNC_ACCOUNT_CARD -> {
                    // Tarjeta v3 nueba del primario: otro aparato vinculado,
                    // renovacion de mi certificado o mi revocacion. El
                    // primario la firma, el vinculado nunca.
                    if (linkedCertificate == null) return true
                    val b = Wire.split(body, maxFields = 1, maxFieldBytes = 64 * 1024)
                    if (b.size != 1) return false
                    val card = AccountCard.fromBytes(b[0], clock())
                    val cert = linkedCertificate!!
                    if (!card.accountKey.contentEquals(cert.accountKey)) return false
                    if (card.generation < (linkedAccountCard?.generation ?: 0L) ||
                        card.revocationEpoch < cert.revocationEpoch
                    ) return true // rollback: se ignora
                    val mine = card.devices.firstOrNull {
                        it.deviceKey.contentEquals(identity.signingPublicKey)
                    }
                    if (mine?.certificate == null) {
                        // Ya no estoy en la tarjeta: me an revocado. Cliente
                        // honesto: se desvincula, borra sesiones i cola con
                        // la cuenta i deja de enviar como ella. Lo ya
                        // sincronizado no se borra solo; eso lo decide el
                        // usuario borrando el vault del ordenador.
                        linkedCertificate = null
                        linkedAccountCard = null
                        vault.delete("linked")
                        vault.put("revokedDevice", Wire.longBytes(card.revocationEpoch))
                        sessions.entries.filter { it.value.contactId == accountId }
                            .forEach { sessions.remove(it.key)?.session?.close(); vault.delete("session/${it.key}") }
                        outbox.removeAll { it.contactId.startsWith("self:") }
                        saveOutbox()
                        listener?.onContactsChanged(); listener?.onGroupsChanged()
                        return true
                    }
                    // Renovacion o rotacion: adopto mi certificado nuebo.
                    linkedCertificate = mine.certificate
                    linkedAccountCard = card
                    vault.delete("revokedDevice")
                    vault.put("linked", Wire.concat(mine.certificate.toBytes(), card.toBytes()))
                    true
                }
                SYNC_SNAPSHOT_END -> {
                    vault.put("syncDone", byteArrayOf(1))
                    true
                }
                else -> false
            }
        } catch (_: Exception) {
            // Tarjeta caducada o de generacion vieja en una foto: se salta
            // ese evento, no se tumba el lote entero ni se confirma basura
            // como buena a proposito: el frame ya se autentico por sesion.
            true
        }
    }

    // ------------------------------------------------------------ red

    fun start() {
        synchronized(lock) {
            if (running) return
            prunePrekeysLocked()
            pruneInitiationSeenLocked()
            if (prekeys.isEmpty() || clock() - prekeys[0].createdAt > 7L * 24 * 3600 * 1000) {
                rotatePrekeysLocked()
            }
            val cutoff = clock() - 14L * 24 * 3600 * 1000
            sessions.entries.filter { it.value.session.createdAtMillis < cutoff }.forEach { sessions.remove(it.key); vault.delete("session/${it.key}") }
            tcp = try {
                TcpListener(settings.listenPort, ::handleFrame).also { it.start() }
            } catch (_: java.io.IOException) {
                // Puerto ocupado: se cae a cualkier puerto libre (las tarjetas llevan el de verdad)
                TcpListener(0, ::handleFrame).also { it.start() }
            }
            running = true
            // D5a: el primario renueva solo los certificados k caducan
            // dentro de 30 dias; el vinculado adopta el suyo al recibir la
            // tarjeta por sincronizacion.
            if (linkedCertificate == null && deviceRegistry.isNotEmpty()) {
                try { renewDeviceCertificates() } catch (_: Exception) { }
            }
        }
        // D4: un vinculado k nunca recibio la foto inicial (se vinculo con
        // una version vieja o la foto se perdio) la pide al arrancar. Con la
        // marca puesta no se pide mas: despues solo viajan eventos.
        if (synchronized(lock) { linkedCertificate != null && vault.get("syncDone") == null }) {
            try { requestSync() } catch (_: Exception) { }
        }
        worker = Thread({
            while (running) {
                try { flush(); poll() } catch (_: Exception) { }
                // Fase 7F: sondeo de buzon de copias, gossip, retos i
                // reparacion, acotados por sus ritmos. Sin servicio nuevo.
                try { nodoCopias.trabajoPeriodico() } catch (_: Exception) { }
                // Fase 5C: ritmo de consulta con jitter, sin huella fija de 3 s.
                // Pero el sueño no puede pasar del proximo reintento del
                // outbox: el backoff idle llega a 300 s i un fallo transitorio
                // de TCP dejaba el mensaje sin reintentar asta mucho despues
                // de cuando tocaba (en el test D3, mas alla de la espera).
                synchronized(lock) {
                    if (!wake && running) {
                        var delay = PollPolicy.nextDelayMillis(random.nextDouble())
                        val nowReal = System.currentTimeMillis()
                        val nextRetry = outbox
                            .filter { it.nextTry > nowReal }
                            .minOfOrNull { it.nextTry }
                        if (nextRetry != null) delay = minOf(delay, nextRetry - nowReal)
                        // I si kedo algo ya vencido sin entregar (flush lo
                        // salto por k otro item del mismo aparato fallo en
                        // esa pasada, por ejemplo), no dormir el idle entero:
                        // se reintenta en 1 s. Lo k espera recibo E2E no
                        // cuenta, k eso lo despierta el recibo al llegar.
                        val dueNow = outbox.any {
                            it.nextTry <= nowReal &&
                                !(it.awaitReceipt && it.transportState != 0 && clock() < it.receiptRetryAt) &&
                                (it.addresses.isNotEmpty() || contactMap[it.contactId] != null)
                        }
                        if (dueNow) delay = minOf(delay, 1_000L)
                        try { lock.wait(delay.coerceAtLeast(1L)) } catch (_: InterruptedException) { }
                    }
                    wake = false
                }
            }
        }, "nexus-worker").apply { isDaemon = true; start() }
    }

    fun stop() {
        // El tcp se para fuera del lock: su stop() espera a los hilos en
        // vuelo, i esos hilos necesitan el lock para terminar de procesar
        // su frame. Esperarlos con el lock agarrado seria un atasco.
        val listener: TcpListener?
        synchronized(lock) {
            running = false; listener = tcp; tcp = null; lock.notifyAll()
        }
        listener?.stop()
        worker?.join(2000)
        worker = null
    }

    private fun poke() = synchronized(lock) { PollPolicy.recordActivity(); wake = true; lock.notifyAll() }

    private enum class DeliveryOutcome { TCP_ACCEPTED, RELAY_STORED, FAILED }

    /**
     * Una pasada de entrega por el outbox (tambien la llama el worker de fondo).
     * Un ACK del transporte o un PUT al relay solo adelanta el estado visible; los textos
     * 1:1 se quedan en cola asta que yega el recibo E2E (mirar openPacket).
     */
    fun flush() {
        val items = synchronized(lock) {
            val now = clock()
            val expired = outbox.filter { it.expiresAt <= now }
            for (e in expired) if (e.conversationId.isNotEmpty()) updateStatus(e.conversationId, e.chatMessageId, MessageStatus.EXPIRED)
            outbox.removeAll(expired)
            if (expired.isNotEmpty()) saveOutbox()
            outbox.toList()
        }
        val failedThisPass = HashSet<String>()
        for (item in items) {
            // El backoff tras un fallo es reloj local de verdad, no el de
            // protocolo: con el inyectado parado (tests) un fallo transitorio
            // de TCP dejaba el item sin reintentar nunca. El reenvio por falta
            // de recibo E2E si va con el de protocolo, como la caducidad.
            if (System.currentTimeMillis() < item.nextTry) continue
            if (item.awaitReceipt && item.transportState != 0 && clock() < item.receiptRetryAt) continue
            val contact = contact(item.contactId)
            if (contact == null && item.addresses.isEmpty()) continue
            val failKey = item.contactId + "/" + item.deviceKeyHex
            var outcome = DeliveryOutcome.FAILED
            if (failKey !in failedThisPass) {
                outcome = deliver(item, contact)
                if (outcome == DeliveryOutcome.FAILED && clock() - item.meshedAt >= 12L * 3600 * 1000) {
                    val publish = meshPublisher
                    val tag = outboundTag(item, contact)
                    if (publish != null && tag != null && item.frame.size <= 128 * 1024 &&
                        publish(tag, policy.relayTtlHours * 3600, item.frame)
                    ) {
                        item.meshedAt = clock()
                        outcome = DeliveryOutcome.RELAY_STORED
                    }
                }
            }
            synchronized(lock) {
                if (item !in outbox) return@synchronized
                when (outcome) {
                    DeliveryOutcome.FAILED -> {
                        failedThisPass += failKey
                        item.attempts++
                        item.receiptRetryAt = 0
                        item.nextTry = System.currentTimeMillis() +
                            minOf(3_000L shl minOf(item.attempts - 1, 7), 5 * 60_000L)
                    }
                    DeliveryOutcome.TCP_ACCEPTED, DeliveryOutcome.RELAY_STORED -> {
                        item.transportState = if (outcome == DeliveryOutcome.TCP_ACCEPTED) 1 else 2
                        if (item.conversationId.isNotEmpty()) {
                            updateStatus(
                                item.conversationId, item.chatMessageId,
                                if (outcome == DeliveryOutcome.TCP_ACCEPTED) MessageStatus.SENT else MessageStatus.IN_RELAY
                            )
                        }
                        if (item.awaitReceipt) {
                            item.attempts++
                            item.nextTry = 0
                            item.receiptRetryAt = clock() +
                                minOf(15L * 60_000 shl minOf(item.attempts - 1, 4), 6L * 3600_000)
                        } else {
                            outbox.remove(item)
                        }
                    }
                }
                saveOutbox()
            }
        }
    }

    private fun deliver(item: OutboxItem, contact: Contact?): DeliveryOutcome {
        // D3: cada copia sale hacia las direcciones de su dispositivo; las
        // entradas viejas sin direcciones usan las de la tarjeta del contacto.
        val addresses = (item.addresses.ifEmpty { contact?.card?.addresses ?: emptyList() })
            .mapNotNull(Address::parse)
        val tag = outboundTag(item, contact)
        if (item.attempts > 0 && tag != null) {
            for (a in addresses.filter { it.kind == "relay" }) {
                if (RelayClient.put(a, tag, policy.relayTtlHours * 3600, item.frame)) return DeliveryOutcome.RELAY_STORED
            }
        }
        for (a in addresses.filter { it.kind == "tcp" }) {
            if (TcpClient.send(a.host, a.port, item.frame, 2500) == TcpAck.ACCEPTED) return DeliveryOutcome.TCP_ACCEPTED
        }
        if (tag != null) {
            for (a in addresses.filter { it.kind == "relay" }) {
                if (RelayClient.put(a, tag, policy.relayTtlHours * 3600, item.frame)) return DeliveryOutcome.RELAY_STORED
            }
        }
        return DeliveryOutcome.FAILED
    }

    private fun outboundTag(item: OutboxItem, contact: Contact?): ByteArray? = synchronized(lock) {
        // 5D3: el buzon de iniciacion rota por dia i es del dispositivo
        // destinatario concreto; el dueño sondea ayer, hoy i mañana.
        if (item.isInit) {
            val key = item.deviceKeyHex.takeIf { it.isNotEmpty() }?.let { Wire.unhex(it) }
                ?: contact?.card?.identityKey ?: return@synchronized null
            inboxTag(key, clock())
        } else sessions[item.sessionHex]?.session?.tagToPeer()
            // Sesion ya borrada (aviso de revocacion): vale la etiqueta
            // capturada al encolar, k el destinatario sondea el buzon de
            // hoy i el de ayer. Sin sesion no se puede sellar nada nuebo,
            // solo depositar este frame ya sellado.
            ?: item.mailboxTag.takeIf { it.isNotEmpty() }
    }

    fun interestTags(): List<ByteArray> {
        val deChat = synchronized(lock) {
            sessions.values.flatMap { it.session.tagsToMe() } + inboxTags()
        }
        return deChat + nodoCopias.etiquetasInteres()
    }

    fun poll() {
        val (relays, mailboxes) = synchronized(lock) {
            val boxes = sessions.values.flatMap { it.session.tagsToMe() } + inboxTags()
            PollContext(relayAddresses(), boxes)
        }
        // Fase 5C: orden mezclado para que los relays no puedan enlazar buzones por una
        // secuencia fija de consultas del mismo cliente. Fase 5D3: cada buzon
        // se reclama con su clave efimera, nunca con la identidad.
        for (relay in relays.shuffled(random)) for (tag in mailboxes.shuffled(random)) {
            val claimKey = identity.relayClaimKey(tag)
            val claimExpiry = clock() + 48L * 3600_000
            if (!RelayClient.claim(relay, tag, claimKey.signingPublicKey, claimExpiry, claimKey::sign)) continue
            var cursor = 0L
            while (true) {
                val page = RelayClient.fetch2(relay, tag, cursor, FETCH_PAGE_BYTES, clock(), claimKey::sign) ?: break
                if (page.blobs.isEmpty()) break
                val deletable = ArrayList<Long>()
                for ((seq, blob) in page.blobs) {
                    when (handleFrame(blob)) {
                        FrameResult.AcceptedPersisted, FrameResult.Duplicate,
                        FrameResult.RejectedExpired, FrameResult.RejectedInvalid -> deletable += seq
                        FrameResult.RejectedUnknown, FrameResult.InternalError -> Unit
                    }
                }
                if (deletable.isNotEmpty()) RelayClient.delete2(relay, tag, deletable, clock(), claimKey::sign)
                cursor = page.nextCursor
                if (!page.hasMore) break
            }
        }
    }

    private class PollContext(
        val relays: List<Address>,
        val mailboxes: List<ByteArray>
    ) {
        operator fun component1() = relays
        operator fun component2() = mailboxes
    }

    /**
     * Fase 5D3: etiqueta de buzon de iniciacion rotativa por dia, derivada de
     * la clave publica del receptor (la tarjeta la trae, sin regenerar QR).
     * Kien tiene la tarjeta puede derivar la de hoy i depositar, pero el rele
     * ya no ve un buzon fijo enlazable a una identidad para siempre, i el
     * claim va con clave efimera. Se sondea ayer (relojes i depositos de
     * anoche), hoy i mañana (pre-reclamar antes k un okupa).
     */
    private fun inboxTags(): List<ByteArray> {
        val now = clock()
        return listOf(-DAY_MILLIS, 0L, DAY_MILLIS).map { inboxTag(identity.signingPublicKey, now + it) }
    }

    private fun inboxTag(identityKey: ByteArray, timeMillis: Long): ByteArray =
        java.security.MessageDigest.getInstance("SHA-512").run {
            update(Wire.ascii("NEXUS/v3/inbox/${timeMillis / DAY_MILLIS}"))
            digest(identityKey).copyOf(16)
        }


    // ---------------------------------------------------------------- copia de seguridad

    class BackupResult(
        val phrase: String,
        val fragments: Int,
        val stored: Int,
        val estadoDistribuida: EstadoCopia = EstadoCopia.PENDIENTE,
        val colocadasDistribuidas: Int = 0,
        val objetivoDistribuido: Int = 0
    )

    /**
     * Crea la copia de siempre en reles (NXB2) i la distribuida (NXB3) con
     * la misma frase i contraseña. La frase se enseña si la NXB2 aterrizo,
     * si la distribuida ya se podria reconstruir, o si la distribuida quedo
     * pendiente pero guardada en este movil para completarla luego: en ese
     * caso el estado dice pendiente i no se da por creada.
     */
    fun createBackup(password: String, params: BackupManager.Params = BackupManager.Params()): BackupResult {
        val (snapshot, relays) = synchronized(lock) {
            vault.snapshot(listOf("session/", "outbox", "prekeys")) to relayAddresses()
        }
        val distinct = relays.distinctBy { "${it.host}:${it.port}" }
        val phrase = BackupManager.generatePhrase()
        var stored = 0
        var fragments = 0
        if (distinct.size >= 3) {
            val shares = BackupManager.createShares(snapshot, phrase, password, params)
            fragments = shares.size
            stored = BackupManager.distribute(shares, phrase, distinct)
        }
        val estadoDistribuida = nodoCopias.crearCopiaDistribuida(snapshot, phrase, password)
        if (stored < params.k && !estadoDistribuida.creada &&
            estadoDistribuida.objetivo == 0
        ) {
            throw CryptoFailure(
                "No se pudo crear ninguna copia: ni reles suficientes ni colocacion distribuida."
            )
        }
        return BackupResult(
            phrase, fragments, stored,
            estadoDistribuida.estado, estadoDistribuida.colocadas, estadoDistribuida.objetivo
        )
    }

    /**
     * Restaura una copia en este vault probando primero la distribuida i
     * cayendo a la NXB2 de los reles dados. Devuelve de donde salio.
     * La sustitucion es la de siempre: nunca mezclar identidades ni datos.
     */
    fun restoreBackup(phrase: String, password: String, relays: List<String>): FuenteRestauracion {
        val resultado = nodoCopias.restaurar(phrase, password, relays) { frase, pw, reles ->
            val addresses = reles.mapNotNull { Address.parse("relay:$it") }
            BackupManager.recover(BackupManager.collect(frase, addresses), frase, pw)
        }
        validateSnapshot(resultado.snapshot)
        synchronized(lock) {
            vault.batch {
                vault.replaceAll(resultado.snapshot, dropPrefixes = listOf("session/", "outbox", "prekeys"))
            }
        }
        reload()
        return resultado.fuente
    }

    /** Parsea cada entrada que cargaria una restauracion, antes de tocar el estado actual. */
    private fun validateSnapshot(snapshot: ByteArray) {
        val fields = Wire.split(snapshot)
        if (fields.size % 2 != 0) throw CryptoFailure("Backup content is corrupt.")
        var hasIdentity = false
        for (i in fields.indices step 2) {
            val name = Wire.string(fields[i]); val value = fields[i + 1]
            when {
                name == "identity" -> {
                    val f = Wire.split(value)
                    if (f.size != 2) throw CryptoFailure("Backup content is corrupt.")
                    LocalIdentity.restore(f[0], f[1]); hasIdentity = true
                }
                name.startsWith("contact/") -> Contact.fromBytes(value)
                name.startsWith("group/") -> {
                    val f = Wire.split(value)
                    if (f.size !in 2..3) throw CryptoFailure("Backup content is corrupt.")
                    parseGroupState(f[0])
                }
                name.startsWith("chat/") -> Wire.split(value).forEach { ChatMessage.fromBytes(it) }
            }
        }
        if (!hasIdentity) throw CryptoFailure("Backup has no identity.")
    }

    companion object {
        const val FRAME_INIT: Byte = 1
        const val FRAME_DATA: Byte = 2
        const val TEXT: Byte = 1
        const val RECEIPT: Byte = 2
        const val GROUP_TEXT: Byte = 3
const val GROUP_UPDATE: Byte = 4
        const val REKEY_OFFER: Byte = 5
        const val REKEY_ACCEPT: Byte = 6
        const val REKEY_CONFIRM: Byte = 7
        const val TEXT2: Byte = 8
        const val SELF_COPY: Byte = 9
        const val SYNC: Byte = 10
        const val ACCOUNT_CARD: Byte = 11
        const val GROUP_TEXT2: Byte = 12
        const val SYNC_CONTACT: Byte = 1
        const val SYNC_CONTACT_DELETE: Byte = 2
        const val SYNC_ALIAS: Byte = 3
        const val SYNC_STATE: Byte = 4
        const val SYNC_HISTORY: Byte = 5
        const val SYNC_REQUEST: Byte = 6
        const val SYNC_ACCOUNT_CARD: Byte = 7
        const val SYNC_SNAPSHOT_END: Byte = 8
        const val SYNC_GROUP: Byte = 9
        const val RENEW_WINDOW_MILLIS = 30L * 24 * 3600 * 1000
        const val FETCH_PAGE_BYTES = 1024 * 1024
        const val DAY_MILLIS = 86_400_000L
        const val CARD_LIFETIME_MILLIS = 30L * 24 * 3600 * 1000
        // Topes anti-DoS de la fase 2 (mirar docs/dos-limits.md).
        const val MAX_TEXT_CHARS = 16_000
        const val MAX_TEXT_BYTES = 64 * 1024
        const val MAX_GROUP_UPDATE_BYTES = 192 * 1024
        const val MAX_SESSIONS_PER_CONTACT = 8
        const val MAX_SESSIONS = 256
        const val MAX_INIT_PER_CONTACT_HOUR = 30
        const val MAX_INIT_GLOBAL_HOUR = 120
        const val MAX_CONTACTS = 1024
        const val MAX_GROUPS = 128
        const val MAX_CHAT_MESSAGES = 500
        const val MAX_CHAT_BYTES = 8 * 1024 * 1024
        const val MAX_OUTBOX_ITEMS = 1024
        const val MAX_OUTBOX_BYTES = 16 * 1024 * 1024
        // D4: topes de sincronizacion. Cada frame SYNC va acotado i la foto
        // inicial tambien: contactos todos, historial reciente acotado.
        const val MAX_SYNC_PAYLOAD_BYTES = 64 * 1024
        const val MAX_SYNC_CHUNK_BYTES = 24 * 1024
        const val MAX_SYNC_SNAPSHOT_BYTES = 4 * 1024 * 1024
        const val MAX_SYNC_HISTORY_PER_CHAT = 200
        const val MAX_SYNC_HISTORY_TOTAL = 2000
    }
}
