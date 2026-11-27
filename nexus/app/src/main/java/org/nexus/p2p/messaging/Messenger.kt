package org.nexus.p2p.messaging

import java.security.SecureRandom
import org.nexus.p2p.domain.MessagePolicy
import org.nexus.p2p.recovery.BackupManager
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
import org.nexus.p2p.transport.RelayClient
import org.nexus.p2p.transport.TcpClient
import org.nexus.p2p.transport.TcpListener

/** Callbacks run on background threads; UI code must post to its own thread. */
interface MessengerListener {
    fun onMessage(conversationId: String, message: ChatMessage) {}
    fun onMessageUpdated(conversationId: String, message: ChatMessage) {}
    fun onContactsChanged() {}
    fun onGroupsChanged() {}
    fun onUnknownSender(fingerprint: String) {}
}

class Settings(
    var alias: String = "NEXUS",
    var listenPort: Int = 7777,
    /** "host:port" relay nodes we poll and publish in our card. */
    var relays: List<String> = emptyList(),
    /** "host:port" public addresses (port-forwarded) published in our card. */
    var extraAddresses: List<String> = emptyList()
)

/**
 * Complete 1:1 and group messaging engine: identity, contacts, hybrid sessions, offline queue,
 * direct TCP delivery with relay fallback, delivery/read receipts, groups by epochs and backups.
 */
class Messenger(
    private val vault: Vault,
    private val localHosts: () -> List<String>,
    private val clock: () -> Long = System::currentTimeMillis,
    private val policy: MessagePolicy = MessagePolicy()
) {
    var listener: MessengerListener? = null

    /** Hands a frame to the Bluetooth mesh: (tag, ttlSeconds, frame) -> accepted. Null while the mesh is off. */
    @Volatile var meshPublisher: ((ByteArray, Int, ByteArray) -> Boolean)? = null

    private class SessionEntry(val contactId: String, val session: Session, var init: ByteArray?)
    private class OutboxItem(
        val contactId: String, val frame: ByteArray, val expiresAt: Long, val sessionHex: String,
        val isInit: Boolean, val conversationId: String, val chatMessageId: String
    ) {
        @Volatile var meshedAt = 0L
        @Volatile var attempts = 0
        @Volatile var nextTry = 0L
    }
    private class PrekeySet(val createdAt: Long, val prekeys: LocalPrekeys)
    private class GroupRecord(var state: GroupState, var left: Boolean)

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
    private val notifiedUnknown = HashSet<String>()
    private var tcp: TcpListener? = null
    private var worker: Thread? = null
    @Volatile private var running = false
    private var wake = false

    val myId: String get() = synchronized(lock) { ContactCard.idOf(identity.signingPublicKey) }
    val myFingerprint: String get() = synchronized(lock) { IdentityVerifier.fingerprint(identity.signingPublicKey) }

    init { loadAll() }

    // ---------------------------------------------------------------- state

    private fun loadAll() = synchronized(lock) {
        prekeys.clear(); contactMap.clear(); sessions.clear(); conversations.clear(); groupMap.clear(); outbox.clear()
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
                prekeys += PrekeySet(Wire.toLong(f[0]), LocalPrekeys.fromBytes(f[1]))
            }
        }
        if (prekeys.isEmpty()) rotatePrekeysLocked()
        for (name in vault.names("contact/")) Contact.fromBytes(vault.get(name)!!).let { contactMap[it.id] = it }
        for (name in vault.names("session/")) {
            val f = Wire.split(vault.get(name)!!)
            val session = Session.restore(f[1], policy, clock)
            sessions[Wire.hex(session.sessionId)] = SessionEntry(Wire.string(f[0]), session, f[2].takeIf { it.isNotEmpty() })
        }
        for (name in vault.names("chat/")) {
            conversations[name.removePrefix("chat/")] = ArrayList(Wire.split(vault.get(name)!!).map(ChatMessage::fromBytes))
        }
        for (name in vault.names("group/")) {
            val f = Wire.split(vault.get(name)!!)
            val state = GroupState.fromBytes(f[0])
            groupMap[state.idHex] = GroupRecord(state, f[1][0].toInt() == 1)
        }
        vault.get("outbox")?.let { raw ->
            for (entry in Wire.split(raw)) {
                val f = Wire.split(entry)
                outbox += OutboxItem(
                    Wire.string(f[0]), f[1], Wire.toLong(f[2]), Wire.string(f[3]), f[4][0].toInt() == 1,
                    Wire.string(f[5]), Wire.string(f[6])
                )
            }
        }
    }

    /** Re-reads everything from the vault (after restoring a backup). */
    fun reload() { loadAll(); listener?.onContactsChanged(); listener?.onGroupsChanged() }

    private fun saveSettings() = vault.put(
        "settings", Wire.concat(
            Wire.utf8(settings.alias), Wire.utf8(settings.listenPort.toString()),
            Wire.utf8(settings.relays.joinToString("\n")), Wire.utf8(settings.extraAddresses.joinToString("\n"))
        )
    )

    private fun savePrekeys() = vault.put("prekeys", Wire.concat(prekeys.map { Wire.concat(Wire.longBytes(it.createdAt), it.prekeys.toBytes()) }))
    private fun saveContact(c: Contact) = vault.put("contact/${c.id}", c.toBytes())
    private fun saveSession(hex: String) = sessions[hex]?.let {
        vault.put("session/$hex", Wire.concat(Wire.utf8(it.contactId), it.session.export(), it.init ?: ByteArray(0)))
    }
    private fun saveChat(conv: String) = vault.put("chat/$conv", Wire.concat((conversations[conv] ?: arrayListOf()).map { it.toBytes() }))
    private fun saveGroup(g: GroupRecord) = vault.put("group/${g.state.idHex}", Wire.concat(g.state.toBytes(), byteArrayOf(if (g.left) 1 else 0)))
    private fun saveOutbox() = vault.put("outbox", Wire.concat(outbox.map {
        Wire.concat(
            Wire.utf8(it.contactId), it.frame, Wire.longBytes(it.expiresAt), Wire.utf8(it.sessionHex),
            byteArrayOf(if (it.isInit) 1 else 0), Wire.utf8(it.conversationId), Wire.utf8(it.chatMessageId)
        )
    }))

    // ------------------------------------------------------------- settings

    fun settings(): Settings = synchronized(lock) { Settings(settings.alias, settings.listenPort, settings.relays, settings.extraAddresses) }

    fun updateSettings(alias: String, listenPort: Int, relays: List<String>, extraAddresses: List<String>) = synchronized(lock) {
        require(listenPort in 0..65535)
        settings = Settings(alias.trim().ifEmpty { "NEXUS" }.take(64), listenPort, relays, extraAddresses)
        saveSettings()
    }

    private fun relayAddresses(): List<Address> =
        settings.relays.mapNotNull { Address.parse("relay:$it") }

    // ------------------------------------------------------------- identity

    /** Creates new prekeys; the three most recent generations stay valid for incoming sessions. */
    fun rotatePrekeys() = synchronized(lock) { rotatePrekeysLocked() }

    private fun rotatePrekeysLocked() {
        prekeys.add(0, PrekeySet(clock(), HybridHandshake.createPrekeys(identity)))
        while (prekeys.size > 3) prekeys.removeAt(prekeys.size - 1).prekeys.clear()
        savePrekeys()
    }

    fun myCard(): ContactCard = synchronized(lock) {
        val port = tcp?.boundPort?.takeIf { it > 0 } ?: settings.listenPort
        val addresses = localHosts().map { "tcp:$it:$port" } +
            settings.extraAddresses.map { "tcp:$it" } +
            settings.relays.map { "relay:$it" }
        ContactCard(settings.alias, prekeys[0].prekeys.bundle, addresses)
    }

    // ------------------------------------------------------------- contacts

    fun contacts(): List<Contact> = synchronized(lock) { contactMap.values.toList() }
    fun contact(id: String): Contact? = synchronized(lock) { contactMap[id] }

    fun contactFingerprint(id: String): String? = synchronized(lock) {
        contactMap[id]?.let { IdentityVerifier.fingerprint(it.card.identityKey) }
    }

    fun addContact(cardText: String): Contact = synchronized(lock) {
        val card = ContactCard.fromAnyText(cardText)
        require(card.contactId != myId) { "That is your own card." }
        upsertContact(card, viaGroup = false)
    }

    private fun upsertContact(card: ContactCard, viaGroup: Boolean): Contact {
        val existing = contactMap[card.contactId]
        val contact = if (existing != null) {
            existing.card = card; existing.alias = card.alias; existing
        } else Contact(card.contactId, card.alias, card, false, viaGroup)
        contactMap[contact.id] = contact
        saveContact(contact)
        outbox.filter { it.contactId == contact.id }.forEach { it.nextTry = 0 } // new addresses: retry now
        listener?.onContactsChanged()
        return contact
    }

    fun setVerified(id: String, verified: Boolean) = synchronized(lock) {
        contactMap[id]?.let { it.verified = verified; saveContact(it); listener?.onContactsChanged() }
    }

    fun deleteContact(id: String) = synchronized(lock) {
        contactMap.remove(id)
        vault.delete("contact/$id")
        sessions.entries.filter { it.value.contactId == id }.forEach { sessions.remove(it.key); vault.delete("session/${it.key}") }
        outbox.removeAll { it.contactId == id }; saveOutbox()
        listener?.onContactsChanged()
    }

    // --------------------------------------------------------- conversations

    fun conversation(id: String): List<ChatMessage> = synchronized(lock) { conversations[id]?.toList() ?: emptyList() }

    private fun addMessage(conv: String, msg: ChatMessage) {
        val list = conversations.getOrPut(conv) { ArrayList() }
        if (list.any { it.id == msg.id }) return
        list += msg
        while (list.size > 500) list.removeAt(0)
        saveChat(conv)
        listener?.onMessage(conv, msg)
    }

    private fun updateStatus(conv: String, id: String, status: MessageStatus) {
        val msg = conversations[conv]?.firstOrNull { it.id == id } ?: return
        if (status.ordinal <= msg.status.ordinal && msg.status != MessageStatus.QUEUED) return
        if (msg.status == MessageStatus.EXPIRED) return
        msg.status = status
        saveChat(conv)
        listener?.onMessageUpdated(conv, msg)
    }

    /** Queues a text for [contactId]; delivery happens in the background. */
    fun send(contactId: String, text: String): ChatMessage = synchronized(lock) {
        require(text.isNotEmpty() && text.length <= 16_000) { "Invalid message length." }
        val contact = contactMap[contactId] ?: throw IllegalArgumentException("Unknown contact.")
        val id = enqueue(contact, byteArrayOf(TEXT) + Wire.utf8(text), contactId, null)
        val msg = ChatMessage(id, true, myId, text, clock(), MessageStatus.QUEUED)
        addMessage(contactId, msg)
        poke()
        msg
    }

    /** Sends read receipts for everything received from [conversationId] and marks it read locally. */
    fun markRead(contactId: String) = synchronized(lock) {
        val unread = conversations[contactId]?.filter { !it.outgoing && it.status == MessageStatus.RECEIVED } ?: return@synchronized
        val contact = contactMap[contactId] ?: return@synchronized
        for (msg in unread) {
            msg.status = MessageStatus.READ
            enqueue(contact, byteArrayOf(RECEIPT) + Wire.concat(Wire.unhex(msg.id), byteArrayOf(2)), "", null)
        }
        if (unread.isNotEmpty()) { saveChat(contactId); poke() }
    }

    // ---------------------------------------------------------------- groups

    fun groups(): List<GroupState> = synchronized(lock) { groupMap.values.filter { !it.left }.map { it.state } }

    fun createGroup(name: String, memberContactIds: List<String>): String = synchronized(lock) {
        val cards = listOf(myCard()) + memberContactIds.distinct().map { contactMap[it]?.card ?: throw IllegalArgumentException("Unknown contact.") }
        val id = ByteArray(16).also(random::nextBytes)
        val state = signGroup(id, name.trim().ifEmpty { "Grupo" }.take(64), 1, cards)
        val record = GroupRecord(state, false)
        groupMap[state.idHex] = record
        saveGroup(record)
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
        groupMap[groupHex]?.let { it.left = true; saveGroup(it); listener?.onGroupsChanged() }
    }

    fun sendGroup(groupHex: String, text: String): ChatMessage = synchronized(lock) {
        val g = groupMap[groupHex]?.takeIf { !it.left } ?: throw IllegalArgumentException("Unknown group.")
        require(text.isNotEmpty() && text.length <= 16_000) { "Invalid message length." }
        val conv = "g:$groupHex"
        val id = Wire.hex(ByteArray(16).also(random::nextBytes))
        val payload = byteArrayOf(GROUP_TEXT) + Wire.concat(g.state.id, Wire.longBytes(g.state.epoch), Wire.utf8(text))
        for (card in g.state.members) {
            if (card.contactId == myId) continue
            enqueue(contactMap[card.contactId] ?: continue, payload, conv, id)
        }
        val msg = ChatMessage(id, true, myId, text, clock(), MessageStatus.QUEUED)
        addMessage(conv, msg)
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
        broadcast(state)
        listener?.onGroupsChanged()
        // Removed members are not told: they simply never receive anything from the new epoch on.
    }

    private fun signGroup(id: ByteArray, name: String, epoch: Long, members: List<ContactCard>): GroupState {
        val admin = identity.signingPublicKey
        return GroupState(id, name, epoch, admin, members, identity.sign(GroupState.signedBytes(id, name, epoch, admin, members)))
    }

    private fun broadcast(state: GroupState) {
        for (card in state.members) {
            if (card.contactId == myId) continue
            val contact = contactMap[card.contactId] ?: upsertContact(card, viaGroup = true)
            enqueue(contact, byteArrayOf(GROUP_UPDATE) + state.toBytes(), "", null)
        }
        poke()
    }

    private fun handleGroupUpdate(senderId: String, state: GroupState) {
        if (!IdentityVerifier.verify(state.adminKey, state.signedBytes(), state.signature)) return
        if (ContactCard.idOf(state.adminKey) != senderId) return
        val existing = groupMap[state.idHex]
        if (existing != null && (!existing.state.adminKey.contentEquals(state.adminKey) || state.epoch <= existing.state.epoch)) return
        val member = state.members.any { it.contactId == myId }
        if (!member) {
            if (existing != null) { existing.state = state; existing.left = true; saveGroup(existing); listener?.onGroupsChanged() }
            return
        }
        for (card in state.members) if (card.contactId != myId && contactMap[card.contactId] == null) upsertContact(card, viaGroup = true)
        val record = existing ?: GroupRecord(state, false).also { groupMap[state.idHex] = it }
        record.state = state
        record.left = false
        saveGroup(record)
        listener?.onGroupsChanged()
    }

    // --------------------------------------------------- sessions and outbox

    private fun activeSession(contactId: String): SessionEntry? =
        sessions.values.filter { it.contactId == contactId && !it.session.needsRekey() }.maxByOrNull { it.session.createdAtMillis }

    /** Seals [payload] for [contact] and queues the resulting frame. Returns the wire message id (hex). */
    private fun enqueue(contact: Contact, payload: ByteArray, conversationId: String, chatMessageId: String?): String {
        val entry = activeSession(contact.id) ?: run {
            val (initiation, session) = HybridHandshake.initiate(identity, contact.card.bundle, policy, clock)
            SessionEntry(contact.id, session, initiation.toBytes()).also { sessions[Wire.hex(session.sessionId)] = it }
        }
        val wire = entry.session.seal(payload)
        val messageId = Wire.hex(Session.messageIdOf(wire))
        val sessionHex = Wire.hex(entry.session.sessionId)
        val init = entry.init
        val frame = if (init != null) byteArrayOf(FRAME_INIT) + Wire.concat(init, wire) else byteArrayOf(FRAME_DATA) + wire
        saveSession(sessionHex)
        outbox += OutboxItem(
            contact.id, frame, clock() + Session.DEFAULT_TTL_MILLIS, sessionHex, init != null,
            conversationId, chatMessageId ?: messageId
        )
        saveOutbox()
        return messageId
    }

    // -------------------------------------------------------------- receiving

    /** Entry point for every incoming frame (TCP or relay). True = consumed. */
    fun handleFrame(frame: ByteArray): Boolean = synchronized(lock) {
        try { process(frame) } catch (_: Exception) { true }
    }

    private fun process(frame: ByteArray): Boolean {
        if (frame.size < 2) return true
        return when (frame[0]) {
            FRAME_INIT -> {
                val parts = Wire.split(frame.copyOfRange(1, frame.size))
                if (parts.size != 2) return true
                val initiation = Initiation.fromBytes(parts[0])
                val packet = parts[1]
                val contactId = ContactCard.idOf(initiation.identityKey)
                if (contactMap[contactId] == null) {
                    // Anyone can drop frames in our inbox tag; tell the user once per sender, not once per frame.
                    if (notifiedUnknown.size > 100) notifiedUnknown.clear()
                    if (notifiedUnknown.add(contactId)) listener?.onUnknownSender(IdentityVerifier.fingerprint(initiation.identityKey))
                    return true
                }
                val sid = Session.sessionIdOf(packet) ?: return true
                if (sessions[Wire.hex(sid)] == null) {
                    if (Math.abs(clock() - initiation.createdAtMillis) > Session.DEFAULT_TTL_MILLIS) return true
                    var session: Session? = null
                    for (set in prekeys) {
                        try { session = HybridHandshake.accept(set.prekeys, initiation, policy, clock); break }
                        catch (e: SessionFailure) { if (e.reason != SessionFailureReason.BAD_SIGNATURE) return true }
                    }
                    if (session == null || !session.sessionId.contentEquals(sid)) return true
                    val hex = Wire.hex(session.sessionId)
                    sessions[hex] = SessionEntry(contactId, session, null)
                    saveSession(hex)
                }
                openPacket(packet)
            }
            FRAME_DATA -> openPacket(frame.copyOfRange(1, frame.size))
            else -> true
        }
    }

    private fun openPacket(packet: ByteArray): Boolean {
        val sid = Session.sessionIdOf(packet) ?: return true
        val hex = Wire.hex(sid)
        val entry = sessions[hex] ?: return true
        val opened = try { entry.session.open(packet) } catch (_: SessionFailure) { return true }
        if (entry.init != null) entry.init = null
        saveSession(hex)
        if (opened.plaintext.isEmpty()) return true
        val body = opened.plaintext.copyOfRange(1, opened.plaintext.size)
        val contact = contactMap[entry.contactId] ?: return true
        when (opened.plaintext[0]) {
            TEXT -> {
                val id = Wire.hex(opened.messageId)
                addMessage(contact.id, ChatMessage(id, false, contact.id, Wire.string(body), clock(), MessageStatus.RECEIVED))
                enqueue(contact, byteArrayOf(RECEIPT) + Wire.concat(opened.messageId, byteArrayOf(1)), "", null)
                poke()
            }
            RECEIPT -> {
                val f = Wire.split(body)
                if (f.size == 2 && f[1].size == 1) {
                    updateStatus(contact.id, Wire.hex(f[0]), if (f[1][0].toInt() == 2) MessageStatus.READ else MessageStatus.DELIVERED)
                }
            }
            GROUP_TEXT -> {
                val f = Wire.split(body)
                if (f.size != 3) return true
                val groupHex = Wire.hex(f[0])
                val g = groupMap[groupHex]?.takeIf { !it.left } ?: return true
                if (g.state.members.none { it.contactId == contact.id }) return true
                addMessage("g:$groupHex", ChatMessage(Wire.hex(opened.messageId), false, contact.id, Wire.string(f[2]), clock(), MessageStatus.RECEIVED))
            }
            GROUP_UPDATE -> handleGroupUpdate(contact.id, GroupState.fromBytes(body))
        }
        return true
    }

    // ------------------------------------------------------------ networking

    fun start() {
        synchronized(lock) {
            if (running) return
            if (clock() - prekeys[0].createdAt > 7L * 24 * 3600 * 1000) rotatePrekeysLocked()
            val cutoff = clock() - 14L * 24 * 3600 * 1000
            sessions.entries.filter { it.value.session.createdAtMillis < cutoff }.forEach { sessions.remove(it.key); vault.delete("session/${it.key}") }
            tcp = try {
                TcpListener(settings.listenPort, ::handleFrame).also { it.start() }
            } catch (_: java.io.IOException) {
                // Port busy: fall back to any free port (cards carry the real one)
                TcpListener(0, ::handleFrame).also { it.start() }
            }
            running = true
        }
        worker = Thread({
            while (running) {
                try { flush(); poll() } catch (_: Exception) { }
                synchronized(lock) { if (!wake && running) try { lock.wait(3000) } catch (_: InterruptedException) { }; wake = false }
            }
        }, "nexus-worker").apply { isDaemon = true; start() }
    }

    fun stop() {
        synchronized(lock) { running = false; tcp?.stop(); tcp = null; lock.notifyAll() }
        worker?.join(2000)
        worker = null
    }

    private fun poke() = synchronized(lock) { wake = true; lock.notifyAll() }

    /** One delivery pass over the outbox (also called by the background worker). */
    fun flush() {
        val items = synchronized(lock) {
            val now = clock()
            val expired = outbox.filter { it.expiresAt <= now }
            for (e in expired) if (e.conversationId.isNotEmpty()) updateStatus(e.conversationId, e.chatMessageId, MessageStatus.EXPIRED)
            outbox.removeAll(expired)
            if (expired.isNotEmpty()) saveOutbox()
            outbox.toList()
        }
        val failedThisPass = HashSet<String>() // one slow connection attempt per contact per pass, not one per queued message
        for (item in items) {
            if (clock() < item.nextTry) continue // exponential backoff: do not hammer unreachable peers
            val contact = contact(item.contactId)
            val ok = contact != null && item.contactId !in failedThisPass && deliver(contact.card, item)
            if (!ok && contact != null) {
                failedThisPass += item.contactId
                item.attempts++
                item.nextTry = clock() + minOf(3_000L shl minOf(item.attempts, 7), 5 * 60_000L)
            }
            // The mesh copy lives at most 24 h: publish again every 12 h while the message is still pending.
            if (!ok && contact != null && clock() - item.meshedAt >= 12L * 3600 * 1000) {
                val publish = meshPublisher
                val tag = outboundTag(contact.card, item)
                if (publish != null && tag != null && item.frame.size <= 128 * 1024 &&
                    publish(tag, policy.relayTtlHours * 3600, item.frame)
                ) {
                    item.meshedAt = clock()
                    synchronized(lock) {
                        if (item.conversationId.isNotEmpty()) updateStatus(item.conversationId, item.chatMessageId, MessageStatus.SENT)
                    }
                }
            }
            if (ok || contact == null) synchronized(lock) {
                if (outbox.remove(item)) {
                    saveOutbox()
                    if (ok && item.conversationId.isNotEmpty()) updateStatus(item.conversationId, item.chatMessageId, MessageStatus.SENT)
                }
            }
        }
    }

    private fun deliver(card: ContactCard, item: OutboxItem): Boolean {
        for (a in card.addressList("tcp")) if (TcpClient.send(a.host, a.port, item.frame, 2500)) return true
        val tag = outboundTag(card, item) ?: return true
        for (a in card.addressList("relay")) if (RelayClient.put(a, tag, policy.relayTtlHours * 3600, item.frame)) return true
        return false
    }

    private fun outboundTag(card: ContactCard, item: OutboxItem): ByteArray? = synchronized(lock) {
        if (item.isInit) inboxTag(card.identityKey) else sessions[item.sessionHex]?.session?.tagToPeer()
    }

    /** Tags under which frames addressed to us may appear (used by the Bluetooth mesh). */
    fun interestTags(): List<ByteArray> = synchronized(lock) {
        sessions.values.flatMap { it.session.tagsToMe() } + inboxTag(identity.signingPublicKey)
    }

    /** Collects waiting frames from our relays. */
    fun poll() {
        val (relays, tags) = synchronized(lock) {
            relayAddresses() to (sessions.values.flatMap { it.session.tagsToMe() } + inboxTag(identity.signingPublicKey))
        }
        for (relay in relays) for (tag in tags) for (blob in RelayClient.get(relay, tag)) handleFrame(blob)
    }

    private fun inboxTag(identityKey: ByteArray): ByteArray = java.security.MessageDigest.getInstance("SHA-512").run {
        update(Wire.ascii("NEXUS/v1/inbox")); digest(identityKey).copyOf(16)
    }

    // ---------------------------------------------------------------- backup

    class BackupResult(val phrase: String, val fragments: Int, val stored: Int)

    /** Encrypts the identity, contacts, groups and history, splits them k-of-n and stores them on our relays. */
    fun createBackup(password: String, params: BackupManager.Params = BackupManager.Params()): BackupResult {
        val (snapshot, relays) = synchronized(lock) {
            vault.snapshot(listOf("session/", "outbox")) to relayAddresses()
        }
        val phrase = BackupManager.generatePhrase()
        val shares = BackupManager.createShares(snapshot, phrase, password, params)
        return BackupResult(phrase, shares.size, BackupManager.distribute(shares, phrase, relays))
    }

    /** Restores a backup into this vault. [relays] are "host:port". Sessions are re-established on first message. */
    fun restoreBackup(phrase: String, password: String, relays: List<String>) {
        val addresses = relays.mapNotNull { Address.parse("relay:$it") }
        val shares = BackupManager.collect(phrase, addresses)
        val snapshot = BackupManager.recover(shares, phrase, password)
        synchronized(lock) { vault.restore(snapshot) }
        reload()
    }

    companion object {
        const val FRAME_INIT: Byte = 1
        const val FRAME_DATA: Byte = 2
        const val TEXT: Byte = 1
        const val RECEIPT: Byte = 2
        const val GROUP_TEXT: Byte = 3
        const val GROUP_UPDATE: Byte = 4
    }
}
