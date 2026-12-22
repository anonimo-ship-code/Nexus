package org.nexus.p2p.app

import android.app.Activity
import android.app.AlertDialog
import android.os.Bundle
import android.view.inputmethod.EditorInfo
import android.widget.ArrayAdapter
import android.widget.ListView
import android.widget.TextView
import org.nexus.p2p.messaging.ChatMessage
import org.nexus.p2p.messaging.HistoryWindow
import org.nexus.p2p.messaging.Messenger
import org.nexus.p2p.messaging.MessageStatus
import org.nexus.p2p.messaging.MessengerListener

class ChatActivity : Activity(), MessengerListener {
    private lateinit var messenger: Messenger
    private var lockDeferred = false
    private lateinit var conversation: String
    private lateinit var list: ListView
    private lateinit var header: TextView
    private val isGroup get() = conversation.startsWith("g:")

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        secureWindow()
        // Fase 5B: tambien cubre la entrada desde la notificacion (generica).
        if (AppLock.shouldLock(this)) {
            lockDeferred = true
            setContentView(label("Nexus bloqueado", 22f))
            AppLock.showLock(this)
            return
        }
        messenger = nexus.messenger
        conversation = intent.getStringExtra(EXTRA_CONVERSATION) ?: run { finish(); return }

        val root = column()
        root.applySystemInsets()
        header = label("", 18f)
        root.addView(header)
        val tools = row()
        if (isGroup) tools.addView(button("Miembros") { showMembers() }) else {
            tools.addView(button("Huella / verificar") { showFingerprint() })
            tools.addView(button("Borrar") { confirmDelete() })
        }
        root.addView(tools)

        list = ListView(this)
        list.transcriptMode = ListView.TRANSCRIPT_MODE_ALWAYS_SCROLL
        root.addView(list, android.widget.LinearLayout.LayoutParams(-1, 0, 1f))

        val bar = row()
        val field = input("Mensaje")
        field.imeOptions = EditorInfo.IME_ACTION_SEND
        fun send() {
            val text = field.text.toString().trim()
            if (text.isEmpty()) return
            try {
                if (isGroup) messenger.sendGroup(conversation.removePrefix("g:"), text) else messenger.send(conversation, text)
                field.setText("")
                refresh()
            } catch (e: Exception) { toast("No se pudo enviar: ${e.message}") }
        }
        bar.addView(field, android.widget.LinearLayout.LayoutParams(0, -2, 1f))
        bar.addView(button("Enviar") { send() })
        root.addView(bar)
        setContentView(root)
    }

    override fun onResume() {
        super.onResume()
        if (lockDeferred) {
            if (AppLock.shouldLock(this)) AppLock.showLock(this) else recreate()
            return
        }
        if (AppLock.shouldLock(this)) { AppLock.showLock(this); return }
        nexus.addListener(this)
        refresh()
    }

    override fun onPause() {
        nexus.removeListener(this)
        super.onPause()
    }

    override fun onMessage(conversationId: String, message: ChatMessage) { if (conversationId == conversation) refresh() }
    override fun onMessageUpdated(conversationId: String, message: ChatMessage) { if (conversationId == conversation) refresh() }
    override fun onContactsChanged() = refresh()
    override fun onGroupsChanged() = refresh()

    private fun nameOf(id: String) = messenger.contact(id)?.alias ?: id.take(6)

    private fun mark(s: MessageStatus) = when (s) {
        MessageStatus.QUEUED -> " ⏳"
        MessageStatus.SENT -> " ✓"
        MessageStatus.IN_RELAY -> " ✓ rele"
        MessageStatus.DELIVERED -> " ✓✓"
        MessageStatus.READ -> " ✓✓ leído"
        MessageStatus.EXPIRED -> " ✗ caducado"
        MessageStatus.RECEIVED -> ""
    }

    private fun refresh() {
        header.text = if (isGroup) {
            "👥 " + (messenger.groups().firstOrNull { it.idHex == conversation.removePrefix("g:") }?.name ?: "Grupo")
        } else {
            messenger.contact(conversation)?.let { "${it.alias}${if (it.verified) " ✓ verificado" else ""}" } ?: "Contacto"
        }
        val lines = HistoryWindow.latest(messenger.conversation(conversation)).map {
            val who = if (it.outgoing) "Yo" else nameOf(it.senderId)
            "$who: ${it.text}${if (it.outgoing) mark(it.status) else ""}"
        }
        list.adapter = ArrayAdapter(this, android.R.layout.simple_list_item_1, lines)
        if (!isGroup) messenger.markRead(conversation)
    }

    private fun showFingerprint() {
        val fp = messenger.contactFingerprint(conversation) ?: return
        AlertDialog.Builder(this).setTitle("Huella de ${nameOf(conversation)}")
            .setMessage("$fp\n\nCompárala con la que ve tu contacto. Si coincide, márcalo como verificado.")
            .setPositiveButton("Verificado") { _, _ -> messenger.setVerified(conversation, true) }
            .setNegativeButton("Cerrar", null).showSecure()
    }

    private fun confirmDelete() {
        AlertDialog.Builder(this).setTitle("Borrar contacto")
            .setMessage("Se borran sus sesiones y mensajes pendientes. ¿Borro también el historial?")
            .setPositiveButton("Borrar todo") { _, _ -> messenger.deleteContact(conversation, deleteHistory = true); finish() }
            .setNeutralButton("Conservar historial") { _, _ -> messenger.deleteContact(conversation); finish() }
            .setNegativeButton("Cancelar", null).showSecure()
    }

    private fun showMembers() {
        val groupHex = conversation.removePrefix("g:")
        val group = messenger.groups().firstOrNull { it.idHex == groupHex } ?: return
        val me = messenger.myId
        val isAdmin = org.nexus.p2p.messaging.ContactCard.idOf(group.adminKey) == me
        val names = group.members.map { "${nameOf(it.contactId)}${if (it.contactId == me) " (tú)" else ""}" }
        val builder = AlertDialog.Builder(this).setTitle("Miembros · época ${group.epoch}").setItems(names.toTypedArray()) { _, i ->
            val target = group.members[i].contactId
            if (isAdmin && target != me) {
                AlertDialog.Builder(this).setTitle("Quitar a ${nameOf(target)}").setPositiveButton("Quitar") { _, _ ->
                    try { messenger.removeGroupMember(groupHex, target) } catch (e: Exception) { toast(e.message ?: "Error") }
                }.setNegativeButton("Cancelar", null).showSecure()
            }
        }
        if (isAdmin) builder.setNeutralButton("Añadir") { _, _ -> addMember(groupHex, group.members.map { it.contactId }) }
        else builder.setNeutralButton("Salir del grupo") { _, _ -> messenger.leaveGroup(groupHex); finish() }
        builder.setNegativeButton("Cerrar", null).showSecure()
    }

    private fun addMember(groupHex: String, current: List<String>) {
        val candidates = messenger.contacts().filter { it.id !in current }
        if (candidates.isEmpty()) { toast("No hay más contactos"); return }
        AlertDialog.Builder(this).setTitle("Añadir al grupo")
            .setItems(candidates.map { it.alias }.toTypedArray()) { _, i ->
                try { messenger.addGroupMember(groupHex, candidates[i].id) } catch (e: Exception) { toast(e.message ?: "Error") }
            }.setNegativeButton("Cancelar", null).showSecure()
    }

    companion object { const val EXTRA_CONVERSATION = "conversation" }
}
