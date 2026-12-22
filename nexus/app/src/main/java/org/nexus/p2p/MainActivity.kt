package org.nexus.p2p

import android.app.Activity
import android.app.AlertDialog
import android.content.Intent
import android.graphics.Color
import android.widget.ImageView
import com.google.zxing.integration.android.IntentIntegrator
import org.nexus.p2p.app.QrImage
import android.os.Bundle
import android.widget.ArrayAdapter
import android.widget.ListView
import org.nexus.p2p.app.AppLock
import org.nexus.p2p.app.ChatActivity
import org.nexus.p2p.app.SettingsActivity
import org.nexus.p2p.app.applySystemInsets
import org.nexus.p2p.app.ask
import org.nexus.p2p.app.button
import org.nexus.p2p.app.clipboardText
import org.nexus.p2p.app.column
import org.nexus.p2p.app.copyToClipboard
import org.nexus.p2p.app.input
import org.nexus.p2p.app.label
import org.nexus.p2p.app.nexus
import org.nexus.p2p.app.row
import org.nexus.p2p.app.secureWindow
import org.nexus.p2p.app.share
import org.nexus.p2p.app.showSecure
import org.nexus.p2p.app.toast
import org.nexus.p2p.messaging.Messenger
import org.nexus.p2p.messaging.MessengerListener

class MainActivity : Activity(), MessengerListener {
    private class Row(val title: String, val conversation: String)

    private var messenger: Messenger? = null
    private var lockDeferred = false
    private var rows: List<Row> = emptyList()
    private lateinit var list: ListView
    private lateinit var status: android.widget.TextView

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        secureWindow()
        // Fase 5B: no construir nada sensible detras de la pantalla de bloqueo.
        if (AppLock.shouldLock(this)) {
            lockDeferred = true
            setContentView(label("Nexus bloqueado", 22f))
            AppLock.showLock(this)
            return
        }
        val root = column()
        root.applySystemInsets()
        root.addView(label("NEXUS", 26f))
        status = label("")
        root.addView(status)

        val bar = row()
        bar.addView(button("Mi tarjeta") { showMyCard() })
        bar.addView(button("Añadir") { addContact() })
        bar.addView(button("Grupo") { newGroup() })
        bar.addView(button("Ajustes") { startActivity(Intent(this, SettingsActivity::class.java)) })
        root.addView(bar)

        list = ListView(this)
        list.setOnItemClickListener { _, _, position, _ ->
            val conv = rows[position].conversation
            if (conv.startsWith("p:")) {
                val hex = conv.removePrefix("p:")
                val group = messenger?.pendingGroups()?.firstOrNull { it.idHex == hex }
                AlertDialog.Builder(this).setTitle("Invitación a ${group?.name ?: "grupo"}")
                    .setMessage("Te han añadido a este grupo. No verás ni enviarás mensajes hasta aceptarlo.")
                    .setPositiveButton("Aceptar") { _, _ -> messenger?.acceptGroup(hex); refresh() }
                    .setNegativeButton("Rechazar") { _, _ -> messenger?.declineGroup(hex); refresh() }
                    .setNeutralButton("Ahora no", null).showSecure()
            } else {
                startActivity(Intent(this, ChatActivity::class.java).putExtra(ChatActivity.EXTRA_CONVERSATION, conv))
            }
        }
        root.addView(list)
        setContentView(root)

        val m = try { nexus.messenger } catch (e: Exception) {
            status.text = "No se pudo abrir el almacén cifrado: ${e.message}"
            return
        }
        messenger = m // los botones funcionan aunque la red no pueda arrancar
        showLastCrash()
        try {
            m.start()
            if (nexus.backgroundEnabled) NexusService.start(this)
            nexus.applyMeshMode()
            if (android.os.Build.VERSION.SDK_INT >= 33 &&
                checkSelfPermission("android.permission.POST_NOTIFICATIONS") != android.content.pm.PackageManager.PERMISSION_GRANTED
            ) requestPermissions(arrayOf("android.permission.POST_NOTIFICATIONS"), 1)
            else askMeshIfNeeded()
        } catch (e: Exception) {
            status.text = "Red no disponible: ${e.message}. Revisa en Ajustes del sistema → Apps → NEXUS que tiene permiso de datos/Wi-Fi."
        }
        refresh()
    }

    private fun showLastCrash() {
        val text = nexus.takeLastCrash() ?: return
        AlertDialog.Builder(this).setTitle("La última vez NEXUS se cerró")
            .setMessage(text.take(1500) + "\nSolo se guardan la hora y el tipo de error, sin contenido.")
            .setPositiveButton("Copiar") { _, _ -> copyToClipboard("error", text) }
            .setNegativeButton("Cerrar", null).showSecure()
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

    override fun onRequestPermissionsResult(requestCode: Int, permissions: Array<out String>, grantResults: IntArray) {
        super.onRequestPermissionsResult(requestCode, permissions, grantResults)
        org.nexus.p2p.app.MeshSetup.onPermissionsResult(this, requestCode, grantResults)
        if (requestCode == 1) askMeshIfNeeded() // preguntar por la mesh solo despues de k se vaya el prompt de notificaciones
    }

    private fun askMeshIfNeeded() {
        if (org.nexus.p2p.app.MeshSetup.shouldAsk(this)) org.nexus.p2p.app.MeshSetup.askConsent(this)
    }

    override fun onPause() {
        nexus.removeListener(this)
        super.onPause()
    }

    override fun onContactsChanged() = refresh()
    override fun onGroupsChanged() = refresh()
    override fun onMessage(conversationId: String, message: org.nexus.p2p.messaging.ChatMessage) = refresh()
    override fun onUnknownSender(fingerprint: String) =
        toast("Mensaje de alguien que no está en tus contactos. Huella: $fingerprint")

    override fun onContactCardChanged(contactId: String, alias: String) =
        toast("La tarjeta de $alias ha cambiado (alias, rutas o claves). Verificación suspendida: vuelve a comparar su huella.")

    override fun onGroupIdentityAlert(groupName: String, alias: String) =
        toast("⚠ En el grupo $groupName intentaron sustituir la identidad de $alias. Actualización bloqueada.")

    private fun refresh() {
        val m = messenger ?: return
        val s = m.settings()
        status.text = "Tú: ${s.alias}   ·   huella ${m.myFingerprint.take(17)}…"
        val items = ArrayList<Row>()
        for (g in m.pendingGroups()) items += Row("⏳ Invitación: ${g.name} (toca para aceptar o rechazar)", "p:${g.idHex}")
        for (g in m.groups()) items += Row("👥 ${g.name}  (${m.conversation("g:${g.idHex}").size})", "g:${g.idHex}")
        for (c in m.contacts()) {
            // Fase 5A: sin vista previa del ultimo mensaje en la lista principal.
            items += Row("${c.alias}${if (c.verified) " ✓" else ""}${if (c.card.isLegacy) " (tarjeta antigua)" else ""}", c.id)
        }
        rows = items
        list.adapter = ArrayAdapter(this, android.R.layout.simple_list_item_1, items.map { it.title })
    }

    private fun showMyCard() {
        val m = messenger ?: return
        val text = m.myCard().toText()
        val box = column()
        box.addView(label("Huella (compárala en persona o por otro canal):"))
        box.addView(label(m.myFingerprint, 15f))
        box.addView(label("Tarjeta — pásasela a tu contacto; él debe pasarte la suya:"))
        box.addView(label(text, 11f))
        AlertDialog.Builder(this).setTitle("Mi tarjeta").setView(android.widget.ScrollView(this).apply { addView(box) })
            .setPositiveButton("Mostrar QR") { _, _ -> showMyQr() }
            .setNeutralButton("Compartir") { _, _ -> share(text) }
            .setNegativeButton("Copiar") { _, _ -> copyToClipboard("tarjeta", text) }.showSecure()
    }

    private fun showMyQr() {
        val m = messenger ?: return
        val side = resources.displayMetrics.widthPixels - 48 * resources.displayMetrics.density.toInt()
        val image = ImageView(this).apply {
            setImageBitmap(QrImage.render(m.myCard().toQrText(), side))
            setBackgroundColor(Color.WHITE)
            adjustViewBounds = true
            setPadding(8, 8, 8, 8)
        }
        val box = column()
        box.addView(image)
        box.addView(label("Tu contacto debe abrir NEXUS → Añadir → Escanear QR. Sube el brillo y acércalo: es un QR denso porque lleva claves post-cuánticas.", 12f))
        AlertDialog.Builder(this).setTitle("Mi QR").setView(android.widget.ScrollView(this).apply { addView(box) })
            .setPositiveButton("Cerrar", null).showSecure()
    }

    private fun addContact() {
        val m = messenger ?: return
        // Fase 5A: el portapapeles solo se lee despues de tocar "Pegar tarjeta".
        val field = input("O pega aquí la tarjeta (nexus2:…)", "", 4)
        val box = column()
        box.addView(field)
        box.addView(button("Pegar tarjeta") {
            val pasted = clipboardText().trim()
            if (pasted.startsWith("nexus", true)) field.setText(pasted)
            else toast("No hay una tarjeta Nexus en el portapapeles")
        })
        AlertDialog.Builder(this).setTitle("Añadir contacto").setView(box)
            .setPositiveButton("Añadir") { _, _ -> addFromText(field.text.toString()) }
            .setNeutralButton("Escanear QR") { _, _ ->
                IntentIntegrator(this)
                    .setDesiredBarcodeFormats(IntentIntegrator.QR_CODE)
                    .setBeepEnabled(false)
                    .setOrientationLocked(false)
                    .initiateScan()
            }
            .setNegativeButton("Cancelar", null).showSecure()
    }

    private fun addFromText(text: String, allowPrivateAddresses: Boolean = false) {
        val m = messenger ?: return
        try {
            val c = m.addContact(text, allowPrivateAddresses) 
            AlertDialog.Builder(this).setTitle("Añadido: ${c.alias}")
                .setMessage("Compara su huella con la que ve en su móvil:\n\n${m.contactFingerprint(c.id)}\n\nPara que él también te añada, enséñale tu QR.")
                .setPositiveButton("Mostrar mi QR") { _, _ -> showMyQr() }
                .setNegativeButton("Luego", null).showSecure()
        } catch (e: Exception) {
            val message = e.message ?: ""
            if (message.startsWith("PRIVATE_ADDRESSES:")) {
                val addresses = message.removePrefix("PRIVATE_ADDRESSES:")
                AlertDialog.Builder(this).setTitle("Direcciones locales en la tarjeta")
                    .setMessage("Esta tarjeta apunta a direcciones de tu red local o del propio móvil:\n\n$addresses\n\nSolo acéptalas si tu contacto está en tu misma red y te la ha pasado él.")
                    .setPositiveButton("Aceptar") { _, _ -> addFromText(text, allowPrivateAddresses = true) }
                    .setNegativeButton("Cancelar", null).showSecure()
            } else toast("Tarjeta no válida: $message")
        }
    }

    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        val text = IntentIntegrator.parseActivityResult(requestCode, resultCode, data)?.contents ?: return
        addFromText(text)
    }

    private fun newGroup() {
        val m = messenger ?: return
        val contacts = m.contacts()
        if (contacts.isEmpty()) { toast("Añade contactos primero"); return }
        val name = input("Nombre del grupo")
        val picked = BooleanArray(contacts.size)
        val box = column()
        box.addView(name)
        AlertDialog.Builder(this).setTitle("Nuevo grupo").setView(box)
            .setMultiChoiceItems(contacts.map { it.alias }.toTypedArray(), picked) { _, i, checked -> picked[i] = checked }
            .setPositiveButton("Crear") { _, _ ->
                val ids = contacts.filterIndexed { i, _ -> picked[i] }.map { it.id }
                if (ids.isEmpty()) toast("Elige al menos un miembro")
                else try { m.createGroup(name.text.toString(), ids) } catch (e: Exception) { toast("Error: ${e.message}") }
            }
            .setNegativeButton("Cancelar", null).showSecure()
    }
}
