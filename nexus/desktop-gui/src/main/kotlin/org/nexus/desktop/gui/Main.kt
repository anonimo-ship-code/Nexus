package org.nexus.desktop.gui

import androidx.compose.foundation.Image
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.Button
import androidx.compose.material3.Checkbox
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.toComposeImageBitmap
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import androidx.compose.ui.window.Window
import androidx.compose.ui.window.application
import java.awt.FileDialog
import java.awt.Frame
import java.io.File
import kotlinx.coroutines.delay
import org.nexus.desktop.DesktopAutoLock
import org.nexus.desktop.DesktopEngine
import org.nexus.desktop.DesktopNotifications
import org.nexus.desktop.QrPng
import org.nexus.p2p.messaging.MessengerListener

/**
 * Nexus desktop GUI (fase D5b): desblokeo, contactos, conversacion, enviar,
 * mi tarjeta i vinculacion con el movil, ahora con QR en pantalla i en PNG,
 * notificaciones nativas genericas i autobloqueo por inactividad.
 * Conparte [DesktopEngine] con la CLI, asi k los dos abren el mismo vault
 * (no a la vez: el archivo del vault todabia no tiene inter-process lock).
 * Grupos i backup/restore en GUI son fases de despues.
 */
fun main() = application {
    Window(onCloseRequest = ::exitApplication, title = "Nexus") {
        MaterialTheme { App() }
    }
}

@Composable
private fun App() {
    var engine by remember { mutableStateOf<DesktopEngine?>(null) }
    var refresh by remember { mutableStateOf(0) }
    // Conversacion abierta, para no notificar lo k ya estas mirando.
    val selectedId = remember { mutableStateOf<String?>(null) }
    // Notificaciones: genericas por defecto como en Android 5A. Enseñar
    // remitente i texto es opt-in esplicito i no se guarda entre sesiones.
    var showDetails by remember { mutableStateOf(false) }
    val showDetailsState = remember { mutableStateOf(false) }
    var lockMinutes by remember { mutableStateOf(DesktopAutoLock.DEFAULT_MINUTES) }
    val autoLock = remember {
        DesktopAutoLock(DesktopAutoLock.DEFAULT_MINUTES * 60_000L, System.currentTimeMillis())
    }

    fun lock() {
        // Blokea de verdad lo visible: para la red, suelta el motor i
        // vuelve a pedir la contraseña, k no se guarda en ningun sitio.
        engine?.stop()
        DesktopNotifications.clear()
        selectedId.value = null
        engine = null
    }

    val current = engine
    if (current == null) {
        UnlockScreen { opened ->
            opened.messenger.listener = object : MessengerListener {
                override fun onMessage(
                    conversationId: String,
                    message: org.nexus.p2p.messaging.ChatMessage
                ) {
                    refresh++
                    if (!message.outgoing && conversationId != selectedId.value) {
                        val alias = opened.messenger.contacts()
                            .firstOrNull { it.id == conversationId }?.alias
                        DesktopNotifications.show(
                            DesktopNotifications.noticeFor(alias, message.text, showDetailsState.value)
                        )
                    }
                }
                override fun onMessageUpdated(
                    conversationId: String,
                    message: org.nexus.p2p.messaging.ChatMessage
                ) { refresh++ }
                override fun onContactsChanged() { refresh++ }
                override fun onGroupsChanged() { refresh++ }
            }
            opened.start()
            autoLock.touch(System.currentTimeMillis())
            engine = opened
        }
    } else {
        // Reloj del autobloqueo: mira cada segundo si toca blokea.
        LaunchedEffect(current) {
            while (true) {
                delay(1_000L)
                if (autoLock.shouldLock(System.currentTimeMillis())) {
                    lock()
                    break
                }
            }
        }
        ChatScreen(
            engine = current,
            refresh = refresh,
            selectedId = selectedId.value,
            onSelect = { id ->
                autoLock.touch(System.currentTimeMillis())
                selectedId.value = id
                if (id != null) current.messenger.markRead(id)
            },
            onActivity = { autoLock.touch(System.currentTimeMillis()) },
            showDetails = showDetails,
            onShowDetails = { value ->
                showDetails = value
                showDetailsState.value = value
                autoLock.touch(System.currentTimeMillis())
            },
            lockMinutes = lockMinutes,
            onLockMinutes = { minutes ->
                lockMinutes = minutes
                autoLock.timeoutMillis = minutes * 60_000L
                autoLock.touch(System.currentTimeMillis())
            },
            onLockNow = { lock() }
        )
    }
}

@Composable
private fun UnlockScreen(onOpened: (DesktopEngine) -> Unit) {
    var password by remember { mutableStateOf("") }
    var error by remember { mutableStateOf<String?>(null) }
    val dataDir = remember { DesktopEngine.defaultDataDir() }
    val isNew = remember { !DesktopEngine.exists(dataDir) }
    Column(Modifier.fillMaxSize().padding(24.dp)) {
        Text("Nexus", style = MaterialTheme.typography.headlineMedium)
        Text(
            if (isNew) "Crea la contraseña del vault de este ordenador. Sin ella no hay recuperación."
            else "Contraseña del vault de este ordenador."
        )
        OutlinedTextField(
            value = password,
            onValueChange = { password = it },
            label = { Text("Contraseña") },
            visualTransformation = PasswordVisualTransformation(),
            modifier = Modifier.fillMaxWidth().padding(vertical = 12.dp)
        )
        Button(onClick = {
            try {
                val opened = DesktopEngine.open(dataDir, password.toCharArray())
                password = ""
                onOpened(opened)
            } catch (e: Exception) {
                error = "No se pudo abrir: ${e.message ?: e.javaClass.simpleName}"
            }
        }) { Text(if (isNew) "Crear identidad" else "Abrir") }
        error?.let { Text(it, color = MaterialTheme.colorScheme.error) }
    }
}

/** QR en pantalla; si el texto no cabe, lo dice i el texto sigue debajo. */
@Composable
private fun QrImage(qrText: String) {
    val bitmap = remember(qrText) {
        runCatching { QrPng.render(qrText, 512).toComposeImageBitmap() }.getOrNull()
    }
    if (bitmap != null) {
        Image(bitmap, contentDescription = "Código QR", modifier = Modifier.size(260.dp))
    } else {
        Text(
            "Este texto no cabe en un código QR; cópialo como texto.",
            style = MaterialTheme.typography.bodySmall
        )
    }
}

/** Guarda el QR como PNG donde diga el usuario; devuelve el aviso a enseñar. */
private fun saveQrPng(qrText: String, suggestedName: String): String {
    val dialog = FileDialog(null as Frame?, "Guardar QR como PNG", FileDialog.SAVE)
    dialog.file = suggestedName
    dialog.isVisible = true
    val dir = dialog.directory ?: return "Guardado cancelado."
    val name = dialog.file ?: return "Guardado cancelado."
    return try {
        val file = File(dir, if (name.endsWith(".png", ignoreCase = true)) name else "$name.png")
        QrPng.writePng(qrText, file)
        "QR guardado en ${file.absolutePath}"
    } catch (e: Exception) {
        "No se pudo guardar el QR: ${e.message}"
    }
}

@Composable
private fun ChatScreen(
    engine: DesktopEngine,
    refresh: Int,
    selectedId: String?,
    onSelect: (String?) -> Unit,
    onActivity: () -> Unit,
    showDetails: Boolean,
    onShowDetails: (Boolean) -> Unit,
    lockMinutes: Int,
    onLockMinutes: (Int) -> Unit,
    onLockNow: () -> Unit
) {
    val m = engine.messenger
    @Suppress("UNUSED_EXPRESSION") refresh // trigger de recompose desde el listener
    var draft by remember { mutableStateOf("") }
    var cardText by remember { mutableStateOf<String?>(null) }
    var cardQr by remember { mutableStateOf<String?>(null) }
    var newCard by remember { mutableStateOf("") }
    var status by remember { mutableStateOf("") }
    var linkText by remember { mutableStateOf<String?>(null) }
    var linkQr by remember { mutableStateOf<String?>(null) }
    var linkResponse by remember { mutableStateOf("") }
    val contacts = m.contacts()
    val selected = contacts.firstOrNull { it.id == selectedId }

    Row(Modifier.fillMaxSize().padding(12.dp)) {
        Column(Modifier.weight(1f)) {
            Text(m.settings().alias, style = MaterialTheme.typography.titleMedium)
            Text("Huella: ${m.myFingerprint}", style = MaterialTheme.typography.bodySmall)
            TextButton(onClick = {
                onActivity()
                cardText = m.myCard().toText()
                cardQr = m.myCard().toQrText()
            }) { Text("Mi tarjeta") }
            cardQr?.let { qr ->
                QrImage(qr)
                TextButton(onClick = {
                    onActivity()
                    status = saveQrPng(qr, "nexus-tarjeta.png")
                }) { Text("Guardar QR de mi tarjeta (PNG)") }
            }
            cardText?.let { Text(it, style = MaterialTheme.typography.bodySmall) }
            val cert = m.myDeviceCertificate()
            if (cert != null) {
                Text(
                    "Vinculado como «${cert.name}» a tu cuenta.",
                    style = MaterialTheme.typography.bodySmall
                )
            } else {
                TextButton(onClick = {
                    onActivity()
                    status = try {
                        val request = m.pairingRequest(
                            "Ordenador", System.getProperty("os.name") ?: "Escritorio"
                        )
                        linkText = request.toText()
                        linkQr = request.toQrText()
                        "Escanea el QR con tu móvil en 10 minutos. Huella: ${request.fingerprint}"
                    } catch (e: Exception) {
                        "No se pudo crear la solicitud: ${e.message}"
                    }
                }) { Text("Vincular con mi móvil") }
                linkQr?.let { qr ->
                    QrImage(qr)
                    TextButton(onClick = {
                        onActivity()
                        status = saveQrPng(qr, "nexus-vinculacion.png")
                    }) { Text("Guardar QR de vinculación (PNG)") }
                }
                linkText?.let { Text(it, style = MaterialTheme.typography.bodySmall) }
                OutlinedTextField(
                    value = linkResponse,
                    onValueChange = { linkResponse = it; onActivity() },
                    label = { Text("Pegar respuesta del móvil") },
                    modifier = Modifier.fillMaxWidth()
                )
                Button(onClick = {
                    onActivity()
                    status = try {
                        val account = m.acceptPairing(linkResponse.trim())
                        linkResponse = ""; linkText = null; linkQr = null
                        "Ordenador vinculado a la cuenta de ${account.alias}."
                    } catch (e: Exception) {
                        "Respuesta no válida: ${e.message}"
                    }
                }) { Text("Aceptar vinculación") }
            }
            OutlinedTextField(
                value = newCard,
                onValueChange = { newCard = it; onActivity() },
                label = { Text("Pegar tarjeta de contacto") },
                modifier = Modifier.fillMaxWidth()
            )
            Button(onClick = {
                onActivity()
                status = try {
                    val c = m.addContact(newCard.trim())
                    newCard = ""
                    "Añadido: ${c.alias}. Compara su huella por otro canal."
                } catch (e: Exception) {
                    "Tarjeta no válida: ${e.message}"
                }
            }) { Text("Añadir contacto") }
            LazyColumn {
                items(contacts) { contact ->
                    TextButton(onClick = { onSelect(contact.id) }) {
                        Text(contact.alias + if (contact.verified) " ✓" else "")
                    }
                }
            }
            Row {
                Checkbox(checked = showDetails, onCheckedChange = onShowDetails)
                Text(
                    "Mostrar remitente y texto en las notificaciones",
                    style = MaterialTheme.typography.bodySmall,
                    modifier = Modifier.padding(top = 12.dp)
                )
            }
            Text("Autobloqueo por inactividad:", style = MaterialTheme.typography.bodySmall)
            Row {
                for (minutes in DesktopAutoLock.OPTIONS_MINUTES) {
                    TextButton(onClick = { onLockMinutes(minutes) }) {
                        Text(
                            (if (minutes == 0) "Nunca" else "$minutes min") +
                                if (minutes == lockMinutes) " ✓" else ""
                        )
                    }
                }
            }
            TextButton(onClick = onLockNow) { Text("Bloquear ahora") }
            if (status.isNotEmpty()) Text(status, style = MaterialTheme.typography.bodySmall)
        }
        Column(Modifier.weight(2f).padding(start = 12.dp)) {
            if (selected == null) {
                Text("Elige un contacto o añade uno con su tarjeta.")
            } else {
                Text(selected.alias, style = MaterialTheme.typography.titleMedium)
                LazyColumn(Modifier.weight(1f)) {
                    items(m.conversation(selected.id)) { msg ->
                        Text((if (msg.outgoing) "Yo: " else "${selected.alias}: ") + msg.text)
                    }
                }
                Row {
                    OutlinedTextField(
                        value = draft,
                        onValueChange = { draft = it; onActivity() },
                        label = { Text("Mensaje") },
                        modifier = Modifier.weight(1f)
                    )
                    Button(onClick = {
                        onActivity()
                        if (draft.isNotBlank()) {
                            m.send(selected.id, draft.trim())
                            draft = ""
                        }
                    }) { Text("Enviar") }
                }
            }
        }
    }
}
