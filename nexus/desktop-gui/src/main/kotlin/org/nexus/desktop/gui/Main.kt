package org.nexus.desktop.gui

import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.Button
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import androidx.compose.ui.window.Window
import androidx.compose.ui.window.application
import org.nexus.desktop.DesktopEngine
import org.nexus.p2p.messaging.MessengerListener

/**
 * Nexus desktop GUI (fase D2): desblokeo, contactos, conversacion, enviar, mi
 * tarjeta i vinculacion con el movil (solicitud/respuesta en texto). Conparte [DesktopEngine] con la CLI, asi k los dos abren el mismo vault
 * (no a la vez: el archivo del vault todabia no tiene inter-process lock).
 * Grupos, backup/restore, imagen QR y pantallas de ajustes son fases de despues.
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
    val current = engine
    if (current == null) {
        UnlockScreen { opened ->
            opened.messenger.listener = object : MessengerListener {
                override fun onMessage(conversationId: String, message: org.nexus.p2p.messaging.ChatMessage) { refresh++ }
                override fun onMessageUpdated(conversationId: String, message: org.nexus.p2p.messaging.ChatMessage) { refresh++ }
                override fun onContactsChanged() { refresh++ }
                override fun onGroupsChanged() { refresh++ }
            }
            opened.start()
            engine = opened
        }
    } else {
        ChatScreen(current, refresh)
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
                onOpened(DesktopEngine.open(dataDir, password.toCharArray()))
            } catch (e: Exception) {
                error = "No se pudo abrir: ${e.message ?: e.javaClass.simpleName}"
            }
        }) { Text(if (isNew) "Crear identidad" else "Abrir") }
        error?.let { Text(it, color = MaterialTheme.colorScheme.error) }
    }
}

@Composable
private fun ChatScreen(engine: DesktopEngine, refresh: Int) {
    val m = engine.messenger
    @Suppress("UNUSED_EXPRESSION") refresh // trigger de recompose desde el listener
    var selectedId by remember { mutableStateOf<String?>(null) }
    var draft by remember { mutableStateOf("") }
    var cardText by remember { mutableStateOf<String?>(null) }
    var newCard by remember { mutableStateOf("") }
    var status by remember { mutableStateOf("") }
    var linkText by remember { mutableStateOf<String?>(null) }
    var linkResponse by remember { mutableStateOf("") }
    val contacts = m.contacts()
    val selected = contacts.firstOrNull { it.id == selectedId }

    Row(Modifier.fillMaxSize().padding(12.dp)) {
        Column(Modifier.weight(1f)) {
            Text(m.settings().alias, style = MaterialTheme.typography.titleMedium)
            Text("Huella: ${m.myFingerprint}", style = MaterialTheme.typography.bodySmall)
            TextButton(onClick = { cardText = m.myCard().toText() }) { Text("Mi tarjeta") }
            cardText?.let { Text(it, style = MaterialTheme.typography.bodySmall) }
            val cert = m.myDeviceCertificate()
            if (cert != null) {
                Text(
                    "Vinculado como «${cert.name}» a tu cuenta.",
                    style = MaterialTheme.typography.bodySmall
                )
            } else {
                TextButton(onClick = {
                    status = try {
                        val request = m.pairingRequest(
                            "Ordenador", System.getProperty("os.name") ?: "Escritorio"
                        )
                        linkText = request.toText()
                        "Enseña la solicitud a tu móvil en 10 minutos. Huella: ${request.fingerprint}"
                    } catch (e: Exception) {
                        "No se pudo crear la solicitud: ${e.message}"
                    }
                }) { Text("Vincular con mi móvil") }
                linkText?.let { Text(it, style = MaterialTheme.typography.bodySmall) }
                OutlinedTextField(
                    value = linkResponse,
                    onValueChange = { linkResponse = it },
                    label = { Text("Pegar respuesta del móvil") },
                    modifier = Modifier.fillMaxWidth()
                )
                Button(onClick = {
                    status = try {
                        val account = m.acceptPairing(linkResponse.trim())
                        linkResponse = ""; linkText = null
                        "Ordenador vinculado a la cuenta de ${account.alias}."
                    } catch (e: Exception) {
                        "Respuesta no válida: ${e.message}"
                    }
                }) { Text("Aceptar vinculación") }
            }
            OutlinedTextField(
                value = newCard,
                onValueChange = { newCard = it },
                label = { Text("Pegar tarjeta de contacto") },
                modifier = Modifier.fillMaxWidth()
            )
            Button(onClick = {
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
                    TextButton(onClick = { selectedId = contact.id; m.markRead(contact.id) }) {
                        Text(contact.alias + if (contact.verified) " ✓" else "")
                    }
                }
            }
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
                        onValueChange = { draft = it },
                        label = { Text("Mensaje") },
                        modifier = Modifier.weight(1f)
                    )
                    Button(onClick = {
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
