package org.nexus.p2p.app

import android.app.Activity
import android.app.AlertDialog
import android.os.Bundle
import android.widget.ScrollView
import org.nexus.p2p.messaging.Messenger

class SettingsActivity : Activity() {
    private lateinit var messenger: Messenger
    private var lockDeferred = false
    private var pendingLockChange: Boolean? = null
    private val requestAppLock = 4711

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        secureWindow()
        if (AppLock.shouldLock(this)) {
            lockDeferred = true
            setContentView(label("Nexus bloqueado", 22f))
            AppLock.showLock(this)
            return
        }
        messenger = nexus.messenger
        val s = messenger.settings()
        val root = column()
        root.applySystemInsets()
        root.addView(label("Ajustes", 22f))

        val alias = input("Tu nombre visible", s.alias)
        val port = input("Puerto de escucha (7777)", s.listenPort.toString())
        val relays = input("Relés (host:puerto, uno por línea)", s.relays.joinToString("\n"), 3)
        val extra = input("Direcciones públicas (host:puerto, para Internet directo)", s.extraAddresses.joinToString("\n"), 2)
        root.addView(label("Nombre")); root.addView(alias)
        root.addView(label("Puerto")); root.addView(port)
        root.addView(label("Relés")); root.addView(relays)
        root.addView(label("Direcciones públicas")); root.addView(extra)

        root.addView(button("Guardar y reiniciar red") {
            try {
                messenger.updateSettings(
                    alias.text.toString(), port.text.toString().trim().toInt(),
                    lines(relays.text.toString()), lines(extra.text.toString())
                )
                messenger.stop(); messenger.start()
                toast("Guardado. Reparte tu tarjeta de nuevo: la dirección o los relés pueden haber cambiado.")
            } catch (e: Exception) { toast("Error: ${e.message}") }
        })
        root.addView(button(if (nexus.relayRunning) "Detener mi relé (puerto 9000)" else "Ser relé para otros (puerto 9000)") {
            try { nexus.setRelayEnabled(!nexus.relayRunning); recreate() } catch (e: Exception) { toast("Relé: ${e.message}") }
        })
        // Fase 5C: k escucha, k se guarda para otros, i como purgarlo.
        root.addView(label("Escucha directa en el puerto ${s.listenPort}; segundo plano ${if (nexus.backgroundEnabled) "activado" else "desactivado"}."))
        root.addView(label("Tu relé guarda ${nexus.relayStorageBytes() / 1024} KB de mensajes cifrados de otras personas."))
        root.addView(button("Vaciar lo que mi relé guarda para otros") {
            nexus.purgeRelayStore(); toast("Relé vaciado"); recreate()
        })
        root.addView(button(if (nexus.publishLocalAddresses) "IP local en mi tarjeta: PUBLICADA (tocar para ocultar)" else "IP local en mi tarjeta: OCULTA (tocar para publicar)") {
            nexus.publishLocalAddresses = !nexus.publishLocalAddresses
            toast("Reparte tu tarjeta de nuevo para que el cambio llegue a tus contactos.")
            recreate()
        })
        if (BluetoothMeshTransport.supported(this)) {
            root.addView(button("Red Bluetooth: ${MeshSetup.describe(this)} (tocar para cambiar)") { chooseMesh() })
            val (count, bytes) = nexus.mesh.carried()
            root.addView(label("Mensajes de otras personas que llevas: $count (${bytes / 1024} KB)"))
            root.addView(button("Vaciar lo que la red Bluetooth lleva para otros") {
                nexus.mesh.clearRelayed(); toast("Malla vaciada"); recreate()
            })
        }
        root.addView(button(if (nexus.backgroundEnabled) "Segundo plano: ACTIVADO (tocar para desactivar)" else "Segundo plano: DESACTIVADO (tocar para activar)") {
            val on = !nexus.backgroundEnabled
            nexus.backgroundEnabled = on
            if (on) org.nexus.p2p.NexusService.start(this) else org.nexus.p2p.NexusService.stop(this)
            recreate()
        })
        root.addView(button(if (AppLock.enabled(this)) "Bloqueo de app: ACTIVADO (tocar para desactivar)" else "Bloqueo de app: DESACTIVADO (tocar para activar)") {
            toggleAppLock()
        })
        root.addView(button("Ajustes de batería (permitir uso sin restricciones)") {
            startActivity(android.content.Intent(android.provider.Settings.ACTION_IGNORE_BATTERY_OPTIMIZATION_SETTINGS))
        })
        root.addView(button("Rotar claves de sesión") {
            messenger.rotatePrekeys(); toast("Claves nuevas creadas. Comparte tu tarjeta actualizada.")
        })
        root.addView(button("Crear copia de seguridad") { backup() })
        root.addView(button("Restaurar copia de seguridad") { restore() })
        setContentView(ScrollView(this).apply { addView(root); applySystemInsets() })
    }

    override fun onResume() {
        super.onResume()
        if (lockDeferred) {
            if (AppLock.shouldLock(this)) AppLock.showLock(this) else recreate()
            return
        }
        if (AppLock.shouldLock(this)) AppLock.showLock(this)
    }

    /** Fase 5B: encender o apagar el bloqueo de la app exige la credencial del dispositivo. */
    @Suppress("DEPRECATION")
    private fun toggleAppLock() {
        val target = !AppLock.enabled(this)
        if (target && !AppLock.isDeviceSecure(this)) {
            toast("Primero pon un PIN, patrón o contraseña al móvil en los ajustes de Android; sin eso no hay credencial que confirmar.")
            startActivity(android.content.Intent(android.provider.Settings.ACTION_SECURITY_SETTINGS))
            return
        }
        val intent = AppLock.credentialIntent(
            this,
            if (target) "Activar bloqueo de Nexus" else "Desactivar bloqueo de Nexus",
            "Confirma tu credencial para ${if (target) "activar" else "desactivar"} el bloqueo de la app"
        )
        if (intent == null) {
            toast("No se pudo mostrar la confirmación de credencial. Sin cambios.")
            return
        }
        pendingLockChange = target
        startActivityForResult(intent, requestAppLock)
    }

    override fun onActivityResult(requestCode: Int, resultCode: Int, data: android.content.Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        if (requestCode != requestAppLock) return
        val target = pendingLockChange
        pendingLockChange = null
        if (resultCode == RESULT_OK && target != null) {
            AppLock.setEnabled(this, target)
            if (target) AppLock.markUnlocked()
            toast(if (target) "Bloqueo de app activado" else "Bloqueo de app desactivado")
            recreate()
        } else {
            toast("Sin cambios: no se confirmó la credencial.")
        }
    }

    private fun chooseMesh() {
        val modes = arrayOf(org.nexus.p2p.mesh.MeshMode.RELAY, org.nexus.p2p.mesh.MeshMode.ENDPOINT, org.nexus.p2p.mesh.MeshMode.OFF)
        val names = arrayOf("Relé: ayudar a reenviar mensajes cifrados de otros", "Solo mis mensajes", "Apagada")
        AlertDialog.Builder(this).setTitle("Red Bluetooth").setItems(names) { _, i ->
            MeshSetup.configure(this, modes[i]); recreate()
        }.setNegativeButton("Cancelar", null).showSecure()
    }

    override fun onRequestPermissionsResult(requestCode: Int, permissions: Array<out String>, grantResults: IntArray) {
        super.onRequestPermissionsResult(requestCode, permissions, grantResults)
        MeshSetup.onPermissionsResult(this, requestCode, grantResults)
    }

    private fun lines(text: String) = text.split("\n", ",").map { it.trim() }.filter { it.isNotEmpty() }

    private fun backup() {
        val password = passwordInput("Contraseña de la copia")
        val box = column()
        box.addView(password); box.addView(passwordToggle(password))
        ask("Copia de seguridad", box, "Crear") {
            val pw = password.text.toString()
            if (pw.length < 8) { toast("Usa al menos 8 caracteres"); return@ask }
            toast("Cifrando y repartiendo fragmentos…")
            Thread {
                try {
                    val result = messenger.createBackup(pw)
                    runOnUiThread {
                        // Fase 5A: la frase sigue oculta asta k se enseña esplicitamente.
                        val phraseView = label("Frase oculta. Pulsa «Mostrar frase» solo cuando nadie mire.")
                        val phraseBox = column()
                        phraseBox.addView(phraseView)
                        phraseBox.addView(label("Guárdala fuera del móvil: sin ella y sin la contraseña no hay recuperación. Fragmentos guardados: ${result.stored} de ${result.fragments} (hacen falta 3)."))
                        phraseBox.addView(button("Mostrar frase") { phraseView.text = result.phrase })
                        AlertDialog.Builder(this).setTitle("Frase de recuperación").setView(phraseBox)
                            .setPositiveButton("La he guardado", null).showSecure()
                    }
                } catch (e: Exception) { runOnUiThread { toast("Error: ${e.message}") } }
            }.start()
        }
    }

    private fun restore() {
        val box = column()
        val phrase = passwordInput("Frase de recuperación")
        val password = passwordInput("Contraseña")
        val relays = input("Relés (host:puerto, uno por línea)", messenger.settings().relays.joinToString("\n"), 3)
        box.addView(phrase); box.addView(passwordToggle(phrase))
        box.addView(password); box.addView(passwordToggle(password))
        box.addView(relays)
        ask("Restaurar copia (sustituye la identidad y datos actuales)", box, "Restaurar") {
            toast("Buscando fragmentos…")
            Thread {
                try {
                    messenger.restoreBackup(phrase.text.toString(), password.text.toString(), lines(relays.text.toString()))
                    runOnUiThread { toast("Copia restaurada"); finish() }
                } catch (e: Exception) { runOnUiThread { toast("No se pudo restaurar: ${e.message}") } }
            }.start()
        }
    }
}
