package org.nexus.p2p.app

import android.app.Activity
import android.app.AlertDialog
import android.os.Bundle
import android.graphics.Color
import android.widget.ImageView
import android.widget.ScrollView
import com.google.zxing.integration.android.IntentIntegrator
import org.nexus.p2p.messaging.Messenger
import org.nexus.p2p.messaging.PairingRequest
import org.nexus.p2p.messaging.PairingResponse

class SettingsActivity : Activity() {
    private lateinit var messenger: Messenger
    private var lockDeferred = false
    private var pendingLockChange: Boolean? = null
    private val requestAppLock = 4711
    private var pairingScanPending = false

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
        // Fase D2: dispositivos vinculados. Este móvil es el principal:
        // solo desde aquí se vincula un ordenador, confirmando su huella.
        root.addView(label("Dispositivos", 18f))
        root.addView(label("Este móvil es el dispositivo principal de tu cuenta."))
        val linked = messenger.linkedDevices()
        if (linked.isEmpty()) {
            root.addView(label("Ningún ordenador vinculado todavía."))
        } else {
            for (device in linked) {
                val cert = device.certificate
                root.addView(label(
                    "💻 ${device.name}" +
                        (if (cert != null && cert.platform.isNotBlank()) " (${cert.platform})" else "") +
                        if (cert != null) {
                            "\nCertificado hasta el " +
                                java.text.DateFormat.getDateInstance()
                                    .format(java.util.Date(cert.expiresAtMillis))
                        } else ""
                ))
                // Fase D5a: revocar corta los mensajes futuros de ese
                // ordenador; lo ya sincronizado alli no se borra a distancia.
                root.addView(button("Revocar «${device.name}»") {
                    AlertDialog.Builder(this)
                        .setTitle("Revocar «${device.name}»")
                        .setMessage(
                            "Ese ordenador dejará de recibir mensajes de tu cuenta y de poder " +
                                "enviar como tú. Tus contactos recibirán tu tarjeta actualizada. " +
                                "Lo que ya tenga sincronizado no se puede borrar a distancia: " +
                                "si lo has perdido, borra también su disco o cambia tus claves."
                        )
                        .setPositiveButton("Revocar") { _, _ ->
                            try {
                                messenger.revokeDevice(device.deviceKey)
                                toast("«${device.name}» revocado.")
                                recreate()
                            } catch (e: Exception) {
                                toast("No se pudo revocar: ${e.message}")
                            }
                        }
                        .setNegativeButton("Cancelar", null)
                        .showSecure()
                })
            }
            root.addView(button("Renovar certificados de dispositivos") {
                try {
                    val n = messenger.renewDeviceCertificates(force = true)
                    toast(if (n > 0) "Certificados renovados: $n." else "Nada que renovar.")
                    recreate()
                } catch (e: Exception) {
                    toast("No se pudo renovar: ${e.message}")
                }
            })
        }
        root.addView(button("Vincular un ordenador (escanear su QR)") {
            pairingScanPending = true
            IntentIntegrator(this)
                .setDesiredBarcodeFormats(IntentIntegrator.QR_CODE)
                .setBeepEnabled(false)
                .setOrientationLocked(false)
                .initiateScan()
        })
        root.addView(button("Vincular un ordenador (pegar su solicitud)") {
            val field = input("Pega la solicitud del ordenador (nexuslink1:…)", "", 4)
            ask("Vincular ordenador", field, "Revisar") {
                confirmPairing(field.text.toString())
            }
        })
        root.addView(label(
            "El ordenador vinculado tendrá su propia clave: tu clave principal nunca sale de este móvil. " +
                "Recibe los mensajes de tu cuenta y puedes revocarlo aquí cuando quieras."
        ))
        // Fase 7F: copia distribuida. Textos en español normal; el
        // consentimiento de guardar partes de otros nace apagado.
        root.addView(label("Copia distribuida", 18f))
        val ajustesCopias = messenger.ajustesCopias()
        val estadoCopias = messenger.estadoCopias()
        root.addView(label(estadoCopias.texto()))
        // Fase 7G: salud de la red calculada en este móvil, sin telemetría.
        root.addView(label("Salud de la red de copias", 18f))
        root.addView(label(estadoCopias.textoSalud(System.currentTimeMillis())))
        root.addView(label(
            "Estos datos se calculan en tu móvil con la tabla que ya tienes. " +
                "No se envían a ningún servidor."
        ))
        root.addView(button(
            if (ajustesCopias.guardarPartes) {
                "Guardar partes de copias de otros: ACTIVADO (tocar para desactivar y borrar)"
            } else {
                "Guardar partes de copias de otros: DESACTIVADO (tocar para activar)"
            }
        ) { toggleGuardarPartes() })
        root.addView(button(
            "Espacio para partes de otros: ${ajustesCopias.cuotaBytes / (1024 * 1024)} MiB (tocar para cambiar)"
        ) { chooseCuotaCopias() })
        root.addView(button(
            if (ajustesCopias.soloWifiOCargando) {
                "Transferencias de copias: solo Wi-Fi o cargando (tocar para permitir datos móviles)"
            } else {
                "Transferencias de copias: también con datos móviles (tocar para limitar a Wi-Fi o cargando)"
            }
        ) {
            val a = messenger.ajustesCopias()
            Thread {
                messenger.configurarCopias(a.guardarPartes, a.cuotaBytes, !a.soloWifiOCargando)
                runOnUiThread { recreate() }
            }.start()
        })
        if (estadoCopias.partesGuardadas > 0) {
            root.addView(button("Dejar de guardar y borrar todo lo de otros") {
                AlertDialog.Builder(this)
                    .setTitle("Borrar partes de otros")
                    .setMessage(
                        "Se avisará a la red de que dejas esas partes para que se reparen " +
                            "en otros móviles, y se borrarán de este. ¿Seguro?"
                    )
                    .setPositiveButton("Borrar todo") { _, _ ->
                        Thread {
                            val borradas = messenger.borrarPartesGuardadas()
                            runOnUiThread {
                                toast("Borradas $borradas partes de otros")
                                recreate()
                            }
                        }.start()
                    }
                    .setNegativeButton("Cancelar", null)
                    .showSecure()
            })
        }
        if (messenger.tieneCopiaDistribuidaPendiente()) {
            root.addView(button("Completar la colocación de mi copia distribuida") {
                completarCopia()
            })
        }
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

    /** Fase D2: enseña nombre y huella del ordenador y solo vincula si el usuario confirma. */
    private fun confirmPairing(text: String) {
        val request = try {
            PairingRequest.fromAnyText(text, System.currentTimeMillis())
        } catch (e: Exception) {
            toast("Solicitud no válida o caducada: ${e.message}")
            return
        }
        AlertDialog.Builder(this)
            .setTitle("Vincular «${request.name}»")
            .setMessage(
                "Plataforma: ${request.platform.ifBlank { "sin decir" }}\n\n" +
                    "Huella del ordenador (compárala con la que enseña su pantalla):\n" +
                    "${request.fingerprint}\n\n" +
                    "Si confirmas, este ordenador quedará vinculado a tu cuenta. " +
                    "Tu clave principal no sale de este móvil."
            )
            .setPositiveButton("Vincular") { _, _ ->
                try {
                    val response = messenger.approvePairing(request)
                    showPairingResponse(request.name, response)
                } catch (e: Exception) {
                    toast("No se pudo vincular: ${e.message}")
                }
            }
            .setNegativeButton("Cancelar", null)
            .showSecure()
    }

    private fun showPairingResponse(name: String, response: String) {
        val box = column()
        val side = resources.displayMetrics.widthPixels - 48 * resources.displayMetrics.density.toInt()
        try {
            val image = ImageView(this).apply {
                setImageBitmap(QrImage.render(PairingResponse.toQrText(response), side))
                setBackgroundColor(Color.WHITE)
                adjustViewBounds = true
                setPadding(8, 8, 8, 8)
            }
            box.addView(image)
        } catch (_: Exception) {
            // Si el QR no cabe, queda el texto para copiar o compartir.
        }
        box.addView(label(
            "«$name» vinculado. Escanea este QR con el ordenador o pásale el texto de respuesta. " +
                "Solo ese ordenador puede abrirla."
        ))
        box.addView(label(response, 11f))
        AlertDialog.Builder(this).setTitle("Ordenador vinculado")
            .setView(ScrollView(this).apply { addView(box) })
            .setPositiveButton("Hecho") { _, _ -> recreate() }
            .setNeutralButton("Compartir") { _, _ -> share(response) }
            .setNegativeButton("Copiar") { _, _ -> copyToClipboard("vinculación", response) }
            .showSecure()
    }

    override fun onActivityResult(requestCode: Int, resultCode: Int, data: android.content.Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        if (pairingScanPending) {
            pairingScanPending = false
            val text = IntentIntegrator.parseActivityResult(requestCode, resultCode, data)?.contents
            if (text != null) confirmPairing(text)
            return
        }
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

    /** Fase 7F: encender guardar partes de otros pide consentimiento claro. */
    private fun toggleGuardarPartes() {
        val a = messenger.ajustesCopias()
        if (a.guardarPartes) {
            AlertDialog.Builder(this)
                .setTitle("Dejar de guardar partes de otros")
                .setMessage(
                    "Se avisará a la red de que dejas las partes que guardas para que " +
                        "se reparen en otros móviles, y se borrarán de este."
                )
                .setPositiveButton("Desactivar y borrar") { _, _ ->
                    Thread {
                        messenger.configurarCopias(false, a.cuotaBytes, a.soloWifiOCargando)
                        runOnUiThread { toast("Ya no guardas partes de otros"); recreate() }
                    }.start()
                }
                .setNegativeButton("Cancelar", null)
                .showSecure()
            return
        }
        AlertDialog.Builder(this)
            .setTitle("Guardar partes de copias de otros")
            .setMessage(
                "Tu móvil guardará trozos cifrados de copias de seguridad de otra gente. " +
                    "Nadie puede leerlos ni saber de quién son, ni tú. " +
                    "Ocuparán hasta ${a.cuotaBytes / (1024 * 1024)} MiB y consumirán algo " +
                    "de batería y datos al recibirlos y al responder retos. " +
                    "Puedes desactivarlo cuando quieras y se borrará todo."
            )
            .setPositiveButton("Acepto, guardar") { _, _ ->
                Thread {
                    messenger.configurarCopias(true, a.cuotaBytes, a.soloWifiOCargando)
                    runOnUiThread { toast("Guardando partes de otros"); recreate() }
                }.start()
            }
            .setNegativeButton("Ahora no", null)
            .showSecure()
    }

    private fun chooseCuotaCopias() {
        val opcionesMiB = longArrayOf(32, 64, 128, 256, 512, 1024)
        val nombres = opcionesMiB.map { "$it MiB" }.toTypedArray()
        AlertDialog.Builder(this).setTitle("Espacio para partes de otros")
            .setItems(nombres) { _, i ->
                val a = messenger.ajustesCopias()
                Thread {
                    messenger.configurarCopias(
                        a.guardarPartes, opcionesMiB[i] * 1024 * 1024, a.soloWifiOCargando
                    )
                    runOnUiThread { recreate() }
                }.start()
            }
            .setNegativeButton("Cancelar", null).showSecure()
    }

    private fun completarCopia() {
        val box = column()
        val phrase = passwordInput("Frase de recuperación")
        val password = passwordInput("Contraseña")
        box.addView(phrase); box.addView(passwordToggle(phrase))
        box.addView(password); box.addView(passwordToggle(password))
        ask("Completar colocación de mi copia", box, "Completar") {
            toast("Buscando guardianes…")
            Thread {
                try {
                    val estado = messenger.completarCopiaDistribuida(
                        phrase.text.toString(), password.text.toString()
                    )
                    runOnUiThread {
                        toast(
                            "Copia distribuida: ${estado.colocadas} de ${estado.objetivo} " +
                                "colocaciones (${estado.estado.name.lowercase()})"
                        )
                        recreate()
                    }
                } catch (e: Exception) {
                    runOnUiThread { toast("No se pudo completar: ${e.message}") }
                }
            }.start()
        }
    }

    private fun backup() {
        // Primera copia distribuida: ofrecer guardar partes de otros una vez.
        val a = messenger.ajustesCopias()
        if (!a.ofrecido && !a.guardarPartes) {
            AlertDialog.Builder(this)
                .setTitle("Guardar partes de copias de otros")
                .setMessage(
                    "Tu copia también se repartirá entre móviles de voluntarios. " +
                        "¿Quieres guardar tú también trozos cifrados de copias de otra gente? " +
                        "Nadie puede leerlos ni saber de quién son. Ocuparían hasta " +
                        "${a.cuotaBytes / (1024 * 1024)} MiB. Puedes cambiarlo en Ajustes."
                )
                .setPositiveButton("Sí, guardar también") { _, _ ->
                    Thread {
                        messenger.configurarCopias(true, a.cuotaBytes, a.soloWifiOCargando)
                        runOnUiThread { pedirPasswordCopia() }
                    }.start()
                }
                .setNegativeButton("Ahora no") { _, _ ->
                    messenger.marcarOfertaCopias()
                    pedirPasswordCopia()
                }
                .showSecure()
            return
        }
        pedirPasswordCopia()
    }

    private fun pedirPasswordCopia() {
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
                        val textoDistribuida = when (result.estadoDistribuida.name) {
                            "COMPLETA" -> "Copia distribuida completa: ${result.colocadasDistribuidas} de ${result.objetivoDistribuido} colocaciones."
                            "PARCIAL" -> "Copia distribuida reconstruible, faltan réplicas: ${result.colocadasDistribuidas} de ${result.objetivoDistribuido} colocaciones."
                            else -> "Copia distribuida pendiente de colocación: ${result.colocadasDistribuidas} de ${result.objetivoDistribuido} colocaciones. Todavía no la des por creada; se completará cuando haya voluntarios y Wi-Fi o carga."
                        }
                        phraseBox.addView(label("Guárdala fuera del móvil: sin ella y sin la contraseña no hay recuperación. Fragmentos en relés: ${result.stored} de ${result.fragments} (hacen falta 3). $textoDistribuida"))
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
                    val fuente = messenger.restoreBackup(phrase.text.toString(), password.text.toString(), lines(relays.text.toString()))
                    runOnUiThread {
                        toast(
                            if (fuente.name == "DISTRIBUIDA") {
                                "Copia restaurada desde la red distribuida"
                            } else {
                                "Copia restaurada desde los relés"
                            }
                        )
                        finish()
                    }
                } catch (e: Exception) { runOnUiThread { toast("No se pudo restaurar: ${e.message}") } }
            }.start()
        }
    }
}
