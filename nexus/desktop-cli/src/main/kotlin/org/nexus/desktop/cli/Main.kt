package org.nexus.desktop.cli

import java.io.File
import org.nexus.desktop.DesktopEngine
import org.nexus.desktop.QrPng
import org.nexus.p2p.messaging.ChatMessage
import org.nexus.p2p.messaging.MessageStatus
import org.nexus.p2p.messaging.PairingRequest
import org.nexus.p2p.relay.RelayServer

/**
 * Nexus desktop CLI (fase D1). Mismo protocolo y formato de vault k Android;
 * una identidad de desktop es su propia identidad (no clona la del movil).
 *
 * Contraseña: la env var NEXUS_PASSWORD, y si no un prompt interactibo. Nunca la
 * pases como argumento command-line (se filtraria al shell history/ps).
 */
fun main(args: Array<String>) {
    val opts = Options.parse(args)
    if (opts.command == null || opts.command == "help") {
        printUsage()
        return
    }
    try {
        when (opts.command) {
            "relay" -> relay(opts)
            else -> withEngine(opts) { engine -> run(engine, opts) }
        }
    } catch (e: Exception) {
        System.err.println("Error: ${e.message ?: e.javaClass.simpleName}")
        kotlin.system.exitProcess(1)
    }
}

private fun run(engine: DesktopEngine, opts: Options) {
    val m = engine.messenger
    when (opts.command) {
        "init" -> {
            val alias = opts.flag("alias")
            val relays = opts.flag("relays")?.split(",")?.map(String::trim)?.filter(String::isNotEmpty)
            val s = m.settings()
            m.updateSettings(alias ?: s.alias, s.listenPort, relays ?: s.relays, s.extraAddresses)
            println("Identidad lista en ${engine.dataDir}")
            println("Alias: ${m.settings().alias}")
            println("Huella: ${m.myFingerprint}")
            println("Relés: ${m.settings().relays.joinToString().ifEmpty { "(ninguno: añade --relays host:puerto)" }}")
        }
        "card" -> {
            val qrText = if (opts.has("account")) m.myAccountCard().toQrText() else m.myCard().toQrText()
            val png = opts.flag("qr-png")
            if (png != null) {
                // Fase D5b: la tarjeta como QR PNG para enseñarla o imprimirla.
                QrPng.writePng(qrText, File(png))
                println("QR de tu tarjeta guardado en $png")
            } else println(
                when {
                    opts.has("account") -> m.myAccountCard().toText()
                    opts.has("qr") -> qrText
                    else -> m.myCard().toText()
                }
            )
        }
        "link-request" -> {
            val name = opts.flag("name") ?: "Ordenador"
            val platform = System.getProperty("os.name") ?: "Escritorio"
            val request = m.pairingRequest(name, platform)
            println("Huella de este ordenador: ${request.fingerprint}")
            val png = opts.flag("qr-png")
            if (png != null) {
                // Fase D5b: solicitud como QR PNG, para escanearla con el
                // movil sin copiar texto. Si no cabe, QrPng lo dice i el
                // texto de abajo sigue valiendo igual.
                QrPng.writePng(request.toQrText(), File(png))
                println("QR de la solicitud guardado en $png. Escanéalo con tu móvil en 10 minutos.")
            }
            println("Enseña este QR/texto a tu móvil (Ajustes > Dispositivos > Vincular) en 10 minutos:")
            println(if (opts.has("qr")) request.toQrText() else request.toText())
        }
        "link-accept" -> {
            val text = opts.positional.getOrNull(0)
                ?: opts.flag("file")?.let { File(it).readText() }
                ?: opts.flag("qr-image")?.let {
                    QrPng.readText(File(it)) ?: error("No se ve ningún QR legible en $it.")
                }
                ?: error("Uso: nexus link-accept <respuesta> | --file respuesta.txt | --qr-image respuesta.png")
            val account = m.acceptPairing(text.trim())
            println("Ordenador vinculado a la cuenta de ${account.alias} (${account.contactId}).")
            println("Dispositivos de la cuenta: ${account.devices.joinToString { it.name }}")
        }
        "approve-pairing" -> {
            // El primario aprueba la solicitud de otro aparato (D2): la
            // confirmacion es teclear este comando viendo nombre i huella,
            // igual k en el movil se confirma en pantalla antes de vincular.
            val raw = opts.positional.getOrNull(0)
                ?: opts.flag("file")?.let { File(it).readText() }
                ?: error("Uso: nexus approve-pairing <solicitud> | --file solicitud.txt [--out respuesta.txt]")
            // la solicitud puede venir pegada con texto alrededor (la CLI
            // Lite i la de escritorio la imprimen con una frase delante),
            // asi k se busca la linea k empieza por el prefijo i ya
            val line = raw.lineSequence().map(String::trim)
                .firstOrNull { it.startsWith("nexuslink1:") || it.startsWith("NEXUSLINK1:") }
                ?: raw.trim()
            val request = PairingRequest.fromAnyText(line, System.currentTimeMillis())
            println("Vinculando «${request.name}» (${request.platform})")
            println("Huella del aparato: ${request.fingerprint}")
            engine.start()
            val response = try {
                val sealed = m.approvePairing(request)
                // la foto inicial (D4) i la tarjeta v3 nueba salen por el
                // outbox: se le da un rato al worker para depositarlas en
                // el rele antes de cerrar, k si no el vinculado acepta la
                // respuesta pero la foto se keda en cola asta el proximo
                // arranque del primario
                repeat(8) { m.flush(); Thread.sleep(1000) }
                sealed
            } finally {
                engine.stop()
            }
            val out = opts.flag("out")
            if (out != null) {
                File(out).writeText(response + "\n")
                println("Respuesta sellada guardada en $out. Pégala en el aparato en 10 minutos.")
            } else {
                println("Pega esta respuesta en el aparato en 10 minutos:")
                println(response)
            }
        }
        "revoke-device" -> {
            // Revocar desde el primario (D5a): sube la epoca, reparte la
            // tarjeta nueba i avisa al revocado para k se desvincula solo.
            val target = opts.positional.joinToString(" ").ifEmpty {
                error("Uso: nexus revoke-device <nombre|clave-hex>")
            }
            val device = m.linkedDevices().firstOrNull {
                it.name == target ||
                    it.deviceKey.joinToString("") { b -> "%02x".format(b) }.startsWith(target.lowercase())
            } ?: error("No hay ningún dispositivo vinculado que se llame «$target» (mira «nexus devices»).")
            engine.start()
            try {
                m.revokeDevice(device.deviceKey)
                repeat(8) { m.flush(); Thread.sleep(1000) }
            } finally {
                engine.stop()
            }
            println("Dispositivo «${device.name}» revocado (época de revocación ${m.revocationEpoch()}).")
            println("Corta el futuro: lo ya sincronizado en ese aparato no se borra desde aquí.")
        }
        "devices" -> {
            val cert = m.myDeviceCertificate()
            if (cert != null) {
                println("Este ordenador está vinculado como «${cert.name}» a la cuenta ${m.accountId}.")
                println("Certificado hasta: ${java.util.Date(cert.expiresAtMillis)} (época de revocación ${cert.revocationEpoch})")
                println("Revocar se hace desde el móvil principal, en Ajustes > Dispositivos.")
            } else {
                val linked = m.linkedDevices()
                println("Este aparato es el principal de la cuenta ${m.accountId}.")
                if (linked.isEmpty()) println("(sin ordenadores vinculados)")
                linked.forEach { println("- ${it.name} (certificado hasta ${it.certificate?.expiresAtMillis?.let { ms -> java.util.Date(ms) }})") }
            }
        }
        "add-contact" -> {
            val text = opts.positional.getOrNull(0)
                ?: opts.flag("file")?.let { File(it).readText() }
                ?: opts.flag("qr-image")?.let {
                    QrPng.readText(File(it)) ?: error("No se ve ningún QR legible en $it.")
                }
                ?: error("Uso: nexus add-contact <tarjeta> | --file tarjeta.txt | --qr-image tarjeta.png")
            val contact = m.addContact(text)
            println("Contacto añadido: ${contact.alias} (${contact.id})")
            println("Huella: ${m.contactFingerprint(contact.id)}")
            println("Compara la huella por otro canal antes de confiar.")
        }
        "contacts" -> {
            val contacts = m.contacts()
            if (contacts.isEmpty()) println("(sin contactos)")
            contacts.forEach {
                println("${it.id}  ${it.alias}${if (it.verified) "  [verificado]" else ""}")
            }
        }
        "send" -> {
            val target = opts.positional.getOrNull(0) ?: error("Uso: nexus send <id|alias> <texto>")
            val text = opts.positional.drop(1).joinToString(" ").ifEmpty { error("Falta el texto.") }
            val contact = resolve(m, target)
            engine.start()
            try {
                val msg = m.send(contact.id, text)
                // Dejar k el worker tenga tiempo de depositar por relay/direct TCP.
                val deadline = System.currentTimeMillis() + (opts.flag("wait")?.toLongOrNull()?.times(1000)
                    ?: 15_000L)
                while (System.currentTimeMillis() < deadline) {
                    val current = m.conversation(contact.id).firstOrNull { it.id == msg.id }
                    if (current != null && current.status != MessageStatus.QUEUED) break
                    Thread.sleep(250)
                }
                val status = m.conversation(contact.id).firstOrNull { it.id == msg.id }?.status
                println("Mensaje ${msg.id}: $status")
                if (status == MessageStatus.QUEUED) {
                    println("Queda en la cola cifrada; saldrá en el próximo poll/send con red.")
                }
            } finally {
                engine.stop()
            }
        }
        "poll" -> {
            val seconds = opts.flag("seconds")?.toLongOrNull() ?: 30L
            val before = snapshot(m)
            engine.start()
            try {
                Thread.sleep(seconds * 1000)
            } finally {
                engine.stop()
            }
            val fresh = m.contacts().flatMap { c ->
                m.conversation(c.id)
                    .filter { !it.outgoing && it.id !in (before[c.id] ?: emptySet()) }
                    .map { c.alias to it }
            }
            if (fresh.isEmpty()) println("(sin mensajes nuevos)")
            fresh.sortedBy { it.second.timestamp }.forEach { (alias, msg) ->
                println("[$alias] ${msg.text}")
            }
        }
        "history" -> {
            val target = opts.positional.getOrNull(0) ?: error("Uso: nexus history <id|alias>")
            val contact = resolve(m, target)
            m.conversation(contact.id).forEach { printMessage(contact.alias, it) }
            m.markRead(contact.id)
        }
        else -> {
            printUsage()
            error("Comando desconocido: ${opts.command}")
        }
    }
}

private fun relay(opts: Options) {
    val port = opts.flag("port")?.toIntOrNull() ?: 9000
    val dir = File(opts.flag("dir") ?: "nexus-relay-data")
    val server = RelayServer(port, dir)
    server.start()
    println("Relé Nexus escuchando en el puerto $port (datos en $dir). Ctrl+C para parar.")
    Runtime.getRuntime().addShutdownHook(Thread { server.stop() })
    Object().apply { synchronized(this) { wait() } }
}

private fun snapshot(m: org.nexus.p2p.messaging.Messenger): Map<String, Set<String>> =
    m.contacts().associate { c -> c.id to m.conversation(c.id).map { it.id }.toSet() }

private fun resolve(m: org.nexus.p2p.messaging.Messenger, target: String) =
    m.contacts().firstOrNull { it.id == target || it.id.startsWith(target) || it.alias == target }
        ?: error("Contacto no encontrado: $target (mira «nexus contacts»)")

private fun printMessage(alias: String, msg: ChatMessage) {
    val who = if (msg.outgoing) "yo" else alias
    println("[$who] ${msg.text}  (${msg.status})")
}

private fun withEngine(opts: Options, block: (DesktopEngine) -> Unit) {
    val dataDir = opts.flag("data")?.let(::File) ?: DesktopEngine.defaultDataDir()
    val isNew = !DesktopEngine.exists(dataDir)
    if (isNew && opts.command != "init") {
        error("No hay identidad en $dataDir. Crea una con: nexus init --alias TuNombre --relays host:puerto")
    }
    val password = readPassword(if (isNew) "Contraseña nueva para el vault: " else "Contraseña: ")
    if (isNew) {
        val again = readPassword("Repite la contraseña: ")
        if (!password.contentEquals(again)) error("Las contraseñas no coinciden.")
        again.fill(' ')
    }
    try {
        block(DesktopEngine.open(dataDir, password, publishLocalAddresses = opts.has("publish-local")))
    } finally {
        password.fill(' ')
    }
}

private fun readPassword(prompt: String): CharArray {
    System.getenv("NEXUS_PASSWORD")?.takeIf { it.isNotEmpty() }?.let { return it.toCharArray() }
    val console = System.console()
    if (console != null) return console.readPassword(prompt) ?: error("Sin contraseña.")
    System.err.print(prompt)
    return readlnOrNull()?.toCharArray() ?: error("Sin contraseña.")
}

private class Options(
    val command: String?,
    val positional: List<String>,
    private val flags: Map<String, String?>
) {
    fun flag(name: String): String? = flags[name]
    fun has(name: String): Boolean = flags.containsKey(name)

    companion object {
        fun parse(args: Array<String>): Options {
            var command: String? = null
            val positional = mutableListOf<String>()
            val flags = mutableMapOf<String, String?>()
            var i = 0
            while (i < args.size) {
                val a = args[i]
                when {
                    a.startsWith("--") -> {
                        val name = a.removePrefix("--")
                        val next = args.getOrNull(i + 1)
                        if (next != null && !next.startsWith("--") && name in VALUE_FLAGS) {
                            flags[name] = next; i++
                        } else flags[name] = null
                    }
                    command == null -> command = a
                    else -> positional += a
                }
                i++
            }
            return Options(command, positional, flags)
        }

        private val VALUE_FLAGS = setOf("data", "alias", "relays", "file", "seconds", "wait", "port", "dir", "name", "qr-png", "qr-image", "out")
    }
}

private fun printUsage() {
    println(
        """
        Nexus Desktop CLI (D5b) — compatible con Nexus Android (tarjetas v2/v3, sealed sender)

        Uso: nexus [--data carpeta] <comando> [opciones]
          init --alias Nombre --relays host:puerto[,host2:puerto]   crear/abrir identidad
          card [--qr] [--account] [--qr-png tarjeta.png]            tu tarjeta v2 (o v3 con --account)
          link-request [--name Nombre] [--qr] [--qr-png sol.png]    pedir vincularse a tu móvil
          link-accept <respuesta> | --file f | --qr-image resp.png  aceptar la respuesta del móvil
          approve-pairing --file sol.txt [--out respuesta.txt]      aprobar la vinculación de otro aparato (primario)
          revoke-device <nombre|clave-hex>                          revocar un aparato vinculado (primario)
          devices                                                   estado de vinculación
          add-contact <tarjeta> | --file f | --qr-image tarjeta.png añadir contacto
          contacts                                                  listar contactos
          send <id|alias> <texto> [--wait segundos]                 enviar (relé/TCP)
          poll [--seconds 30]                                       recibir mensajes nuevos
          history <id|alias>                                        historial local
          relay [--port 9000] [--dir carpeta]                       ejecutar un relé

        Contraseña: variable NEXUS_PASSWORD o prompt interactivo (nunca como argumento).
        Datos: ~/.nexus-desktop (o --data). --publish-local publica tu IP LAN en la
        tarjeta (desactivado por defecto, como en Android).
        """.trimIndent()
    )
}
