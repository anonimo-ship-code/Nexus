package org.nexus.desktop

import java.awt.GraphicsEnvironment
import java.awt.SystemTray
import java.awt.TrayIcon
import java.awt.image.BufferedImage

/**
 * Notificaciones nativas de escritorio (fase D5b) sin librerias nuevas:
 * la bandeja del sistema de AWT, k en Windows i Linux enseña el aviso del
 * SO i en macOS tambien funciona mientras la GUI este abierta.
 *
 * Privacidad como en la fase 5A de Android: por defecto el aviso es
 * generico, sin remitente ni texto. Enseñar el contenido en la
 * notificacion es opt-in esplicito del usuario en la GUI, nunca el
 * comportamiento de serie, por k la notificacion se ve con la pantalla
 * blokeada i la leen otros programas del ordenador.
 */
object DesktopNotifications {

    /** Titulo i cuerpo de un aviso, ya decididos segun la privacidad. */
    data class Notice(val title: String, val body: String)

    /**
     * Que se enseña por un mensaje nuevo. Sin [showDetails] no sale ni
     * kien escribe ni lo k dice, igual k en Android. Con el opt-in sale el
     * alias i el texto recortado, k es lo k el usuario a pedido ver.
     */
    fun noticeFor(alias: String?, text: String?, showDetails: Boolean): Notice =
        if (showDetails && !alias.isNullOrBlank()) {
            Notice("Nexus — $alias", (text ?: "").take(140).ifBlank { "Mensaje nuevo" })
        } else {
            Notice("Nexus", "Tienes un mensaje nuevo.")
        }

    @Volatile
    private var trayIcon: TrayIcon? = null

    /**
     * Enseña el aviso si el sistema tiene bandeja. Devuelve false sin
     * montar escandalo cuando no la ay (headless, CI, Linux sin bandeja):
     * la notificacion es un extra, nunca un requisito para recibir.
     */
    fun show(notice: Notice): Boolean {
        if (GraphicsEnvironment.isHeadless()) return false
        return try {
            if (!SystemTray.isSupported()) return false
            val icon = trayIcon ?: createIcon().also { trayIcon = it } ?: return false
            icon.displayMessage(notice.title, notice.body, TrayIcon.MessageType.INFO)
            true
        } catch (_: Exception) {
            false
        }
    }

    /** Quita el icono de la bandeja, por ejemplo al blokea la GUI. */
    fun clear() {
        val icon = trayIcon ?: return
        trayIcon = null
        try {
            if (SystemTray.isSupported()) SystemTray.getSystemTray().remove(icon)
        } catch (_: Exception) {
            // Si el SO ya lo kito, no ay nada k limpiar.
        }
    }

    private fun createIcon(): TrayIcon? {
        // Icono dibujado al vuelo: un cuadrado oscuro con una N clara, sin
        // meter binarios en el repo por un icono de bandeja.
        val image = BufferedImage(32, 32, BufferedImage.TYPE_INT_ARGB)
        val g = image.createGraphics()
        try {
            g.color = java.awt.Color(0x1B, 0x2A, 0x41)
            g.fillRoundRect(0, 0, 32, 32, 8, 8)
            g.color = java.awt.Color.WHITE
            g.font = java.awt.Font(java.awt.Font.SANS_SERIF, java.awt.Font.BOLD, 20)
            g.drawString("N", 9, 23)
        } finally {
            g.dispose()
        }
        val icon = TrayIcon(image, "Nexus")
        icon.isImageAutoSize = true
        SystemTray.getSystemTray().add(icon)
        return icon
    }
}
