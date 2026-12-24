package org.nexus.desktop

import java.nio.file.Files
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test

/**
 * Fase D5b en escritorio: QR PNG k se escribe i se vuelve a leer,
 * notificacion generica sin contenido por defecto i autobloqueo por
 * inactividad. Todo sin ventana, k la CI no tiene pantalla.
 */
class DesktopPhaseD5bTest {

    @Test
    fun qrPngRoundTripsThroughAFile() {
        val dir = Files.createTempDirectory("nexus-desktop-d5b-test").toFile()
        val file = dir.resolve("solicitud.png")
        val text = "NEXUSLINK1:ABC123-DEF456"
        QrPng.writePng(text, file)
        assertTrue(file.isFile && file.length() > 0)
        assertEquals(text, QrPng.readText(file))
        // Una imagen sin QR no inventa texto.
        val blank = dir.resolve("blanco.png")
        javax.imageio.ImageIO.write(
            java.awt.image.BufferedImage(200, 200, java.awt.image.BufferedImage.TYPE_INT_RGB),
            "png", blank
        )
        assertNull(QrPng.readText(blank))
        assertNull(QrPng.readText(dir.resolve("no-existe.png")))
    }

    @Test
    fun qrTooBigFailsWithAClearMessage() {
        try {
            QrPng.render("NEXUS3:" + "A".repeat(6000))
            fail("Un texto enorme no cabe en un QR y tiene que decirlo.")
        } catch (e: IllegalArgumentException) {
            assertTrue(e.message!!.contains("no cabe"))
        }
    }

    @Test
    fun notificationIsGenericUnlessTheUserOptsIn() {
        val generic = DesktopNotifications.noticeFor("Bob", "secreto de prueba", showDetails = false)
        assertFalse(generic.title.contains("Bob"))
        assertFalse(generic.body.contains("secreto"))
        val detailed = DesktopNotifications.noticeFor("Bob", "hola", showDetails = true)
        assertTrue(detailed.title.contains("Bob"))
        assertEquals("hola", detailed.body)
        // Sin bandeja (CI headless) enseñar el aviso no revienta.
        assertFalse(DesktopNotifications.show(generic) && java.awt.GraphicsEnvironment.isHeadless())
    }

    @Test
    fun autoLockCountsFromLastActivity() {
        val lock = DesktopAutoLock(timeoutMillis = 5 * 60_000L, nowMillis = 1_000L)
        assertFalse(lock.shouldLock(1_000L + 4 * 60_000L))
        assertTrue(lock.shouldLock(1_000L + 5 * 60_000L))
        lock.touch(1_000L + 5 * 60_000L)
        assertFalse(lock.shouldLock(1_000L + 9 * 60_000L))
        assertEquals(60_000L, lock.millisUntilLock(1_000L + 9 * 60_000L))
        // Apagado del todo: nunca blokea solo.
        lock.timeoutMillis = 0
        assertFalse(lock.shouldLock(Long.MAX_VALUE / 2))
        assertNull(lock.millisUntilLock(0L))
    }
}
