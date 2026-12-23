package org.nexus.desktop

import java.io.File
import java.nio.file.Files
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Fase D2 en escritorio: un ordenador pide vincularse, el primario (aqui
 * otro motor con el mismo protocolo k Android) lo aprueba i el ordenador
 * queda vinculado a esa cuenta, tambien tras reabrir su vault.
 */
class DesktopPhaseD2Test {

    private fun tempDir(): File = Files.createTempDirectory("nexus-desktop-d2-test").toFile()

    @Test
    fun desktopLinksToPrimaryAccountAndPersists() {
        val phone = DesktopEngine.open(tempDir(), "phone-password".toCharArray())
        val desktopDir = tempDir()
        val desktop = DesktopEngine.open(desktopDir, "desktop-password".toCharArray())
        for ((engine, alias) in listOf(phone to "Yo", desktop to "Ordenador")) {
            val s = engine.messenger.settings()
            engine.messenger.updateSettings(alias, 0, listOf("127.0.0.1:9000"), s.extraAddresses)
        }
        assertFalse(desktop.messenger.isLinkedDevice)

        val request = desktop.messenger.pairingRequest("PC de casa", "Linux")
        // La solicitud viaja como texto/QR i se parsea en el primario.
        val parsed = org.nexus.p2p.messaging.PairingRequest.fromAnyText(
            request.toQrText(), System.currentTimeMillis()
        )
        val response = phone.messenger.approvePairing(parsed)
        assertEquals(listOf("PC de casa"), phone.messenger.linkedDevices().map { it.name })

        val account = desktop.messenger.acceptPairing(response)
        assertTrue(desktop.messenger.isLinkedDevice)
        assertEquals(phone.messenger.accountId, desktop.messenger.accountId)
        assertEquals(2, account.devices.size)

        val reopened = DesktopEngine.open(desktopDir, "desktop-password".toCharArray())
        assertTrue(reopened.messenger.isLinkedDevice)
        assertEquals(phone.messenger.accountId, reopened.messenger.accountId)
    }
}
