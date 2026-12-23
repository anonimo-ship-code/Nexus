package org.nexus.p2p.messaging

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import org.nexus.p2p.security.CryptoFailure
import org.nexus.p2p.storage.Vault

/**
 * Fase D2: vincular un ordenador desde el primario con certificado,
 * tarjeta v3 con dispositivos, v2 leida como un solo dispositivo i
 * rechazo de solicitudes/respuestas k no cuadran.
 */
class DevicesPhaseD2Test {
    private var now = 1_800_000_000_000L
    private val clock: () -> Long = { now }
    private val key = ByteArray(64) { it.toByte() }

    private fun messenger(alias: String, vault: Vault = Vault(null, key)): Messenger {
        val m = Messenger(vault, { listOf("127.0.0.1") }, clock)
        m.updateSettings(alias, 0, listOf("relay.example:9000"), emptyList())
        return m
    }

    @Test
    fun pairingLinksDesktopAndShowsInRegistryAndAccountCard() {
        val phoneVault = Vault(null, key)
        val phone = messenger("Yo", phoneVault)
        val desktopVault = Vault(null, key)
        val desktop = messenger("Ordenador", desktopVault)

        val request = desktop.pairingRequest("PC de casa", "Windows")
        assertEquals(request.fingerprint, desktop.myFingerprint)
        val response = phone.approvePairing(request)

        // El registro del primario lo enseña (Ajustes > Dispositivos).
        assertEquals(listOf("PC de casa"), phone.linkedDevices().map { it.name })
        assertFalse(phone.isLinkedDevice)
        assertNull(phone.myDeviceCertificate())

        val account = desktop.acceptPairing(response)
        assertTrue(desktop.isLinkedDevice)
        assertEquals(phone.accountId, desktop.accountId)
        assertEquals(phone.myId, account.contactId)
        assertEquals(2, account.devices.size)
        assertNotNull(desktop.myDeviceCertificate())

        // La tarjeta v3 del primario lista movil + ordenador i se verifica.
        val card = AccountCard.fromAnyText(phone.myAccountCard().toText(), now)
        assertEquals(2, card.devices.size)
        assertEquals(phone.myId, card.contactId)
        assertTrue(card.devices.any { it.name == "PC de casa" && !it.isPrimary })
        assertTrue(card.devices.any { it.isPrimary })

        // El estado sobrevive a recargar el vault en los dos lados.
        val phoneReloaded = messenger("Yo", phoneVault)
        assertEquals(listOf("PC de casa"), phoneReloaded.linkedDevices().map { it.name })
        val desktopReloaded = messenger("Ordenador", desktopVault)
        assertTrue(desktopReloaded.isLinkedDevice)
        assertEquals(phone.accountId, desktopReloaded.accountId)
    }

    @Test
    fun linkedDeviceCannotPairOthersOrSignAccountCards() {
        val phone = messenger("Yo")
        val desktop = messenger("Ordenador")
        desktop.acceptPairing(phone.approvePairing(desktop.pairingRequest("PC", "Linux")))
        try {
            desktop.myAccountCard(); fail("un vinculado no firma tarjetas de cuenta")
        } catch (expected: IllegalArgumentException) {
        }
        try {
            desktop.pairingRequest("Otro", "Linux"); fail("ya esta vinculado")
        } catch (expected: IllegalArgumentException) {
        }
        val other = messenger("Otro")
        try {
            desktop.approvePairing(other.pairingRequest("PC2", "Linux"))
            fail("solo el primario vincula")
        } catch (expected: IllegalArgumentException) {
        }
    }

    @Test
    fun expiredRequestAndWrongResponseAreRejected() {
        val phone = messenger("Yo")
        val desktop = messenger("Ordenador")
        val request = desktop.pairingRequest("PC", "Linux")
        now += PairingRequest.LIFETIME_MILLIS + 1
        try {
            PairingRequest.fromAnyText(request.toText(), now)
            fail("solicitud caducada")
        } catch (expected: CryptoFailure) {
        }
        try {
            phone.approvePairing(request); fail("solicitud caducada")
        } catch (expected: IllegalArgumentException) {
        }
        now -= PairingRequest.LIFETIME_MILLIS + 1

        // Una respuesta sellada para otro ordenador no abre en este.
        val stranger = messenger("Extraño")
        val responseForStranger = phone.approvePairing(stranger.pairingRequest("PC ajeno", "Linux"))
        desktop.pairingRequest("PC", "Linux")
        try {
            desktop.acceptPairing(responseForStranger)
            fail("respuesta para otro dispositivo")
        } catch (expected: Exception) {
        }
        assertFalse(desktop.isLinkedDevice)
    }

    @Test
    fun accountCardImportsAsContactAndV2StillReadsAsSingleDevice() {
        val phone = messenger("Yo")
        val desktop = messenger("Ordenador")
        desktop.acceptPairing(phone.approvePairing(desktop.pairingRequest("PC", "macOS")))

        val contactVault = Vault(null, key)
        val contact = messenger("Contacto", contactVault)
        val added = contact.addContact(phone.myAccountCard().toText())
        assertEquals(phone.myId, added.id)
        assertEquals(2, added.accountCard?.devices?.size)
        // La vista del primario es la k usa el motor asta D3.
        assertEquals(phone.myCard().bundle.bundleId.toList(), added.card.bundle.bundleId.toList())

        // Una v2 se lee como cuenta de un solo dispositivo.
        val single = AccountCard.fromContactCard(phone.myCard())
        assertEquals(1, single.devices.size)
        assertTrue(single.primary.isPrimary)
        assertNull(single.primary.certificate)

        // El contacto v3 sobrevive a recargar el vault con sus dispositivos.
        val reloaded = messenger("Contacto", contactVault)
        assertEquals(2, reloaded.contact(phone.myId)?.accountCard?.devices?.size)

        // I la v2 sigue importandose como siempre en un cliente nuebo.
        val legacyContact = messenger("Otro contacto")
        assertEquals(phone.myId, legacyContact.addContact(phone.myCard().toText()).id)
    }

    @Test
    fun tamperedAccountCardAndCertificateAreRejected() {
        val phone = messenger("Yo")
        val desktop = messenger("Ordenador")
        desktop.acceptPairing(phone.approvePairing(desktop.pairingRequest("PC", "Linux")))
        val bytes = phone.myAccountCard().toBytes()
        bytes[bytes.size - 1] = (bytes[bytes.size - 1].toInt() xor 1).toByte()
        try {
            AccountCard.fromBytes(bytes, now)
            fail("firma manipulada")
        } catch (expected: CryptoFailure) {
        }
    }
}
