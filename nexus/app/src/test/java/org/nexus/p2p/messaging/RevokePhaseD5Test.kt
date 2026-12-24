package org.nexus.p2p.messaging

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.nexus.p2p.storage.Vault

/**
 * Fase D5a: revocacion, rotacion i renovacion de certificados i grupos
 * por dispositivos. Revocar un ordenador corta su fan-out, su
 * sincronizacion i su capacidad de enviar como la cuenta; los contactos
 * se enteran por la tarjeta nueba sin k el revocado pueda impedirlo.
 */
class RevokePhaseD5Test {
    private var now = 1_800_000_000_000L
    private val clock: () -> Long = { now }
    private val key = ByteArray(64) { it.toByte() }

    private fun messenger(alias: String): Messenger {
        val m = Messenger(Vault(null, key), { listOf("127.0.0.1") }, clock)
        m.updateSettings(alias, 0, emptyList(), emptyList()) // solo TCP loopback
        return m
    }

    private var diagnostic: () -> String = { "" }

    private fun waitFor(what: String, timeoutMs: Long = 20000, cond: () -> Boolean) {
        println("[D5] esperando: $what")
        val end = System.currentTimeMillis() + timeoutMs
        while (!cond()) {
            if (System.currentTimeMillis() > end) {
                val foto = diagnostic()
                println("[D5] TIMEOUT en: $what | $foto")
                throw AssertionError("Timed out waiting for $what | $foto")
            }
            Thread.sleep(25)
        }
        println("[D5] ok: $what")
    }

    @Test
    fun groupFanOutAndRevocationCutsDevice() {
        val alicePhone = messenger("Alice")
        val aliceDesktop = messenger("Alice PC")
        val bobPhone = messenger("Bob")
        val bobDesktop = messenger("Bob PC")
        val all = listOf(alicePhone, aliceDesktop, bobPhone, bobDesktop)
        diagnostic = {
            all.mapIndexed { i, m ->
                "aparato$i vinculado=${m.isLinkedDevice} epoca=${m.revocationEpoch()} " +
                    "grupos=${m.groups().map { "${it.name}@${it.epoch}" }} " +
                    "pendientes=${m.pendingGroups().size} " +
                    "chatBob=${m.conversation(bobPhone.accountId).map { it.text }} " +
                    "chatAlice=${m.conversation(alicePhone.accountId).map { it.text }}"
            }.joinToString(" ")
        }
        all.forEach { it.start() }
        try {
            println("[D5] etapa: vincular ordenadores")
            aliceDesktop.acceptPairing(
                alicePhone.approvePairing(aliceDesktop.pairingRequest("PC de Alice", "Linux"))
            )
            bobDesktop.acceptPairing(
                bobPhone.approvePairing(bobDesktop.pairingRequest("PC de Bob", "Linux"))
            )
            alicePhone.addContact(bobPhone.myAccountCard().toText())
            bobPhone.addContact(alicePhone.myAccountCard().toText())
            waitFor("desktops get contacts") {
                aliceDesktop.contact(bobPhone.accountId) != null &&
                    bobDesktop.contact(alicePhone.accountId) != null
            }

            println("[D5] etapa: grupo con fan-out por dispositivo")
            val group = alicePhone.createGroup("Equipo", listOf(bobPhone.accountId))
            waitFor("bob phone sees pending group") {
                bobPhone.pendingGroups().any { it.idHex == group }
            }
            waitFor("bob desktop sees pending group") {
                bobDesktop.pendingGroups().any { it.idHex == group }
            }
            bobPhone.acceptGroup(group)
            bobDesktop.acceptGroup(group)
            waitFor("alice desktop sees group") {
                aliceDesktop.groups().any { it.idHex == group }
            }
            val epochBefore = alicePhone.groups().single { it.idHex == group }.epoch
            alicePhone.sendGroup(group, "hola grupo")
            waitFor("bob phone gets group text") {
                bobPhone.conversation("g:$group").any { it.text == "hola grupo" }
            }
            waitFor("bob desktop gets group text") {
                bobDesktop.conversation("g:$group").any { it.text == "hola grupo" }
            }
            waitFor("alice desktop gets own group copy") {
                aliceDesktop.conversation("g:$group").any { it.outgoing && it.text == "hola grupo" }
            }

            println("[D5] etapa: revocar el ordenador de alice")
            val desktopKey = alicePhone.linkedDevices().single().deviceKey
            val card = alicePhone.revokeDevice(desktopKey)
            assertEquals(1, card.devices.size)
            assertTrue(card.revocationEpoch > 0)
            assertTrue(alicePhone.linkedDevices().isEmpty())
            // La epoch del grupo k administra alice rota al revocar.
            assertTrue(alicePhone.groups().single { it.idHex == group }.epoch > epochBefore)
            // Bob se entera por la tarjeta nueba: su vista de alice ya no
            // incluye el ordenador revocado.
            waitFor("bob learns revocation from new card") {
                val seen = bobPhone.contact(alicePhone.accountId)?.accountCard
                seen != null && seen.revocationEpoch == card.revocationEpoch &&
                    seen.devices.size == 1
            }
            waitFor("bob desktop learns revocation") {
                val seen = bobDesktop.contact(alicePhone.accountId)?.accountCard
                seen != null && seen.devices.size == 1
            }
            waitFor("bob group epoch rotates") {
                bobPhone.groups().singleOrNull { it.idHex == group }?.epoch ==
                    alicePhone.groups().single { it.idHex == group }.epoch
            }
            // El revocado honesto se desvincula solo al recibir el aviso.
            waitFor("revoked desktop unlinks itself") { !aliceDesktop.isLinkedDevice }

            println("[D5] etapa: despues de revocar no llega nada al revocado")
            alicePhone.send(bobPhone.accountId, "despues de revocar")
            waitFor("bob gets post-revocation text") {
                bobPhone.conversation(alicePhone.accountId).any { it.text == "despues de revocar" }
            }
            bobPhone.send(alicePhone.accountId, "respuesta tras revocar")
            waitFor("alice phone gets reply") {
                alicePhone.conversation(bobPhone.accountId)
                    .any { it.text == "respuesta tras revocar" }
            }
            Thread.sleep(1500)
            assertFalse(
                aliceDesktop.conversation(bobPhone.accountId)
                    .any { it.text == "despues de revocar" || it.text == "respuesta tras revocar" }
            )
            // I el revocado ya no envia como la cuenta: bob lo rechaza como
            // clave suelta desconocida.
            aliceDesktop.send(bobPhone.accountId, "soy el revocado")
            Thread.sleep(1500)
            assertFalse(
                bobPhone.conversation(alicePhone.accountId).any { it.text == "soy el revocado" }
            )
            assertFalse(
                bobDesktop.conversation(alicePhone.accountId).any { it.text == "soy el revocado" }
            )
        } finally {
            all.forEach { it.stop() }
        }
    }

    @Test
    fun certificateRenewalReachesLinkedDevice() {
        val bobPhone = messenger("Bob")
        val bobDesktop = messenger("Bob PC")
        val all = listOf(bobPhone, bobDesktop)
        diagnostic = {
            all.mapIndexed { i, m ->
                "aparato$i vinculado=${m.isLinkedDevice} " +
                    "certHasta=${m.myDeviceCertificate()?.expiresAtMillis}"
            }.joinToString(" ")
        }
        all.forEach { it.start() }
        try {
            bobDesktop.acceptPairing(
                bobPhone.approvePairing(bobDesktop.pairingRequest("PC de Bob", "Linux"))
            )
            val oldExpiry = bobDesktop.myDeviceCertificate()!!.expiresAtMillis
            println("[D5] etapa: renovar certificados dos dias despues")
            now += 2L * 24 * 3600 * 1000
            assertEquals(1, bobPhone.renewDeviceCertificates(force = true))
            waitFor("desktop adopts renewed certificate") {
                (bobDesktop.myDeviceCertificate()?.expiresAtMillis ?: 0L) > oldExpiry
            }
            assertTrue(bobDesktop.isLinkedDevice)
        } finally {
            all.forEach { it.stop() }
        }
    }
}
