package org.nexus.p2p.messaging

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.nexus.p2p.storage.Vault

/**
 * Fase D3: fan-out por dispositivo. Un mensaje a un contacto llega a su
 * movil i a su ordenador, la copia propia aparece en el otro aparato del
 * k manda, un vinculado envia como la cuenta i los recibos se agregan.
 */
class DevicesPhaseD3Test {
    private var now = 1_800_000_000_000L
    private val clock: () -> Long = { now }
    private val key = ByteArray(64) { it.toByte() }

    private fun messenger(alias: String): Messenger {
        val m = Messenger(Vault(null, key), { listOf("127.0.0.1") }, clock)
        m.updateSettings(alias, 0, emptyList(), emptyList()) // solo TCP loopback: un rele inventado blokea el worker sondeando DNS
        return m
    }

    // Foto del estado al caducar una espera: sin esto el fallo solo dice la
    // linea del throw i no se sabe en k aparato se kedo la copia.
    private var diagnostic: () -> String = { "" }

    // Cada etapa se imprime al empezar i al pasar: si una caduca, el log de
    // CI dice en k copia se kedo sin depender del mensaje de la excepcion,
    // k Gradle no siempre enseña.
    private fun waitFor(what: String, timeoutMs: Long = 20000, cond: () -> Boolean) {
        println("[D3] esperando: $what")
        val end = System.currentTimeMillis() + timeoutMs
        while (!cond()) {
            if (System.currentTimeMillis() > end) {
                val foto = diagnostic()
                println("[D3] TIMEOUT en: $what | $foto")
                throw AssertionError("Timed out waiting for $what | $foto")
            }
            Thread.sleep(25)
        }
        println("[D3] ok: $what")
    }

    private fun texts(m: Messenger, conv: String) = m.conversation(conv).map { it.text }

    @Test
    fun fanOutReachesEveryDeviceAndSelfCopyAppears() {
        val alicePhone = messenger("Alice")
        val aliceDesktop = messenger("Alice PC")
        val bobPhone = messenger("Bob")
        val bobDesktop = messenger("Bob PC")
        val all = listOf(alicePhone, aliceDesktop, bobPhone, bobDesktop)
        diagnostic = {
            all.mapIndexed { i, m ->
                val convs = listOf(alicePhone.accountId, bobPhone.accountId).map { conv ->
                    m.conversation(conv).map { "${it.text}/${it.status}/out=${it.outgoing}" }
                }
                "aparato$i=$convs"
            }.joinToString(" ")
        }
        all.forEach { it.start() }
        try {
            println("[D3] etapa: vincular ordenadores")
            // Vincular despues de arrancar: las direcciones llevan el puerto de verdad.
            aliceDesktop.acceptPairing(
                alicePhone.approvePairing(aliceDesktop.pairingRequest("PC de Alice", "Linux"))
            )
            bobDesktop.acceptPairing(
                bobPhone.approvePairing(bobDesktop.pairingRequest("PC de Bob", "Windows"))
            )
            println("[D3] etapa: tarjetas v3 en los cuatro aparatos")
            // Tarjetas v3 en los cuatro aparatos (la sincronizacion de
            // contactos entre aparatos propios es D4: aqui se añaden a mano).
            alicePhone.addContact(bobPhone.myAccountCard().toText())
            aliceDesktop.addContact(bobPhone.myAccountCard().toText())
            bobPhone.addContact(alicePhone.myAccountCard().toText())
            bobDesktop.addContact(alicePhone.myAccountCard().toText())

            println("[D3] etapa: alice manda desde el movil")
            val sent = alicePhone.send(bobPhone.accountId, "hola a los dos")
            waitFor("bob phone receives") { texts(bobPhone, alicePhone.accountId) == listOf("hola a los dos") }
            waitFor("bob desktop receives") { texts(bobDesktop, alicePhone.accountId) == listOf("hola a los dos") }
            // El mismo id de mensaje en los dos aparatos de Bob.
            assertEquals(sent.id, bobPhone.conversation(alicePhone.accountId).single().id)
            assertEquals(sent.id, bobDesktop.conversation(alicePhone.accountId).single().id)
            // I la copia propia en el ordenador de Alice, como enviado.
            waitFor("alice desktop self copy") {
                aliceDesktop.conversation(bobPhone.accountId).any { it.outgoing && it.text == "hola a los dos" }
            }
            waitFor("alice sees DELIVERED") {
                alicePhone.conversation(bobPhone.accountId).single().status == MessageStatus.DELIVERED
            }

            // Leer en el ordenador de Bob marca leido en el movil de Alice.
            println("[D3] etapa: bob lee en el ordenador")
            bobDesktop.markRead(alicePhone.accountId)
            waitFor("alice sees READ") {
                alicePhone.conversation(bobPhone.accountId).single().status == MessageStatus.READ
            }

            // El vinculado de Bob envia como la cuenta de Bob: llega al
            // movil i al ordenador de Alice, bajo la cuenta de Bob, i la
            // copia propia aparece en el movil de Bob.
            println("[D3] etapa: bob manda desde el ordenador")
            bobDesktop.send(alicePhone.accountId, "desde el ordenador")
            waitFor("alice phone receives from desktop") {
                texts(alicePhone, bobPhone.accountId).contains("desde el ordenador")
            }
            waitFor("alice desktop receives from desktop") {
                texts(aliceDesktop, bobPhone.accountId).contains("desde el ordenador")
            }
            waitFor("bob phone self copy") {
                bobPhone.conversation(alicePhone.accountId).any { it.outgoing && it.text == "desde el ordenador" }
            }
            assertTrue(
                alicePhone.conversation(bobPhone.accountId)
                    .first { it.text == "desde el ordenador" }.senderId == bobPhone.accountId
            )
        } finally {
            all.forEach { it.stop() }
        }
    }

    @Test
    fun unlinkedStrangerDeviceIsNotResolvedToTheAccount() {
        val alice = messenger("Alice")
        val bob = messenger("Bob")
        val stranger = messenger("Extraño")
        listOf(alice, bob, stranger).forEach { it.start() }
        // Bob tiene un ordenador vinculado en su tarjeta v3; el extraño no es ese.
        bob.approvePairing(messenger("PC").pairingRequest("PC", "Linux"))
        try {
            alice.addContact(bob.myAccountCard().toText())
            stranger.addContact(alice.myCard().toText())
            // El extraño no esta en la tarjeta de Bob ni en la de Alice:
            // su iniciacion no se resuelve a ninguna cuenta conocida.
            stranger.send(alice.accountId, "soy bob, creeme")
            Thread.sleep(600)
            assertTrue(alice.conversation(bob.accountId).isEmpty())
            assertTrue(alice.conversation(stranger.accountId).isEmpty())
        } finally {
            listOf(alice, bob, stranger).forEach { it.stop() }
        }
    }
}
