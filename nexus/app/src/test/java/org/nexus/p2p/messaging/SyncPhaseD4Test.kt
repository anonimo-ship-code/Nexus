package org.nexus.p2p.messaging

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.nexus.p2p.storage.Vault

/**
 * Fase D4: sincronizacion entre aparatos propios. Al vincular, el
 * ordenador recibe contactos e historial sin añadir nada a mano; despues,
 * contactos, borrados, leido i estado se reflejan entre aparatos.
 */
class SyncPhaseD4Test {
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
        println("[D4] esperando: $what")
        val end = System.currentTimeMillis() + timeoutMs
        while (!cond()) {
            if (System.currentTimeMillis() > end) {
                val foto = diagnostic()
                println("[D4] TIMEOUT en: $what | $foto")
                throw AssertionError("Timed out waiting for $what | $foto")
            }
            Thread.sleep(25)
        }
        println("[D4] ok: $what")
    }

    @Test
    fun snapshotOnPairingBringsContactsAndHistory() {
        val alicePhone = messenger("Alice")
        val aliceDesktop = messenger("Alice PC")
        val bobPhone = messenger("Bob")
        val all = listOf(alicePhone, aliceDesktop, bobPhone)
        diagnostic = {
            all.mapIndexed { i, m ->
                "aparato$i contactos=${m.contacts().map { it.alias }} " +
                    "chat=${m.conversation(bobPhone.accountId).map { "${it.text}/${it.status}/out=${it.outgoing}" }}"
            }.joinToString(" ")
        }
        all.forEach { it.start() }
        try {
            // Conversacion antes de vincular el ordenador: tarjeta v2, sin
            // fan-out, el ordenador no existe todabia para nadie.
            alicePhone.addContact(bobPhone.myCard().toText())
            bobPhone.addContact(alicePhone.myCard().toText())
            alicePhone.send(bobPhone.accountId, "antes de vincular")
            waitFor("bob receives before pairing") {
                bobPhone.conversation(alicePhone.accountId).any { it.text == "antes de vincular" }
            }
            bobPhone.send(alicePhone.accountId, "respuesta vieja")
            waitFor("alice receives before pairing") {
                alicePhone.conversation(bobPhone.accountId).any { it.text == "respuesta vieja" }
            }

            println("[D4] etapa: vincular ordenador de alice")
            aliceDesktop.acceptPairing(
                alicePhone.approvePairing(aliceDesktop.pairingRequest("PC de Alice", "Linux"))
            )

            // Sin añadir nada a mano en el ordenador: contacto e historial.
            waitFor("desktop gets contact from snapshot") {
                aliceDesktop.contact(bobPhone.accountId) != null
            }
            waitFor("desktop gets history from snapshot") {
                aliceDesktop.conversation(bobPhone.accountId).map { it.text } ==
                    listOf("antes de vincular", "respuesta vieja")
            }
            val history = aliceDesktop.conversation(bobPhone.accountId)
            assertTrue(history[0].outgoing)
            assertTrue(!history[1].outgoing)
            // El alias de la cuenta tambien llega en la foto.
            waitFor("desktop gets account alias") {
                aliceDesktop.settings().alias == "Alice"
            }
        } finally {
            all.forEach { it.stop() }
        }
    }

    @Test
    fun liveEventsSyncContactsReadAndState() {
        val alicePhone = messenger("Alice")
        val aliceDesktop = messenger("Alice PC")
        val bobPhone = messenger("Bob")
        val carolPhone = messenger("Carol")
        val all = listOf(alicePhone, aliceDesktop, bobPhone, carolPhone)
        diagnostic = {
            all.mapIndexed { i, m ->
                "aparato$i contactos=${m.contacts().map { it.alias }} " +
                    "chat=${m.conversation(bobPhone.accountId).map { "${it.text}/${it.status}/out=${it.outgoing}" }}"
            }.joinToString(" ")
        }
        all.forEach { it.start() }
        try {
            aliceDesktop.acceptPairing(
                alicePhone.approvePairing(aliceDesktop.pairingRequest("PC de Alice", "Linux"))
            )
            // Contacto añadido en el movil aparece en el ordenador solo.
            alicePhone.addContact(bobPhone.myAccountCard().toText())
            waitFor("desktop gets bob contact live") {
                aliceDesktop.contact(bobPhone.accountId) != null
            }
            bobPhone.addContact(alicePhone.myAccountCard().toText())

            alicePhone.send(bobPhone.accountId, "hola")
            waitFor("bob receives") {
                bobPhone.conversation(alicePhone.accountId).any { it.text == "hola" }
            }
            waitFor("alice desktop self copy") {
                aliceDesktop.conversation(bobPhone.accountId).any { it.outgoing && it.text == "hola" }
            }
            // Bob lee: el leido se refleja tambien en la copia propia del
            // ordenador de Alice, k antes se kedaba en SENT.
            bobPhone.markRead(alicePhone.accountId)
            waitFor("alice phone sees READ") {
                alicePhone.conversation(bobPhone.accountId).single().status == MessageStatus.READ
            }
            waitFor("alice desktop self copy sees READ") {
                aliceDesktop.conversation(bobPhone.accountId).single().status == MessageStatus.READ
            }

            // Respuesta de Bob i lectura en el movil de Alice: el ordenador
            // marca leido sin tocarlo.
            bobPhone.send(alicePhone.accountId, "respuesta")
            waitFor("alice desktop receives reply") {
                aliceDesktop.conversation(bobPhone.accountId).any { !it.outgoing && it.text == "respuesta" }
            }
            alicePhone.markRead(bobPhone.accountId)
            waitFor("alice desktop sees incoming READ") {
                aliceDesktop.conversation(bobPhone.accountId)
                    .first { it.text == "respuesta" }.status == MessageStatus.READ
            }

            // Alta i borrado de contacto en vivo.
            alicePhone.addContact(carolPhone.myCard().toText())
            waitFor("desktop gets carol live") {
                aliceDesktop.contact(carolPhone.accountId) != null
            }
            alicePhone.deleteContact(carolPhone.accountId)
            waitFor("desktop loses carol live") {
                aliceDesktop.contact(carolPhone.accountId) == null
            }
            assertEquals(
                listOf("hola", "respuesta"),
                aliceDesktop.conversation(bobPhone.accountId).map { it.text }
            )
        } finally {
            all.forEach { it.stop() }
        }
    }
}
