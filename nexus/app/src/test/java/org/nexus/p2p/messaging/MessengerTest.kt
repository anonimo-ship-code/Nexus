package org.nexus.p2p.messaging

import java.io.File
import java.util.concurrent.CopyOnWriteArrayList
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.nexus.p2p.recovery.BackupManager
import org.nexus.p2p.relay.RelayServer
import org.nexus.p2p.storage.Vault

class MessengerTest {
    private var now = 1_800_000_000_000L
    private val clock: () -> Long = { now }
    private val key = ByteArray(64) { it.toByte() }

    private fun messenger(alias: String, relays: List<String> = emptyList(), vault: Vault = Vault(null, key)): Messenger {
        val m = Messenger(vault, { listOf("127.0.0.1") }, clock)
        m.updateSettings(alias, 0, relays, emptyList())
        return m
    }

    /** Empieza a escuchar y devuelbe la tarjeta k los demas tienen k añadir. */
    private fun online(m: Messenger): ContactCard { m.start(); return m.myCard() }

    private fun pair(a: Messenger, b: Messenger) {
        a.addContact(b.myCard().toText())
        b.addContact(a.myCard().toText())
    }

    private fun waitFor(what: String, timeoutMs: Long = 20000, cond: () -> Boolean) {
        val end = System.currentTimeMillis() + timeoutMs
        while (!cond()) {
            if (System.currentTimeMillis() > end) throw AssertionError("Timed out waiting for $what")
            Thread.sleep(25)
        }
    }

    private fun texts(m: Messenger, conv: String) = m.conversation(conv).map { it.text }

    @Test
    fun directMessagesWithDeliveryAndReadReceipts() {
        val alice = messenger("Alice"); val bob = messenger("Bob")
        online(alice); online(bob)
        try {
            pair(alice, bob)
            val sent = alice.send(bob.myId, "hola bob")

            waitFor("bob receives") { texts(bob, alice.myId) == listOf("hola bob") }
            waitFor("alice sees DELIVERED") { alice.conversation(bob.myId).single().status == MessageStatus.DELIVERED }

            bob.send(alice.myId, "hola alice")
            waitFor("alice receives") { texts(alice, bob.myId).contains("hola alice") }

            bob.markRead(alice.myId)
            waitFor("alice sees READ") { alice.conversation(bob.myId).first { it.id == sent.id }.status == MessageStatus.READ }
        } finally { alice.stop(); bob.stop() }
    }

    @Test
    fun messagesQueuedWhileOfflineAreDeliveredWhenThePeerComesBack() {
        val alice = messenger("Alice"); val bob = messenger("Bob")
        online(alice)
        pair(alice, bob) // bob todabia no esta escuchando, asi k la tarjeta de alice para el tiene un puerto muerto
        alice.send(bob.myId, "uno"); alice.send(bob.myId, "dos")
        Thread.sleep(300)
        assertEquals(MessageStatus.QUEUED, alice.conversation(bob.myId).first().status)

        bob.start()
        try {
            alice.addContact(bob.myCard().toText()) // tarjeta nueba con el puerto de verdad
            waitFor("bob gets both") { texts(bob, alice.myId).toSet() == setOf("uno", "dos") }
        } finally { alice.stop(); bob.stop() }
    }

    @Test
    fun relayCarriesMessagesBetweenPeersThatCannotReachEachOther() {
        val relay = RelayServer(0, clock = clock).also(RelayServer::start)
        val relayAddress = "127.0.0.1:${relay.boundPort}"
        val alice = messenger("Alice", listOf(relayAddress)); val bob = messenger("Bob", listOf(relayAddress))
        try {
            // Ningun lado escucha: las tarjetas solo lleban el relay (los puertos tcp muertos dan igual).
            pair(alice, bob)
            alice.send(bob.myId, "por el rele")
            alice.flush()
            bob.poll()
            assertEquals(listOf("por el rele"), texts(bob, alice.myId))

            bob.send(alice.myId, "respuesta")
            bob.flush(); alice.poll()
            assertEquals(listOf("por el rele", "respuesta"), texts(alice, bob.myId))
            alice.flush(); bob.poll() // el acuse de recivo de alice
            assertEquals(MessageStatus.DELIVERED, alice.conversation(bob.myId).first().status)
        } finally { relay.stop() }
    }

    @Test
    fun unknownSenderIsReportedAndIgnored() {
        val alice = messenger("Alice"); val mallory = messenger("Mallory")
        val unknown = CopyOnWriteArrayList<String>()
        alice.listener = object : MessengerListener { override fun onUnknownSender(fingerprint: String) { unknown += fingerprint } }
        online(alice)
        try {
            mallory.addContact(alice.myCard().toText())
            mallory.send(alice.myId, "hola")
            mallory.flush()
            assertEquals(1, unknown.size)
            assertTrue(alice.conversation(mallory.myId).isEmpty())
        } finally { alice.stop() }
    }

    @Test
    fun stateSurvivesARestartThroughTheEncryptedVault() {
        val file = File.createTempFile("nexus", ".vault").also { it.delete() }
        val alice = messenger("Alice"); val bob = messenger("Bob", vault = Vault(file, key))
        online(alice); online(bob)
        try {
            pair(alice, bob)
            alice.send(bob.myId, "antes")
            waitFor("bob gets it") { texts(bob, alice.myId) == listOf("antes") }
            // Esperar el recibo antes de parar: si no, el stop pilla frames
            // en vuelo i el reinicio depende de la carrera.
            waitFor("alice sees DELIVERED") { alice.conversation(bob.myId).single().status == MessageStatus.DELIVERED }
        } finally { bob.stop() }
        assertFalse(String(file.readBytes(), Charsets.ISO_8859_1).contains("antes")) // solo ciphertext

        val bobAgain = Messenger(Vault(file, key), { listOf("127.0.0.1") }, clock)
        assertEquals(listOf("antes"), texts(bobAgain, alice.myId))
        assertEquals(1, bobAgain.contacts().size)
        bobAgain.updateSettings("Bob", 0, emptyList(), emptyList())
        bobAgain.start()
        try {
            alice.addContact(bobAgain.myCard().toText())
            alice.send(bob.myId, "despues")
            waitFor("restored session works") { texts(bobAgain, alice.myId) == listOf("antes", "despues") }
        } finally { alice.stop(); bobAgain.stop(); file.delete() }
    }

    @Test
    fun wrongMasterKeyCannotOpenTheVault() {
        val file = File.createTempFile("nexus", ".vault").also { it.delete() }
        messenger("Alice", vault = Vault(file, key))
        assertFalse(String(file.readBytes(), Charsets.ISO_8859_1).contains("Alice"))
        try {
            Vault(file, ByteArray(64) { 9 })
            throw AssertionError("must fail")
        } catch (_: org.nexus.p2p.security.CryptoFailure) {} finally { file.delete() }
    }

    @Test
    fun groupsDeliverToMembersAndRemovedMembersLoseAccess() {
        val relay = RelayServer(0, clock = clock).also(RelayServer::start)
        val r = "127.0.0.1:${relay.boundPort}"
        val admin = messenger("Admin", listOf(r)); val bob = messenger("Bob", listOf(r)); val carol = messenger("Carol", listOf(r))
        val all = listOf(admin, bob, carol)
        fun pump() { repeat(3) { all.forEach { it.flush() }; all.forEach { it.poll() } } }
        try {
            // El admin conose a los dos; bob y carol solo conosen al admin (se encuentran a traves del grupo).
            admin.addContact(bob.myCard().toText()); admin.addContact(carol.myCard().toText())
            bob.addContact(admin.myCard().toText()); carol.addContact(admin.myCard().toText())

            val group = admin.createGroup("Equipo", listOf(bob.myId, carol.myId))
            pump()
            // Fase 3: la invitacion se keda pendiente asta k se acepta, y ser del grupo
            // no crea un contacto directo.
            assertEquals(emptyList<String>(), bob.groups().map { it.name })
            assertEquals(listOf("Equipo"), bob.pendingGroups().map { it.name })
            assertNull(bob.contact(carol.myId))
            bob.acceptGroup(group); carol.acceptGroup(group)
            assertEquals(listOf("Equipo"), bob.groups().map { it.name })

            admin.sendGroup(group, "bienvenidos")
            pump()
            assertEquals(listOf("bienvenidos"), texts(carol, "g:$group"))

            admin.removeGroupMember(group, carol.myId)
            pump()
            admin.sendGroup(group, "solo bob")
            pump()
            assertEquals(listOf("bienvenidos", "solo bob"), texts(bob, "g:$group"))
            assertEquals(listOf("bienvenidos"), texts(carol, "g:$group"))
            assertEquals(2L, bob.groups().single().epoch)
        } finally { relay.stop() }
    }

    @Test
    fun nonAdminCannotChangeMembership() {
        val relay = RelayServer(0, clock = clock).also(RelayServer::start)
        val r = "127.0.0.1:${relay.boundPort}"
        val admin = messenger("Admin", listOf(r)); val bob = messenger("Bob", listOf(r))
        try {
            admin.addContact(bob.myCard().toText()); bob.addContact(admin.myCard().toText())
            val group = admin.createGroup("G", listOf(bob.myId))
            admin.flush(); bob.poll()
            try { bob.removeGroupMember(group, admin.myId); throw AssertionError("must fail") } catch (_: IllegalArgumentException) {}
        } finally { relay.stop() }
    }

    @Test
    fun backupRestoresIdentityContactsAndHistoryOnAFreshDevice() {
        val relays = (1..3).map { RelayServer(0, clock = clock).also(RelayServer::start) }
        val addresses = relays.map { "127.0.0.1:${it.boundPort}" }
        val alice = messenger("Alice", addresses); val bob = messenger("Bob")
        try {
            alice.addContact(bob.myCard().toText())
            alice.send(bob.myId, "historial")
            val result = alice.createBackup("pw", BackupManager.Params(3, 5, 1 shl 10))
            assertEquals(5, result.stored)

            val fresh = messenger("Nuevo")
            fresh.restoreBackup(result.phrase, "pw", addresses)
            assertEquals(alice.myId, fresh.myId)
            assertEquals(listOf("Bob"), fresh.contacts().map { it.alias })
            assertEquals(listOf("historial"), texts(fresh, bob.myId))
            try { fresh.restoreBackup(result.phrase, "mal", addresses); throw AssertionError("must fail") }
            catch (_: org.nexus.p2p.security.CryptoFailure) {}
        } finally { relays.forEach(RelayServer::stop) }
    }

    @Test
    fun expiredMessagesAreMarkedAndDropped() {
        val alice = messenger("Alice"); val bob = messenger("Bob")
        pair(alice, bob)
        alice.send(bob.myId, "nunca llega")
        now += 8L * 24 * 3600 * 1000
        alice.flush()
        assertEquals(MessageStatus.EXPIRED, alice.conversation(bob.myId).single().status)
        assertNull(alice.conversation("nada").firstOrNull())
    }
}
