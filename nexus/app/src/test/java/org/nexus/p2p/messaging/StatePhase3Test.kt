package org.nexus.p2p.messaging

import java.io.File
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import org.nexus.p2p.recovery.BackupManager
import org.nexus.p2p.relay.RelayServer
import org.nexus.p2p.security.CryptoFailure
import org.nexus.p2p.security.Wire
import org.nexus.p2p.storage.Vault

class StatePhase3Test {
    private var now = 1_800_000_000_000L
    private val clock: () -> Long = { now }
    private val key = ByteArray(64) { it.toByte() }
    private val fast = BackupManager.Params(k = 3, n = 5, scryptN = 1 shl 10)

    private fun messenger(alias: String, relays: List<String> = emptyList()): Messenger {
        val m = Messenger(Vault(null, key), { listOf("127.0.0.1") }, clock)
        m.updateSettings(alias, 0, relays, emptyList())
        return m
    }

    private fun texts(m: Messenger, conv: String) = m.conversation(conv).map { it.text }

    @Test
    fun restoreReplacesStateInsteadOfMerging() {
        val relays = (1..3).map { RelayServer(0, clock = clock).also(RelayServer::start) }
        val addresses = relays.map { "127.0.0.1:${it.boundPort}" }
        try {
            val alice = messenger("Alice", addresses); val bob = messenger("Bob")
            alice.addContact(bob.myCard().toText())
            alice.send(bob.myId, "historial")
            val aliceCardBefore = alice.myCard().toBytes()
            val result = alice.createBackup("pw", fast)

            // Un dispositibo con su propia identidad, su contacto y un mensaje en cola.
            val fresh = messenger("Nuevo", addresses); val carol = messenger("Carol")
            fresh.addContact(carol.myCard().toText())
            fresh.send(carol.myId, "no debe sobrevivir")
            val freshId = fresh.myId

            fresh.restoreBackup(result.phrase, "pw", addresses)
            assertEquals(alice.myId, fresh.myId)
            assertTrue(fresh.myId != freshId)
            assertEquals(listOf("Bob"), fresh.contacts().map { it.alias })
            assertEquals(listOf("historial"), texts(fresh, bob.myId))
            assertEquals(emptyList<String>(), texts(fresh, carol.myId))
            // Las prekeys se rotan al restaurar: misma identidad, bundle nuebo.
            assertTrue(!aliceCardBefore.contentEquals(fresh.myCard().toBytes()))
        } finally { relays.forEach(RelayServer::stop) }
    }

    @Test
    fun poisonedOrForeignFragmentDoesNotBlockRecovery() {
        val snapshot = ByteArray(4000) { (it * 7).toByte() }
        val phrase = BackupManager.generatePhrase()
        val shares = BackupManager.createShares(snapshot, phrase, "pw", fast)
        // Un fragmento de otro backup de la misma frase (con otro salt)
        // mas una copia de uno de berdad con un bit bolteado: la recuperacion tiene k saltarse los dos.
        val foreign = BackupManager.createShares(snapshot, phrase, "pw", fast)
        val flipped = shares[0].copyOf().also { it[it.size - 1] = (it[it.size - 1].toInt() xor 1).toByte() }
        val recovered = BackupManager.recover(
            listOf(foreign[0], flipped, shares[1], shares[2], shares[3]), phrase, "pw"
        )
        assertTrue(snapshot.contentEquals(recovered))
    }

    @Test
    fun tamperedFragmentMetadataIsRejected() {
        val snapshot = ByteArray(2000) { it.toByte() }
        val phrase = BackupManager.generatePhrase()
        val shares = BackupManager.createShares(snapshot, phrase, "pw", fast)
        // Reescribir k=3 -> k=2 en la cabecera de cada fragmento: aora los metadatos ban en el AAD.
        val tampered = shares.map { share ->
            val f = Wire.split(share).toMutableList()
            f[2] = byteArrayOf(2, f[2][1], f[2][2])
            Wire.concat(f)
        }
        try { BackupManager.recover(tampered, phrase, "pw"); fail("tampered k must fail") }
        catch (_: CryptoFailure) { }
    }

    @Test
    fun vaultReplaceAllIsCompleteAndDurable() {
        val file = File.createTempFile("nexus-vault3", ".bin").also { it.delete() }
        try {
            val vault = Vault(file, key)
            vault.put("identity", byteArrayOf(1)); vault.put("session/x", byteArrayOf(2))
            val other = Vault(null, key)
            other.put("identity", byteArrayOf(9))
            vault.replaceAll(other.snapshot(), dropPrefixes = listOf("session/", "outbox"))
            val reopened = Vault(file, key)
            assertEquals(9, reopened.get("identity")!![0].toInt())
            assertEquals(null, reopened.get("session/x"))
            assertTrue(reopened.generation() > 0)
        } finally { file.delete() }
    }

    @Test
    fun groupInvitationIsPendingUntilAccepted() {
        val relay = RelayServer(0, clock = clock).also(RelayServer::start)
        val r = "127.0.0.1:${relay.boundPort}"
        try {
            val admin = messenger("Admin", listOf(r)); val bob = messenger("Bob", listOf(r))
            admin.addContact(bob.myCard().toText()); bob.addContact(admin.myCard().toText())
            val group = admin.createGroup("G", listOf(bob.myId))
            admin.flush(); bob.poll()
            assertEquals(0, bob.groups().size)
            assertEquals(1, bob.pendingGroups().size)
            admin.sendGroup(group, "antes de aceptar"); admin.flush(); bob.poll()
            assertEquals(emptyList<String>(), texts(bob, "g:$group"))
            bob.acceptGroup(group)
            assertEquals(1, bob.groups().size)
            admin.sendGroup(group, "despues de aceptar"); admin.flush(); bob.poll()
            assertEquals(listOf("despues de aceptar"), texts(bob, "g:$group"))
        } finally { relay.stop() }
    }

    @Test
    fun oldEpochGroupTextIsRejected() {
        val relay = RelayServer(0, clock = clock).also(RelayServer::start)
        val r = "127.0.0.1:${relay.boundPort}"
        try {
            val admin = messenger("Admin", listOf(r)); val bob = messenger("Bob", listOf(r))
            val carol = messenger("Carol", listOf(r)); val dave = messenger("Dave", listOf(r))
            listOf(admin, bob, carol, dave).forEach { a ->
                listOf(admin, bob, carol, dave).filter { it !== a }.forEach { a.addContact(it.myCard().toText()) }
            }
            val group = admin.createGroup("G", listOf(bob.myId, carol.myId))
            admin.flush(); bob.poll(); carol.poll()
            bob.acceptGroup(group); carol.acceptGroup(group)
            // La epoch 2 yega a Bob pero no a Carol; su texto de epoch-1 tiene k ser rechazado.
            admin.addGroupMember(group, dave.myId)
            admin.flush(); bob.poll()
            carol.sendGroup(group, "epoca vieja"); carol.flush(); bob.poll()
            assertEquals(emptyList<String>(), texts(bob, "g:$group"))
        } finally { relay.stop() }
    }

    @Test
    fun deleteContactCanDeleteHistory() {
        val alice = messenger("Alice"); val bob = messenger("Bob")
        alice.addContact(bob.myCard().toText())
        alice.send(bob.myId, "hola")
        alice.deleteContact(bob.myId, deleteHistory = true)
        assertEquals(0, alice.contacts().size)
        assertEquals(emptyList<String>(), texts(alice, bob.myId))
    }
}
