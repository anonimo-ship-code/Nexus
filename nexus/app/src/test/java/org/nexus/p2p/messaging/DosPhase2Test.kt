package org.nexus.p2p.messaging

import java.io.ByteArrayInputStream
import java.io.DataInputStream
import java.io.File
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import org.nexus.p2p.domain.MessagePolicy
import org.nexus.p2p.relay.RelayServer
import org.nexus.p2p.security.CryptoFailure
import org.nexus.p2p.security.LocalIdentity
import org.nexus.p2p.security.Wire
import org.nexus.p2p.session.HybridHandshake
import org.nexus.p2p.session.Session
import org.nexus.p2p.session.SessionFailure
import org.nexus.p2p.storage.Vault
import org.nexus.p2p.transport.Address
import org.nexus.p2p.transport.FrameResult
import org.nexus.p2p.transport.Frames
import org.nexus.p2p.transport.RelayClient

class DosPhase2Test {
    private var now = 1_800_000_000_000L
    private val clock: () -> Long = { now }
    private val key = ByteArray(64) { it.toByte() }

    private fun messenger(alias: String): Messenger {
        val m = Messenger(Vault(null, key), { listOf("127.0.0.1") }, clock)
        m.updateSettings(alias, 0, emptyList(), emptyList())
        return m
    }

    /** Una tarjeta firmada para una identidad en crudo, mas esa identidad para fabricar frames con ella. */
    private fun peer(alias: String): Pair<LocalIdentity, ContactCard> {
        val identity = LocalIdentity.generate()
        val card = ContactCard.issue(
            alias, HybridHandshake.createPrekeys(identity, clock = clock).bundle,
            listOf("relay:relay.example.org:9000"), now, now + 30L * 24 * 3600 * 1000, 1, identity::sign
        )
        return identity to card
    }

    /** Frame INIT de [identity] k sella [payload] para las prekeys actuales de [bob]. */
    private fun initFrame(identity: LocalIdentity, bob: Messenger, payload: ByteArray): ByteArray {
        val (initiation, session) = HybridHandshake.initiate(identity, bob.myCard().bundle, MessagePolicy(), clock)
        return byteArrayOf(1) + Wire.concat(initiation.toBytes(), session.seal(payload))
    }

    @Test
    fun oversizedFrameIsRejectedBeforeParsing() {
        val bob = messenger("Bob")
        val huge = ByteArray(Frames.MAX_MESSAGE_BYTES + 1) { 2 }
        assertEquals(FrameResult.RejectedInvalid, bob.handleFrame(huge))
        // Solo con la lonjitud declarada no se tiene k reservar memoria: la cabecera dice 20 MB y el stream se acaba.
        val header = DataInputStream(ByteArrayInputStream(Wire.intBytes(20 * 1024 * 1024)))
        try {
            Frames.read(header, Frames.MAX_MESSAGE_BYTES)
            fail("oversized declared frame must be refused")
        } catch (_: java.io.IOException) { }
    }

    @Test
    fun receivedTextOverTheSenderLimitIsRejectedAndSessionNotPersisted() {
        val bob = messenger("Bob")
        val (aliceIdentity, aliceCard) = peer("Alice")
        bob.addContact(aliceCard.toText())
        val frame = initFrame(aliceIdentity, bob, byteArrayOf(1) + Wire.utf8("x".repeat(16_001)))
        assertEquals(FrameResult.RejectedInvalid, bob.handleFrame(frame))
        assertTrue(bob.conversation(aliceCard.contactId).isEmpty())
        // La sesion nunca se guardo: el mismo frame buelve a ser invalido, no es un duplicado.
        assertEquals(FrameResult.RejectedInvalid, bob.handleFrame(frame))
    }

    @Test
    fun sessionsPerContactAreCapped() {
        val bob = messenger("Bob")
        val (aliceIdentity, aliceCard) = peer("Alice")
        bob.addContact(aliceCard.toText())
        repeat(Messenger.MAX_SESSIONS_PER_CONTACT) { i ->
            val frame = initFrame(aliceIdentity, bob, byteArrayOf(1) + Wire.utf8("hola $i"))
            assertEquals(FrameResult.AcceptedPersisted, bob.handleFrame(frame))
        }
        val extra = initFrame(aliceIdentity, bob, byteArrayOf(1) + Wire.utf8("una mas"))
        assertEquals(FrameResult.RejectedInvalid, bob.handleFrame(extra))
        assertEquals(Messenger.MAX_SESSIONS_PER_CONTACT, bob.conversation(aliceCard.contactId).size)
    }

    @Test
    fun groupUpdateFromNonAdminWithForgedMemberCardsCreatesNothing() {
        val bob = messenger("Bob")
        val (aliceIdentity, aliceCard) = peer("Alice")
        bob.addContact(aliceCard.toText())
        // El admin es Carol y el k manda es Alice: ay k rechazarlo antes de k las tarjetas de los miembros
        // (aki falsificadas a proposito) se berifiquen o se combiertan en contactos.
        val carol = LocalIdentity.generate()
        val (_, malloryCard) = peer("Mallory")
        val forged = ContactCard("Mallory", malloryCard.bundle, listOf("relay:evil.example.org:9000"))
        val members = listOf(aliceCard, bob.myCard(), forged)
        val id = ByteArray(16) { 7 }
        val state = GroupState(
            id, "Grupo", 1, carol.signingPublicKey, members,
            carol.sign(GroupState.signedBytes(id, "Grupo", 1, carol.signingPublicKey, members))
        )
        val frame = initFrame(aliceIdentity, bob, byteArrayOf(4) + state.toBytes())
        assertEquals(FrameResult.RejectedInvalid, bob.handleFrame(frame))
        assertTrue(bob.groups().isEmpty())
        assertEquals(1, bob.contacts().size)
    }

    @Test
    fun groupStateParsingIsStrict() {
        val (_, aliceCard) = peer("Alice")
        val many = List(GroupState.MAX_MEMBERS + 1) { aliceCard }
        val id = ByteArray(16) { 3 }
        val state = GroupState(id, "G", 1, aliceCard.identityKey, many, ByteArray(64))
        try {
            GroupState.fromBytes(state.toBytes())
            fail("too many members must be refused")
        } catch (_: CryptoFailure) { }
        val dup = GroupState(id, "G", 1, aliceCard.identityKey, listOf(aliceCard, aliceCard), ByteArray(64))
        try {
            GroupState.fromBytes(dup.toBytes())
            fail("duplicate members must be refused")
        } catch (_: CryptoFailure) { }
    }

    @Test
    fun wireSplitAndSessionRestoreAreStrict() {
        try {
            Wire.split(Wire.concat(List(10) { ByteArray(1) }), maxFields = 4)
            fail("field count cap must apply")
        } catch (_: CryptoFailure) { }
        try {
            Wire.toLong(ByteArray(7))
            fail("toLong needs exactly 8 bytes")
        } catch (_: IllegalArgumentException) { }
        val bad = Wire.concat(
            ByteArray(16), ByteArray(64), ByteArray(64), ByteArray(32), byteArrayOf(1),
            Wire.longBytes(now), Wire.longBytes(-1), Wire.longBytes(0), ByteArray(0)
        )
        try {
            Session.restore(bad, MessagePolicy(), clock)
            fail("negative counter must be refused")
        } catch (_: SessionFailure) { }
    }

    @Test
    fun relayCapsTagsAndRequestsPerIp() {
        val relay = RelayServer(0, clock = clock, maxTags = 2, maxRequestsPerMinutePerIp = 1_000).also(RelayServer::start)
        try {
            val address = Address("relay", "127.0.0.1", relay.boundPort)
            assertTrue(RelayClient.put(address, ByteArray(16) { 1 }, 3600, byteArrayOf(1)))
            assertTrue(RelayClient.put(address, ByteArray(16) { 2 }, 3600, byteArrayOf(1)))
            // Una tercera tag distinta supera el limite de tags; las tags k ya ay sigen funcionando.
            assertEquals(false, RelayClient.put(address, ByteArray(16) { 3 }, 3600, byteArrayOf(1)))
            assertTrue(RelayClient.put(address, ByteArray(16) { 1 }, 3600, byteArrayOf(2)))
        } finally {
            relay.stop()
        }
    }

    @Test
    fun vaultBatchCommitsOnce() {
        val file = File.createTempFile("nexus-vault", ".bin").also { it.delete() }
        try {
            val vault = Vault(file, key)
            vault.put("a", byteArrayOf(1))
            val before = file.readBytes()
            vault.batch {
                vault.put("b", byteArrayOf(2))
                vault.put("c", byteArrayOf(3))
                assertTrue(before.contentEquals(file.readBytes()))
            }
            val reopened = Vault(file, key)
            assertEquals(2, reopened.get("b")!![0].toInt())
            assertEquals(3, reopened.get("c")!![0].toInt())
        } finally {
            file.delete()
        }
    }
}
