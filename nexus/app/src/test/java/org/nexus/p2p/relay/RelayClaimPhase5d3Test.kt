package org.nexus.p2p.relay

import java.io.DataInputStream
import java.io.DataOutputStream
import java.net.InetSocketAddress
import java.net.Socket
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.nexus.p2p.security.LocalIdentity
import org.nexus.p2p.security.Wire
import org.nexus.p2p.transport.Address
import org.nexus.p2p.transport.Frames
import org.nexus.p2p.transport.RelayClient

/** Fase 5D3: claims no enlazables ante el rele, sin perder deposito/lectura/borrado. */
class RelayClaimPhase5d3Test {
    private var now = 1_800_000_000_000L
    private val clock: () -> Long = { now }

    private fun rawCall(a: Address, request: ByteArray): ByteArray =
        Socket().use { socket ->
            socket.connect(InetSocketAddress(a.host, a.port), 4000)
            socket.soTimeout = 4000
            Frames.write(DataOutputStream(socket.getOutputStream().buffered()), request)
            Frames.read(DataInputStream(socket.getInputStream().buffered()))!!
        }

    @Test
    fun claimKeyIsUnlinkableAcrossMailboxesAndFromIdentity() {
        val owner = LocalIdentity.generate()
        val tagA = ByteArray(16) { 1 }
        val tagB = ByteArray(16) { 2 }
        val keyA = owner.relayClaimKey(tagA)
        val keyB = owner.relayClaimKey(tagB)
        // Ni la identidad ni la clave de otro buzon: el rele no puede enlazar.
        assertFalse(keyA.signingPublicKey.contentEquals(owner.signingPublicKey))
        assertFalse(keyA.signingPublicKey.contentEquals(keyB.signingPublicKey))
        // Determinista: el dueño la re-deriba tras reiniciar, sin guardar nada.
        assertTrue(keyA.signingPublicKey.contentEquals(owner.relayClaimKey(tagA).signingPublicKey))
        // Otra identidad no deriba la misma clave para la misma etiqueta.
        val other = LocalIdentity.generate()
        assertFalse(keyA.signingPublicKey.contentEquals(other.relayClaimKey(tagA).signingPublicKey))
    }

    @Test
    fun putClaimFetchDeleteWorkWithEphemeralKeyOnly() {
        val relay = RelayServer(0, clock = clock).also(RelayServer::start)
        try {
            val a = Address("relay", "127.0.0.1", relay.boundPort)
            val owner = LocalIdentity.generate()
            val tag = ByteArray(16) { 7 }
            val claimKey = owner.relayClaimKey(tag)
            assertTrue(RelayClient.put(a, tag, 3600, byteArrayOf(4, 2)))
            assertTrue(RelayClient.claim(a, tag, claimKey.signingPublicKey, now + 86_400_000, claimKey::sign))
            // Ni sikiera la identidad de verdad puede leer: solo la efimera.
            assertNull(RelayClient.fetch2(a, tag, 0, 65_536, now, owner::sign))
            val page = RelayClient.fetch2(a, tag, 0, 65_536, now, claimKey::sign)!!
            assertEquals(1, page.blobs.size)
            assertTrue(page.blobs[0].second.contentEquals(byteArrayOf(4, 2)))
            assertEquals(1, RelayClient.delete2(a, tag, listOf(page.blobs[0].first), now, claimKey::sign))
            assertTrue(RelayClient.fetch2(a, tag, 0, 65_536, now, claimKey::sign)!!.blobs.isEmpty())
        } finally { relay.stop() }
    }

    @Test
    fun v2IdentityClaimFetchDeleteAreRejected() {
        val relay = RelayServer(0, clock = clock).also(RelayServer::start)
        try {
            val a = Address("relay", "127.0.0.1", relay.boundPort)
            val owner = LocalIdentity.generate()
            val tag = ByteArray(16) { 9 }
            // Claim v2 a mano: opcode 4, kind, identidad en claro, dominio v2.
            val relayId = Wire.utf8("127.0.0.1:${relay.boundPort}")
            val expiry = now + 86_400_000
            val signed = Wire.concat(
                Wire.ascii("NEXUS/v2/relay-claim"), tag, byteArrayOf(0),
                owner.signingPublicKey, Wire.longBytes(expiry), relayId
            )
            val claimV2 = byteArrayOf(4) + tag + byteArrayOf(0) + owner.signingPublicKey +
                Wire.longBytes(expiry) + byteArrayOf(relayId.size.toByte()) + relayId + owner.sign(signed)
            assertEquals(1, rawCall(a, claimV2)[0].toInt())
            assertEquals(1, rawCall(a, byteArrayOf(5) + tag + ByteArray(64))[0].toInt())
            assertEquals(1, rawCall(a, byteArrayOf(6) + tag + ByteArray(64))[0].toInt())
        } finally { relay.stop() }
    }

    @Test
    fun twoMailboxesOfSameOwnerLookUnrelatedToRelay() {
        val relay = RelayServer(0, clock = clock).also(RelayServer::start)
        try {
            val a = Address("relay", "127.0.0.1", relay.boundPort)
            val owner = LocalIdentity.generate()
            val tags = listOf(ByteArray(16) { 11 }, ByteArray(16) { 12 })
            val owners = tags.map { tag ->
                val key = owner.relayClaimKey(tag)
                assertTrue(RelayClient.claim(a, tag, key.signingPublicKey, now + 86_400_000, key::sign))
                key.signingPublicKey
            }
            assertFalse(owners[0].contentEquals(owners[1]))
            assertFalse(owners.any { it.contentEquals(owner.signingPublicKey) })
        } finally { relay.stop() }
    }
}
