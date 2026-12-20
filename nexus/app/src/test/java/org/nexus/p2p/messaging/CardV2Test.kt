package org.nexus.p2p.messaging

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import org.nexus.p2p.security.CryptoFailure
import org.nexus.p2p.security.LocalIdentity
import org.nexus.p2p.security.Wire
import org.nexus.p2p.session.HybridHandshake
import org.nexus.p2p.storage.Vault

class CardV2Test {
    private var now = 1_800_000_000_000L
    private val clock: () -> Long = { now }
    private val key = ByteArray(64) { it.toByte() }

    private fun messenger(alias: String): Messenger {
        val m = Messenger(Vault(null, key), { listOf("127.0.0.1") }, clock)
        m.updateSettings(alias, 0, emptyList(), emptyList())
        return m
    }

    private fun issued(
        identity: LocalIdentity, alias: String = "Bob",
        addresses: List<String> = listOf("relay:relay.example.org:9000"),
        generation: Long = 1, issuedAt: Long = now, expiresAt: Long = now + 30L * 24 * 3600 * 1000
    ): ContactCard = ContactCard.issue(
        alias, HybridHandshake.createPrekeys(identity, clock = clock).bundle, addresses,
        issuedAt, expiresAt, generation, identity::sign
    )

    @Test
    fun v2CardRoundTripsWithSignedAliasAndRoutes() {
        val card = issued(LocalIdentity.generate())
        assertTrue(card.toText().startsWith("nexus2:"))
        assertTrue(card.toQrText().startsWith("NEXUS2:"))
        val back = ContactCard.fromAnyText(card.toQrText())
        assertEquals(2, back.version)
        assertEquals("Bob", back.alias)
        assertEquals(card.addresses, back.addresses)
        assertEquals(1L, back.generation)
        assertEquals(card.contactId, ContactCard.fromAnyText(card.toText()).contactId)
    }

    @Test
    fun tamperedAliasOrAddressInvalidatesTheCard() {
        val card = issued(LocalIdentity.generate())
        val f = Wire.split(card.toBytes())
        val badAlias = Wire.concat(f[0], Wire.utf8("Mallory"), f[2], f[3], f[4], f[5], f[6], f[7])
        try { ContactCard.fromBytes(badAlias); fail("tampered alias must be rejected") }
        catch (_: CryptoFailure) { }
        val badRoute = Wire.concat(
            f[0], f[1], f[2], Wire.concat(listOf(Wire.utf8("relay:evil.example.org:9000"))),
            f[4], f[5], f[6], f[7]
        )
        try { ContactCard.fromBytes(badRoute); fail("tampered route must be rejected") }
        catch (_: CryptoFailure) { }
    }

    @Test
    fun olderGenerationAndExpiredCardsAreRejected() {
        val alice = messenger("Alice"); val bobIdentity = LocalIdentity.generate()
        alice.addContact(issued(bobIdentity, generation = 2).toText())
        try {
            alice.addContact(issued(bobIdentity, alias = "Bob viejo", generation = 1).toText())
            fail("older generation must be rejected")
        } catch (_: IllegalArgumentException) { }
        assertEquals("Bob", alice.contacts().single().alias)

        val carolIdentity = LocalIdentity.generate()
        try {
            alice.addContact(issued(carolIdentity, issuedAt = now - 31L * 24 * 3600 * 1000, expiresAt = now - 1).toText())
            fail("expired card must be rejected")
        } catch (_: IllegalArgumentException) { }
    }

    @Test
    fun legacyV1CardNeverReplacesV2() {
        val alice = messenger("Alice"); val bobIdentity = LocalIdentity.generate()
        val v2 = issued(bobIdentity)
        alice.addContact(v2.toText())
        val legacy = ContactCard("Mallory", v2.bundle, listOf("relay:evil.example.org:9000"))
        assertTrue(legacy.toText().startsWith("nexus1:"))
        try {
            alice.addContact(legacy.toText())
            fail("v1 must not replace v2")
        } catch (_: IllegalArgumentException) { }
        assertEquals("Bob", alice.contacts().single().alias)
        assertEquals(v2.addresses, alice.contacts().single().card.addresses)
    }

    @Test
    fun aliasOrRouteChangeSuspendsVerifiedAndWarns() {
        val alice = messenger("Alice"); val bobIdentity = LocalIdentity.generate()
        val changed = ArrayList<String>()
        alice.listener = object : MessengerListener {
            override fun onContactCardChanged(contactId: String, alias: String) { changed += alias }
        }
        val first = alice.addContact(issued(bobIdentity, generation = 1).toText())
        alice.setVerified(first.id, true)
        alice.addContact(issued(bobIdentity, alias = "Roberto", generation = 2).toText())
        val contact = alice.contacts().single()
        assertEquals("Roberto", contact.alias)
        assertFalse(contact.verified)
        assertEquals(listOf("Roberto"), changed)
    }

    @Test
    fun privateAddressesNeedExplicitConfirmation() {
        val alice = messenger("Alice"); val bobIdentity = LocalIdentity.generate()
        val card = issued(bobIdentity, addresses = listOf("tcp:192.168.1.50:7777", "tcp:127.0.0.1:7777"))
        assertEquals(2, card.privateAddresses.size)
        try {
            alice.addContact(card.toText(), allowPrivateAddresses = false)
            fail("private addresses must need confirmation")
        } catch (e: IllegalArgumentException) {
            assertTrue(e.message!!.startsWith("PRIVATE_ADDRESSES:"))
        }
        assertTrue(alice.contacts().isEmpty())
        alice.addContact(card.toText(), allowPrivateAddresses = true)
        assertEquals(1, alice.contacts().size)
    }

    @Test
    fun myCardIsV2AndGenerationOnlyMovesWhenContentChanges() {
        val bob = messenger("Bob")
        val first = bob.myCard()
        assertEquals(2, first.version)
        assertEquals(first.generation, bob.myCard().generation)
        bob.updateSettings("Roberto", 0, emptyList(), emptyList())
        val renamed = bob.myCard()
        assertEquals(first.generation + 1, renamed.generation)
        assertEquals("Roberto", ContactCard.fromAnyText(renamed.toText()).alias)
    }
}

