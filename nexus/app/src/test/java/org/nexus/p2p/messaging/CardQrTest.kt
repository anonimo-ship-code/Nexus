package org.nexus.p2p.messaging

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.nexus.p2p.security.LocalIdentity
import org.nexus.p2p.session.HybridHandshake
import java.util.Random

class CardQrTest {
    @Test
    fun base45MatchesRfc9285Vectors() {
        assertEquals("BB8", Base45.encode("AB".toByteArray()))
        assertEquals("%69 VD92EX0", Base45.encode("Hello!!".toByteArray()))
        assertEquals("QED8WEX0", Base45.encode("ietf!".toByteArray()))
        assertEquals("ietf!", String(Base45.decode("QED8WEX0")))
    }

    @Test
    fun base45RoundTripsRandomData() {
        val random = Random(3)
        repeat(100) {
            val data = ByteArray(random.nextInt(300)).also(random::nextBytes)
            assertArrayEquals(data, Base45.decode(Base45.encode(data)))
        }
    }

    @Test
    fun aFullCardFitsInOneQrCodeAndSurvivesTheRoundTrip() {
        val identity = LocalIdentity.generate()
        val card = ContactCard.issue(
            "Alice", HybridHandshake.createPrekeys(identity, clock = { 1_800_000_000_000L }).bundle,
            listOf("tcp:192.168.100.200:7777", "tcp:mi.dominio.example.org:7777", "relay:relay.example.org:9000"),
            issuedAtMillis = 1_800_000_000_000L, expiresAtMillis = 1_800_000_000_000L + 30L * 24 * 3600 * 1000,
            generation = 1, sign = identity::sign
        )
        val text = card.toQrText()
        // La version 40 del QR, con correccion de errores L, coje 4296 caracteres alfanumericos.
        assertTrue("QR text too long: ${text.length}", text.length <= 4296)
        println("QR text length: ${text.length}")
        assertTrue(text.all { it.isUpperCase() || it.isDigit() || it in " $%*+-./:" })

        val back = ContactCard.fromAnyText(text)
        assertEquals(card.contactId, back.contactId)
        assertEquals(card.addresses, back.addresses)
        assertEquals("Alice", back.alias)
        assertEquals(card.contactId, ContactCard.fromAnyText(card.toText()).contactId) // la forma pegada sige funcionando
    }
}
