package org.nexus.desktop

import java.io.File
import java.nio.file.Files
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import org.nexus.p2p.relay.RelayServer
import org.nexus.p2p.security.CryptoFailure

/** Fase D1: vault de desktop (master key con contraseña) + intercambio conpatible con Android. */
class DesktopPhaseD1Test {

    private fun tempDir(): File = Files.createTempDirectory("nexus-desktop-test").toFile()

    @Test
    fun vaultOpensWithRightPasswordOnly() {
        val dir = tempDir()
        val first = DesktopEngine.open(dir, "correct horse battery".toCharArray())
        val fingerprint = first.messenger.myFingerprint
        val reopened = DesktopEngine.open(dir, "correct horse battery".toCharArray())
        assertEquals(fingerprint, reopened.messenger.myFingerprint)
        try {
            DesktopEngine.open(dir, "wrong password".toCharArray())
            fail("wrong password must not open the vault")
        } catch (expected: CryptoFailure) {
            // lo esperao
        }
    }

    @Test
    fun twoDesktopIdentitiesExchangeViaRelay() {
        val relayDir = tempDir()
        val relay = RelayServer(0, relayDir)
        relay.start()
        try {
            val port = relay.boundPort
            assertTrue("relay must bind an ephemeral port", port > 0)
            val alice = DesktopEngine.open(tempDir(), "alice-password".toCharArray())
            val bob = DesktopEngine.open(tempDir(), "bob-password".toCharArray())
            for ((engine, alias) in listOf(alice to "Alice", bob to "Bob")) {
                val s = engine.messenger.settings()
                engine.messenger.updateSettings(alias, 0, listOf("127.0.0.1:$port"), s.extraAddresses)
            }
            // Intercambio Card v2 esactamente igual k con Android (en forma de texto).
            val bobContact = alice.messenger.addContact(bob.messenger.myCard().toText())
            val aliceContact = bob.messenger.addContact(alice.messenger.myCard().toText())
            alice.start(); bob.start()
            try {
                alice.messenger.send(bobContact.id, "hola desde escritorio")
                val deadline = System.currentTimeMillis() + 30_000
                var received: String? = null
                while (System.currentTimeMillis() < deadline && received == null) {
                    received = bob.messenger.conversation(aliceContact.id)
                        .firstOrNull { !it.outgoing }?.text
                    if (received == null) Thread.sleep(250)
                }
                assertEquals("hola desde escritorio", received)
            } finally {
                alice.stop(); bob.stop()
            }
        } finally {
            relay.stop()
        }
    }
}
