package org.nexus.p2p.recovery

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.fail
import org.junit.Test
import org.nexus.p2p.relay.RelayServer
import org.nexus.p2p.security.CryptoFailure
import org.nexus.p2p.transport.Address
import java.util.Random

class RecoveryTest {
    private val fast = BackupManager.Params(k = 3, n = 5, scryptN = 1 shl 10)

    @Test
    fun anyKOfNSharesRebuildTheData() {
        val data = ByteArray(1000) { (it * 31).toByte() }
        val shares = ErasureCoding.encode(data, 3, 5)
        val subsets = listOf(listOf(0, 1, 2), listOf(2, 3, 4), listOf(0, 2, 4), listOf(1, 3, 4))
        for (subset in subsets) {
            val rebuilt = ErasureCoding.decode(subset.associateWith { shares[it] }, 3, data.size)
            assertArrayEquals(data, rebuilt)
        }
    }

    @Test
    fun randomSizesAndParametersRoundTrip() {
        val random = Random(7)
        repeat(30) {
            val k = 1 + random.nextInt(6)
            val n = k + random.nextInt(5)
            val data = ByteArray(random.nextInt(500)).also(random::nextBytes)
            val shares = ErasureCoding.encode(data, k, n)
            val chosen = (0 until n).shuffled(random).take(k).associateWith { shares[it] }
            assertArrayEquals(data, ErasureCoding.decode(chosen, k, data.size))
        }
    }

    @Test
    fun backupNeedsPhrasePasswordAndEnoughShares() {
        val snapshot = ByteArray(5000) { it.toByte() }
        val phrase = BackupManager.generatePhrase()
        val shares = BackupManager.createShares(snapshot, phrase, "clave", fast)

        assertArrayEquals(snapshot, BackupManager.recover(listOf(shares[4], shares[1], shares[2]), phrase, "clave"))
        try { BackupManager.recover(shares.take(2), phrase, "clave"); fail() } catch (_: CryptoFailure) {}
        try { BackupManager.recover(shares, phrase, "otra"); fail() } catch (_: CryptoFailure) {}
        try { BackupManager.recover(shares, BackupManager.generatePhrase(), "clave"); fail() } catch (_: CryptoFailure) {}
    }

    @Test
    fun fragmentsTravelThroughRelaysAndAreCollectedWithTheSurvivors() {
        val relays = (1..3).map { RelayServer(0).also(RelayServer::start) }
        val addresses = relays.map { Address("relay", "127.0.0.1", it.boundPort) }
        val snapshot = ByteArray(3000) { (it * 5).toByte() }
        val phrase = BackupManager.generatePhrase()

        val shares = BackupManager.createShares(snapshot, phrase, "pw", fast)
        assertEquals(5, BackupManager.distribute(shares, phrase, addresses))

        relays[0].stop() // un boluntario desaparece: se pierden los shares 0 y 3, sobreviben 3 de 5
        val collected = BackupManager.collect(phrase, addresses)
        assertArrayEquals(snapshot, BackupManager.recover(collected, phrase, "pw"))
        relays.forEach(RelayServer::stop)
    }
}
