package org.nexus.p2p.recovery

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import org.nexus.p2p.security.CryptoFailure
import org.nexus.p2p.security.IdentityVerifier
import org.nexus.p2p.security.LocalIdentity
import org.nexus.p2p.security.Wire

class DistributedBackupTest {
    private val fast = 1 shl 10
    private val phrase = "ABCD-EFGH-JKMN-PQRS-TVWX-YZ23"

    @Test
    fun userNumberIsStableFormattedAndTiedToTheKey() {
        val identity = LocalIdentity.generate()
        val other = LocalIdentity.generate()
        val number = DistributedBackup.userNumber(identity.signingPublicKey)
        assertEquals(16, number.size)
        assertArrayEquals(number, DistributedBackup.userNumber(identity.signingPublicKey.copyOf()))
        assertFalse(number.contentEquals(DistributedBackup.userNumber(other.signingPublicKey)))
        // 8 grupos de 4 hex separados por espacio, ni mas ni menos.
        assertTrue(DistributedBackup.formatNumber(number).matches(Regex("([0-9a-f]{4} ){7}[0-9a-f]{4}")))
    }

    @Test
    fun copyDerivationIsDeterministicAndUnlinkable() {
        val identity = LocalIdentity.generate()
        val keys = DistributedBackup.deriveCopyKeys(phrase, "clave", fast)
        val again = DistributedBackup.deriveCopyKeys(phrase.lowercase(), "clave", fast)
        assertArrayEquals(keys.copyNumber, again.copyNumber)
        assertArrayEquals(keys.ownerPublicKey, again.ownerPublicKey)
        // Cambiar contraseña o frase es otra copia, con otro numero.
        assertFalse(keys.copyNumber.contentEquals(
            DistributedBackup.deriveCopyKeys(phrase, "otra", fast).copyNumber))
        assertFalse(keys.copyNumber.contentEquals(
            DistributedBackup.deriveCopyKeys(BackupManager.generatePhrase(), "clave", fast).copyNumber))
        // El numero de copia no es el numero de usuario ni sale de la identidad.
        assertFalse(keys.copyNumber.contentEquals(DistributedBackup.userNumber(identity.signingPublicKey)))
        assertFalse(keys.ownerPublicKey.contentEquals(identity.signingPublicKey))
        // La clave de la copia firma i se verifica con su publica, como toca.
        val message = Wire.ascii("peticion de prueba")
        assertTrue(IdentityVerifier.verify(keys.ownerPublicKey, message, keys.sign(message)))
        keys.wipe(); again.wipe()
    }

    @Test
    fun smallSnapshotRoundTripsFromAnySixIndices() {
        val snapshot = ByteArray(5000) { (it * 7).toByte() }
        val created = DistributedBackup.create(snapshot, phrase, "clave", epoch = 1, scryptN = fast)
        assertEquals(DistributedBackup.N, created.parts.size)
        assertArrayEquals(created.copyNumber,
            DistributedBackup.deriveCopyKeys(phrase, "clave", fast).copyNumber)
        // Indices altos, desordenados i con manifiesto: tiene k salir igual.
        val chosen = listOf(11, 9, 7, 5, 3, 1).map { created.parts[it] }
        assertArrayEquals(snapshot,
            DistributedBackup.recover(chosen, phrase, "clave", created.manifest, fast))
        // I sin manifiesto tambien, k la cabecera de cada parte va firmada.
        assertArrayEquals(snapshot,
            DistributedBackup.recover(created.parts.take(6), phrase, "clave", scryptN = fast))
    }

    @Test
    fun multiStripeSnapshotRoundTripsWithDifferentIndicesPerStripe() {
        val snapshot = ByteArray(500_000) { (it * 31 + it / 251).toByte() }
        val created = DistributedBackup.create(snapshot, phrase, "clave", epoch = 3, scryptN = fast)
        // 500000 bytes de foto son 2 franjas, 24 partes de 64 KiB de datos.
        assertEquals(2 * DistributedBackup.N, created.parts.size)
        val manifest = DistributedBackup.parseManifest(created.manifest)
        assertNotNull(manifest)
        assertEquals(2, manifest!!.stripeCount)
        assertEquals(3L, manifest.epoch)
        assertEquals(2 * DistributedBackup.N, manifest.partHashes.size)
        // Franja 0 con indices pares, franja 1 con indices impares.
        val chosen = (0 until DistributedBackup.N step 2).map { created.parts[it] } +
            (1 until DistributedBackup.N step 2).map { created.parts[DistributedBackup.N + it] }
        assertArrayEquals(snapshot,
            DistributedBackup.recover(chosen.shuffled(), phrase, "clave", created.manifest, fast))
    }

    @Test
    fun notEnoughIndicesOrWrongSecretsFail() {
        val snapshot = ByteArray(3000) { it.toByte() }
        val created = DistributedBackup.create(snapshot, phrase, "clave", epoch = 1, scryptN = fast)
        try {
            DistributedBackup.recover(created.parts.take(5), phrase, "clave", scryptN = fast); fail()
        } catch (_: CryptoFailure) {}
        // Seis partes pero solo cinco indices distintos: tampoco vale.
        try {
            DistributedBackup.recover(created.parts.take(5) + created.parts[0], phrase, "clave", scryptN = fast); fail()
        } catch (_: CryptoFailure) {}
        try {
            DistributedBackup.recover(created.parts, phrase, "otra", scryptN = fast); fail()
        } catch (_: CryptoFailure) {}
        try {
            DistributedBackup.recover(created.parts, BackupManager.generatePhrase(), "clave", scryptN = fast); fail()
        } catch (_: CryptoFailure) {}
    }

    @Test
    fun corruptAndForeignPartsAreIgnored() {
        val snapshot = ByteArray(4000) { (it * 13).toByte() }
        val created = DistributedBackup.create(snapshot, phrase, "clave", epoch = 1, scryptN = fast)
        val foreign = DistributedBackup.create(snapshot, BackupManager.generatePhrase(), "clave", epoch = 1, scryptN = fast)
        // Una parte con un byte cambiado ya no pasa ni el hash ni la firma.
        val corrupt = created.parts[0].copyOf()
        corrupt[corrupt.size - 100] = (corrupt[corrupt.size - 100].toInt() xor 1).toByte()
        assertNull(DistributedBackup.parsePart(corrupt))
        assertNotNull(DistributedBackup.parsePart(created.parts[0]))
        // Con la corrupta i las ajenas mezcladas, las buenas de sobra recuperan.
        val mixed = listOf(corrupt) + foreign.parts + created.parts.drop(1)
        assertArrayEquals(snapshot,
            DistributedBackup.recover(mixed, phrase, "clave", created.manifest, fast))
        // Pero si las corruptas dejan menos de 6 indices buenos, no ay copia.
        val mostlyCorrupt = created.parts.mapIndexed { index, part ->
            if (index < 5) part else part.copyOf().also {
                it[it.size - 100] = (it[it.size - 100].toInt() xor 1).toByte()
            }
        }
        try {
            DistributedBackup.recover(mostlyCorrupt, phrase, "clave", scryptN = fast); fail()
        } catch (_: CryptoFailure) {}
    }

    @Test
    fun newerEpochInvalidatesOlderParts() {
        val oldSnapshot = ByteArray(2000) { 1 }
        val newSnapshot = ByteArray(2500) { 2 }
        val old = DistributedBackup.create(oldSnapshot, phrase, "clave", epoch = 1, scryptN = fast)
        val new = DistributedBackup.create(newSnapshot, phrase, "clave", epoch = 2, scryptN = fast)
        assertArrayEquals(old.copyNumber, new.copyNumber)
        // Con el manifiesto nuevo, las partes viejas no valen.
        try {
            DistributedBackup.recover(old.parts, phrase, "clave", new.manifest, fast); fail()
        } catch (_: CryptoFailure) {}
        // Sin manifiesto pero con partes de la epoca nueva presentes, la vieja
        // no sirve de repuesto aunque la nueva este incompleta.
        try {
            DistributedBackup.recover(old.parts + new.parts.take(3), phrase, "clave", scryptN = fast); fail()
        } catch (_: CryptoFailure) {}
        // I la nueva completa, mezclada con la vieja, recupera la foto nueva.
        assertArrayEquals(newSnapshot,
            DistributedBackup.recover(old.parts + new.parts, phrase, "clave", scryptN = fast))
    }

    @Test
    fun tamperedManifestIsRejected() {
        val snapshot = ByteArray(1000) { it.toByte() }
        val created = DistributedBackup.create(snapshot, phrase, "clave", epoch = 1, scryptN = fast)
        val tampered = created.manifest.copyOf()
        tampered[tampered.size - 70] = (tampered[tampered.size - 70].toInt() xor 1).toByte()
        assertNull(DistributedBackup.parseManifest(tampered))
        try {
            DistributedBackup.recover(created.parts, phrase, "clave", tampered, fast); fail()
        } catch (_: CryptoFailure) {}
        // El manifiesto de otra copia tampoco cuela con estas partes.
        val foreign = DistributedBackup.create(snapshot, BackupManager.generatePhrase(), "clave", epoch = 1, scryptN = fast)
        try {
            DistributedBackup.recover(created.parts, phrase, "clave", foreign.manifest, fast); fail()
        } catch (_: CryptoFailure) {}
    }

    @Test
    fun partHeaderCarriesWhatTheGuardianNeeds() {
        val created = DistributedBackup.create(ByteArray(100) { 9 }, phrase, "clave", epoch = 7, scryptN = fast)
        val info = DistributedBackup.parsePart(created.parts[4])
        assertNotNull(info)
        assertArrayEquals(created.copyNumber, info!!.copyNumber)
        assertEquals(7L, info.epoch)
        assertEquals(0, info.stripe)
        assertEquals(4, info.index)
        assertEquals(1, info.stripeCount)
        assertEquals(64, info.partHash.size)
        assertEquals(64, info.manifestHash.size)
    }
}
