package org.nexus.p2p.messaging

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.nexus.p2p.mesh.MeshPrivacy
import org.nexus.p2p.security.KalynaGcm
import org.nexus.p2p.security.PaddingPolicy

/** Fase 5C: buckets de padding, jitter del poll y identificadores efimeros de mesh. */
class MetadataPhase5cTest {
    @Test
    fun shortPacketsShareOneBucket() {
        assertEquals(512, PaddingPolicy.bucketFor(0))
        assertEquals(512, PaddingPolicy.bucketFor(1))
        assertEquals(512, PaddingPolicy.bucketFor(100))
        assertEquals(512, PaddingPolicy.bucketFor(508))
        assertEquals(1024, PaddingPolicy.bucketFor(509))
    }

    @Test
    fun ladderAndLargeBuckets() {
        assertEquals(2048, PaddingPolicy.bucketFor(1500))
        assertEquals(16384, PaddingPolicy.bucketFor(16000))
        assertEquals(65536, PaddingPolicy.bucketFor(65532))
        assertEquals(131072, PaddingPolicy.bucketFor(65533))
        assertEquals(131072, PaddingPolicy.bucketFor(100000))
    }

    @Test
    fun bucketedCiphertextRoundTripsAndHidesExactLength() {
        val key = ByteArray(64) { it.toByte() }
        val aad = ByteArray(64)
        val short = KalynaGcm.encrypt(key, aad, "hola".toByteArray(), padBucketBytes = PaddingPolicy.bucketFor(4))
        val longer = KalynaGcm.encrypt(key, aad, ByteArray(400), padBucketBytes = PaddingPolicy.bucketFor(400))
        // Mismo tamaño en el wire para plaintexts muy distintos, y los dos sigen abriendo
        // con el lector sin cambiar (prefijo de lonjitud + padding de ceros).
        assertEquals(short.ciphertextAndTag.size, longer.ciphertextAndTag.size)
        assertEquals(512 + 64, short.ciphertextAndTag.size)
        assertEquals("hola", String(KalynaGcm.decrypt(key, aad, short)))
        assertEquals(400, KalynaGcm.decrypt(key, aad, longer).size)
    }

    @Test
    fun pollDelayStaysInRangeAndVaries() {
        assertEquals(PollPolicy.MIN_DELAY_MS, PollPolicy.nextDelayMillis(0.0))
        assertTrue(PollPolicy.nextDelayMillis(0.999) < PollPolicy.MAX_DELAY_MS)
        assertTrue(PollPolicy.nextDelayMillis(0.5) in PollPolicy.MIN_DELAY_MS until PollPolicy.MAX_DELAY_MS)
        assertTrue(PollPolicy.nextDelayMillis(0.25) < PollPolicy.nextDelayMillis(0.75))
    }

    @Test
    fun ephemeralIdsAreStableWithinSessionAndUnlinkableAcross() {
        val id = ByteArray(8) { 7 }
        val saltA = ByteArray(16) { 1 }
        val saltB = ByteArray(16) { 2 }
        assertArrayEquals(MeshPrivacy.ephemeralId(id, saltA), MeshPrivacy.ephemeralId(id, saltA))
        assertFalse(MeshPrivacy.ephemeralId(id, saltA).contentEquals(MeshPrivacy.ephemeralId(id, saltB)))
        assertFalse(MeshPrivacy.ephemeralId(id, saltA).contentEquals(id))
    }

    @Test
    fun tagProofOnlyMatchesTheRealTag() {
        val tag = ByteArray(16) { 3 }
        val other = ByteArray(16) { 4 }
        val salt = ByteArray(16) { 9 }
        assertArrayEquals(MeshPrivacy.tagProof(tag, salt), MeshPrivacy.tagProof(tag, salt))
        assertFalse(MeshPrivacy.tagProof(tag, salt).contentEquals(MeshPrivacy.tagProof(other, salt)))
        assertFalse(MeshPrivacy.tagProof(tag, salt).contentEquals(tag))
    }
}
