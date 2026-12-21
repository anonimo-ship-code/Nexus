package org.nexus.p2p.mesh

import java.io.ByteArrayOutputStream
import java.io.DataInputStream
import java.io.DataOutputStream
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicReference
import org.nexus.p2p.security.Wire
import org.nexus.p2p.transport.Frames

enum class MeshMode {
    /** Bluetooth network disabled. */
    OFF,
    /** Uses the mesh for the user's own messages only; stores nothing from others. */
    ENDPOINT,
    /** Also carries encrypted messages of other people (opt-in, automatic, quota-limited). */
    RELAY
}

/**
 * Store-and-forward node for the Bluetooth mesh. It handles opaque, already end-to-end encrypted frames
 * labelled with the same rotating 16-byte tags used by internet relays, so it never learns who talks to whom.
 *
 * Two nodes that meet run [session]: they swap inventories, request what they lack and exchange blobs.
 * - A blob whose tag belongs to us ([interestTags]) is handed to [deliver] and consumed.
 * - A relaying node also keeps blobs of others (hop-limited, TTL-limited, quota-limited) and passes them on.
 * - A non-relaying node only ever shares the blobs it published itself.
 * The transport (Bluetooth, or sockets in tests) only has to provide a pair of streams.
 */
class MeshNode(
    private val interestTags: () -> Collection<ByteArray>,
    private val deliver: (ByteArray) -> Boolean,
    private val clock: () -> Long = System::currentTimeMillis,
    private val maxRelayedBlobs: Int = 512,
    private val maxRelayedBytes: Long = 16L * 1024 * 1024
) {
    @Volatile var relaying = false

    private class Entry(val id: ByteArray, val tag: ByteArray, val blob: ByteArray, val expiresAt: Long, val hops: Int, val own: Boolean)
    /** Inventory record as seen on the wire in v2: salted hashes, never the real tag/id. */
    private class Record(val tagProof: ByteArray, val ephemeralId: ByteArray, val ttlSeconds: Int, val hops: Int)

    private val store = LinkedHashMap<String, Entry>()
    private val seen = LinkedHashMap<String, Long>()
    private var relayedBytes = 0L
    private var relayedCount = 0

    /** Blobs of other people currently carried, and their total size. */
    @Synchronized fun carried(): Pair<Int, Long> = relayedCount to relayedBytes

    /** Queues one of our own outgoing frames for the mesh. Idempotent. */
    @Synchronized fun publish(tag: ByteArray, ttlSeconds: Int, frame: ByteArray): Boolean {
        if (frame.size > MAX_BLOB_BYTES || tag.size != 16) return false
        purge()
        val id = idOf(tag, frame)
        val key = Wire.hex(id)
        if (store.containsKey(key)) return true
        if (store.values.count { it.own } >= MAX_OWN_BLOBS) return false
        store[key] = Entry(id, tag.copyOf(), frame.copyOf(), clock() + minOf(ttlSeconds, MAX_TTL_SECONDS) * 1000L, 0, true)
        return true
    }

    /**
     * One synchronisation with a peer. Blocking; symmetric (both sides run the same code).
     * Writes go through their own thread: on a real Bluetooth link both phones may have megabytes to send
     * at once, and if each blocked in write() waiting for the other to read, the session would deadlock.
     */
    fun session(input: DataInputStream, output: DataOutputStream) {
        val writer = AsyncWriter(output)
        var finished = false
        try {
            finished = run(input, writer)
        } finally {
            writer.close(wait = finished)
        }
        writer.failure()?.let { throw it }
    }

    private class AsyncWriter(private val output: DataOutputStream) {
        private val executor = Executors.newSingleThreadExecutor { r -> Thread(r, "nexus-mesh-writer").apply { isDaemon = true } }
        private val error = AtomicReference<Throwable?>(null)

        fun send(data: ByteArray) {
            executor.execute {
                if (error.get() == null) try { Frames.write(output, data) } catch (t: Throwable) { error.set(t) }
            }
        }

        /** [wait]: let queued data drain (normal end). Otherwise drop it (peer misbehaved or went away). */
        fun close(wait: Boolean) {
            executor.shutdown()
            if (wait) executor.awaitTermination(20, TimeUnit.SECONDS) else executor.shutdownNow()
        }

        fun failure(): Throwable? = error.get()
    }

    /** The protocol itself. Returns true only if every phase completed. */
    private fun run(input: DataInputStream, output: AsyncWriter): Boolean {
        // Phase 5C (mesh v2): fresh session salt, no relay-role announcement,
        // and an inventory of salted hashes instead of real tags/ids. A v1
        // peer is refused: accepting it would reopen the inventory leak,
        // since an attacker would simply present as v1.
        val mySalt = ByteArray(MeshPrivacy.SALT_BYTES).also(SecureRandom()::nextBytes)
        output.send(byteArrayOf(HELLO, VERSION, 0) + mySalt)
        val hello = receive(input, 3 + MeshPrivacy.SALT_BYTES) ?: return false
        if (hello.size < 3 + MeshPrivacy.SALT_BYTES || hello[0] != HELLO || hello[1] != VERSION) return false
        val peerSalt = hello.copyOfRange(3, 3 + MeshPrivacy.SALT_BYTES)

        // 1. Inventory (capped and shuffled: no full store, no age order)
        val shared = synchronized(this) { purge(); store.values.filter { shareable(it) }.shuffled().take(MAX_INVENTORY) }
        val inventory = ByteArrayOutputStream()
        inventory.write(INVENTORY.toInt())
        val now = clock()
        for (e in shared) {
            inventory.write(MeshPrivacy.tagProof(e.tag, mySalt)); inventory.write(MeshPrivacy.ephemeralId(e.id, mySalt))
            inventory.write(Wire.intBytes(((e.expiresAt - now) / 1000).toInt().coerceAtLeast(1)))
            inventory.write(e.hops)
        }
        output.send(inventory.toByteArray())
        val peerInventory = parseInventory(receive(input, 1 + MAX_INVENTORY * RECORD_BYTES) ?: return false)

        // 2. Request what we lack and may use. We recognise our own
        // mailboxes by their salted proof; a relaying node asks blindly
        // (bounded by MAX_WANT and the per-session store cap) because the
        // real tag is only revealed with blobs it actually receives.
        val interest = interestTags().map(Wire::hex).toSet()
        val interestProofs = interestTags().map { Wire.hex(MeshPrivacy.tagProof(it, peerSalt)) }.toSet()
        val wanted = peerInventory.distinctBy { Wire.hex(it.ephemeralId) }
            .filter { r -> Wire.hex(r.tagProof) in interestProofs || relaying }
            .sortedByDescending { Wire.hex(it.tagProof) in interestProofs }
            .take(MAX_WANT)
        output.send(byteArrayOf(WANT) + wanted.fold(ByteArray(0)) { acc, r -> acc + r.ephemeralId })
        val peerWant = receive(input, 1 + MAX_WANT * 8) ?: return false
        if (peerWant.isEmpty() || peerWant[0] != WANT || (peerWant.size - 1) % 8 != 0) return false

        // 3. Send what the peer asked for
        val outgoing = ArrayList<ByteArray>()
        var budget = MAX_SESSION_BYTES
        synchronized(this) {
            val asked = HashSet<String>()
            val byEphemeral = shared.associateBy { Wire.hex(MeshPrivacy.ephemeralId(it.id, mySalt)) }
            for (i in 1 until minOf(peerWant.size, 1 + 8 * MAX_WANT) step 8) {
                val key = Wire.hex(peerWant.copyOfRange(i, i + 8))
                if (!asked.add(key)) continue
                val e = byEphemeral[key] ?: continue
                if (!shareable(e) || e.blob.size > budget) continue
                budget -= e.blob.size
                outgoing += Wire.concat(e.tag, Wire.intBytes(((e.expiresAt - clock()) / 1000).toInt().coerceAtLeast(1)), byteArrayOf(e.hops.toByte()), e.blob)
            }
        }
        output.send(byteArrayOf(BLOBS) + Wire.concat(outgoing))

        // 4. Receive
        val blobs = receive(input, MAX_SESSION_BYTES + 64 * 1024) ?: return false
        if (blobs.isEmpty() || blobs[0] != BLOBS) return false
        val wantedEphemeral = wanted.map { Wire.hex(it.ephemeralId) }.toSet()
        var received = 0
        var stored = 0
        for (item in Wire.split(blobs.copyOfRange(1, blobs.size))) {
            val f = Wire.split(item)
            if (f.size != 4 || f[0].size != 16 || f[1].size != 4 || f[2].size != 1) continue
            val blob = f[3]
            if (blob.isEmpty() || blob.size > MAX_BLOB_BYTES) continue
            received += blob.size
            if (received > MAX_SESSION_BYTES) break
            val id = idOf(f[0], blob) // binds tag and content: a relabelled copy is a different message
            val key = Wire.hex(id)
            // The blob must be the one advertised under this ephemeral id;
            // anything else (including relabelled copies) is ignored.
            if (Wire.hex(MeshPrivacy.ephemeralId(id, peerSalt)) !in wantedEphemeral) continue
            if (synchronized(this) { store.containsKey(key) || seen.containsKey(key) }) continue
            val tagHex = Wire.hex(f[0])
            val ttl = Wire.toInt(f[1]).coerceIn(1, MAX_TTL_SECONDS)
            val hops = f[2][0].toInt() and 0xff
            if (tagHex in interest) {
                markSeen(key)
                try { deliver(blob) } catch (_: Exception) { }
            } else if (relaying && hops < MAX_HOPS && stored < MAX_STORED_PER_SESSION) {
                if (storeRelayed(Entry(id, f[0], blob, clock() + ttl * 1000L, hops + 1, false))) stored++
            }
        }
        output.send(byteArrayOf(BYE))
        return true
    }

    @Synchronized private fun shareable(e: Entry) = e.own || (relaying && e.hops < MAX_HOPS)

    @Synchronized private fun markSeen(key: String) {
        seen[key] = clock() + MAX_TTL_SECONDS * 1000L
        while (seen.size > MAX_SEEN) seen.remove(seen.keys.first())
    }

    @Synchronized private fun storeRelayed(e: Entry): Boolean {
        val key = Wire.hex(e.id)
        if (store.containsKey(key)) return false
        if (relayedCount >= maxRelayedBlobs || relayedBytes + e.blob.size > maxRelayedBytes) return false
        // One tag (one mailbox) cannot hog the store, and one encounter cannot fill it.
        if (store.values.count { !it.own && it.tag.contentEquals(e.tag) } >= MAX_RELAYED_PER_TAG) return false
        store[key] = e
        relayedCount++
        relayedBytes += e.blob.size
        return true
    }

    /** Forgets everything carried for others (used when the user leaves the relay role). */
    @Synchronized fun clearRelayed() {
        store.values.removeAll { !it.own }
        relayedCount = 0
        relayedBytes = 0
    }

    private fun purge() {
        val now = clock()
        val it = store.entries.iterator()
        while (it.hasNext()) {
            val e = it.next().value
            if (e.expiresAt <= now) {
                it.remove()
                if (!e.own) { relayedCount--; relayedBytes -= e.blob.size }
            }
        }
        seen.values.removeAll { it <= now }
    }

    private fun parseInventory(frame: ByteArray): List<Record> {
        if (frame.isEmpty() || frame[0] != INVENTORY || (frame.size - 1) % RECORD_BYTES != 0) return emptyList()
        return (1 until frame.size step RECORD_BYTES).take(MAX_INVENTORY).map { i ->
            Record(
                frame.copyOfRange(i, i + 16), frame.copyOfRange(i + 16, i + 24),
                Wire.toInt(frame.copyOfRange(i + 24, i + 28)), frame[i + 28].toInt() and 0xff
            )
        }
    }

    /** Every phase has its own size limit, so a hostile peer cannot make us allocate megabytes for a 16-byte message. */
    private fun receive(input: DataInputStream, max: Int): ByteArray? = Frames.read(input, max)

    companion object {
        const val VERSION: Byte = 2
        const val MAX_HOPS = 8
        const val MAX_TTL_SECONDS = 24 * 3600
        const val MAX_BLOB_BYTES = 128 * 1024
        const val MAX_SESSION_BYTES = 2 * 1024 * 1024
        private const val MAX_INVENTORY = 128
        private const val MAX_WANT = 128
        private const val MAX_OWN_BLOBS = 1024
        const val MAX_STORED_PER_SESSION = 64
        const val MAX_RELAYED_PER_TAG = 32
        private const val MAX_SEEN = 8192
        private const val RECORD_BYTES = 29
        private const val HELLO: Byte = 1
        private const val INVENTORY: Byte = 2
        private const val WANT: Byte = 3
        private const val BLOBS: Byte = 4
        private const val BYE: Byte = 5

        fun idOf(tag: ByteArray, blob: ByteArray): ByteArray =
            MessageDigest.getInstance("SHA-256").run { update(tag); digest(blob).copyOf(8) }
    }
}
