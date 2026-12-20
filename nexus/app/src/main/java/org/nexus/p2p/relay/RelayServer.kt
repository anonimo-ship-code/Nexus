package org.nexus.p2p.relay

import java.io.DataInputStream
import java.io.DataOutputStream
import java.io.File
import java.net.ServerSocket
import java.net.Socket
import java.security.MessageDigest
import java.util.concurrent.Executors
import org.nexus.p2p.security.IdentityVerifier
import org.nexus.p2p.security.Wire
import org.nexus.p2p.transport.Frames
import org.nexus.p2p.transport.RelayClient

/**
 * Opaque store-and-forward node, protocol v2 (phase 1A).
 *
 * PUT stays unauthenticated (anyone may drop a blob in a mailbox), but reading
 * and deleting require a signed CLAIM of ownership: FETCH2 is non-destructive
 * and paged by sequence cursor, DELETE2 removes only the sequences the owner
 * confirms after persisting them. The destructive v1 GET is dead; the v1
 * FETCH only serves unclaimed tags (backup fragments).
 *
 * Inbox claims (kind 0) are verifiable: tag must be the inbox tag derived
 * from the owner key, and a valid inbox claim overrides any session claim on
 * that tag, so holding someone's contact card is not enough to squat or
 * drain their inbox. Session claims (kind 1) are first-come until expiry.
 *
 * The relay learns which tags belong to an identity; anonymity against the
 * relay is a later phase. It never learns keys or plaintext.
 */
class RelayServer(
    private val port: Int,
    private val dir: File? = null,
    private val maxTtlSeconds: Int = 90 * 24 * 3600,
    private val maxBlobBytes: Int = 8 * 1024 * 1024,
    private val maxPerTag: Int = 256,
    private val maxTotalBytes: Long = 256L * 1024 * 1024,
    private val clock: () -> Long = System::currentTimeMillis,
    /** Public "host:port" of this relay; when set, signed requests must name it. */
    private val relayId: String = ""
) {
    private class Blob(val seq: Long, val expiresAt: Long, val data: ByteArray, val file: File?)
    private class Claim(val owner: ByteArray, val expiresAt: Long, val inbox: Boolean)

    private val boxes = HashMap<String, ArrayList<Blob>>()
    private val claims = HashMap<String, Claim>()
    private val usedNonces = HashMap<String, Long>()
    private var totalBytes = 0L
    private var sequence = 0L
    private var server: ServerSocket? = null
    private val pool = Executors.newCachedThreadPool { r -> Thread(r, "nexus-relay").apply { isDaemon = true } }
    val boundPort: Int get() = server?.localPort ?: 0

    @Synchronized fun start() {
        if (server != null) return
        dir?.let { loadFromDisk(it) }
        val s = ServerSocket(port)
        server = s
        pool.execute {
            while (!s.isClosed) {
                val socket = try { s.accept() } catch (_: Exception) { break }
                pool.execute { serve(socket) }
            }
        }
    }

    @Synchronized fun stop() {
        server?.close()
        server = null
    }

    private fun serve(socket: Socket) {
        socket.use {
            try {
                socket.soTimeout = 15_000
                val input = DataInputStream(socket.getInputStream().buffered())
                val output = DataOutputStream(socket.getOutputStream().buffered())
                while (true) {
                    val request = Frames.read(input, maxBlobBytes + 4096) ?: break
                    Frames.write(output, handle(request))
                }
            } catch (_: Exception) {
            }
        }
    }

    @Synchronized private fun handle(request: ByteArray): ByteArray {
        purge()
        if (request.size < 17) return byteArrayOf(1)
        val tagBytes = request.copyOfRange(1, 17)
        val tag = Wire.hex(tagBytes)
        return when (request[0]) {
            RelayClient.PUT -> put(tag, request)
            // v1 destructive GET is dead: it must never drain a mailbox again.
            RelayClient.GET -> byteArrayOf(2)
            RelayClient.FETCH -> {
                // v1 unauthenticated fetch only for unclaimed tags (backups).
                if (claims.containsKey(tag)) byteArrayOf(1)
                else byteArrayOf(0) + Wire.concat((boxes[tag] ?: emptyList<Blob>()).map { it.data })
            }
            RelayClient.CLAIM -> claim(tag, tagBytes, request)
            RelayClient.FETCH2 -> fetch2(tag, tagBytes, request)
            RelayClient.DELETE2 -> delete2(tag, tagBytes, request)
            else -> byteArrayOf(1)
        }
    }

    private fun put(tag: String, request: ByteArray): ByteArray {
        if (request.size < 21) return byteArrayOf(1)
        val ttl = Wire.toInt(request.copyOfRange(17, 21)).coerceIn(1, maxTtlSeconds)
        val blob = request.copyOfRange(21, request.size)
        if (blob.isEmpty() || blob.size > maxBlobBytes) return byteArrayOf(1)
        val box = boxes.getOrPut(tag) { ArrayList() }
        if (box.size >= maxPerTag || totalBytes + blob.size > maxTotalBytes) return byteArrayOf(1)
        val expiresAt = clock() + ttl * 1000L
        val seq = ++sequence
        val file = dir?.let { File(it, "${tag}_${expiresAt}_$seq.blob").also { f -> f.writeBytes(blob) } }
        box += Blob(seq, expiresAt, blob, file)
        totalBytes += blob.size
        return byteArrayOf(0)
    }

    /** tag(16) kind(1) owner(32) expiry(8) relayIdLen(1) relayId sig(64) */
    private fun claim(tag: String, tagBytes: ByteArray, request: ByteArray): ByteArray {
        var pos = 17
        fun take(n: Int): ByteArray? =
            if (request.size - pos < n) null else request.copyOfRange(pos, pos + n).also { pos += n }
        val kind = take(1)?.get(0)?.toInt() ?: return byteArrayOf(1)
        val owner = take(32) ?: return byteArrayOf(1)
        val expiry = take(8)?.let(Wire::toLong) ?: return byteArrayOf(1)
        val relayIdBytes = take(1)?.let { take(it[0].toInt() and 0xFF) } ?: return byteArrayOf(1)
        val signature = take(64) ?: return byteArrayOf(1)
        if (pos != request.size || kind !in 0..1) return byteArrayOf(1)
        if (expiry <= clock() || expiry > clock() + MAX_CLAIM_MILLIS) return byteArrayOf(1)
        if (relayId.isNotEmpty() && Wire.string(relayIdBytes) != relayId) return byteArrayOf(1)
        val signed = Wire.concat(
            Wire.ascii("NEXUS/v2/relay-claim"), tagBytes, byteArrayOf(kind.toByte()), owner,
            Wire.longBytes(expiry), relayIdBytes
        )
        if (!IdentityVerifier.verify(owner, signed, signature)) return byteArrayOf(1)
        val inbox = kind == 0
        if (inbox && !inboxTag(owner).contentEquals(tagBytes)) return byteArrayOf(1)
        val existing = claims[tag]
        if (existing != null && !existing.owner.contentEquals(owner)) {
            // A verifiable inbox claim beats a squatting session claim; nothing
            // else overrides a live claim by another owner.
            if (!(inbox && !existing.inbox)) return byteArrayOf(1)
        }
        claims[tag] = Claim(owner, expiry, inbox || (existing?.inbox == true && existing.owner.contentEquals(owner)))
        dir?.let {
            File(it, "$tag.claim").writeBytes(
                Wire.concat(owner, Wire.longBytes(expiry), byteArrayOf(if (claims[tag]!!.inbox) 1 else 0))
            )
        }
        return byteArrayOf(0)
    }

    /** tag(16) afterSeq(8) limitBytes(4) ts(8) nonce(16) relayIdLen(1) relayId sig(64) */
    private fun fetch2(tag: String, tagBytes: ByteArray, request: ByteArray): ByteArray {
        var pos = 17
        fun take(n: Int): ByteArray? =
            if (request.size - pos < n) null else request.copyOfRange(pos, pos + n).also { pos += n }
        val afterSeq = take(8)?.let(Wire::toLong) ?: return byteArrayOf(1)
        val limit = take(4)?.let(Wire::toInt) ?: return byteArrayOf(1)
        val ts = take(8)?.let(Wire::toLong) ?: return byteArrayOf(1)
        val nonce = take(16) ?: return byteArrayOf(1)
        val relayIdBytes = take(1)?.let { take(it[0].toInt() and 0xFF) } ?: return byteArrayOf(1)
        val signature = take(64) ?: return byteArrayOf(1)
        if (pos != request.size) return byteArrayOf(1)
        val signed = Wire.concat(
            Wire.ascii("NEXUS/v2/relay-fetch"), tagBytes, Wire.longBytes(afterSeq),
            Wire.intBytes(limit), Wire.longBytes(ts), nonce, relayIdBytes
        )
        if (!authorized(tag, ts, nonce, relayIdBytes, signed, signature)) return byteArrayOf(1)
        val budget = limit.coerceIn(MIN_FETCH_BYTES, MAX_FETCH_BYTES)
        val pending = (boxes[tag] ?: emptyList<Blob>()).filter { it.seq > afterSeq }.sortedBy { it.seq }
        val page = ArrayList<Blob>()
        var used = 0
        for (blob in pending) {
            if (page.isNotEmpty() && used + blob.data.size > budget) break
            page += blob
            used += blob.data.size
        }
        val cursor = page.lastOrNull()?.seq ?: afterSeq
        val hasMore = pending.size > page.size
        return byteArrayOf(0) + Wire.concat(
            listOf(Wire.longBytes(cursor), byteArrayOf(if (hasMore) 1 else 0)) +
                page.map { Wire.concat(Wire.longBytes(it.seq), it.data) }
        )
    }

    /** tag(16) ts(8) nonce(16) relayIdLen(1) relayId count(2) seqs(8*n) sig(64) */
    private fun delete2(tag: String, tagBytes: ByteArray, request: ByteArray): ByteArray {
        var pos = 17
        fun take(n: Int): ByteArray? =
            if (request.size - pos < n) null else request.copyOfRange(pos, pos + n).also { pos += n }
        val ts = take(8)?.let(Wire::toLong) ?: return byteArrayOf(1)
        val nonce = take(16) ?: return byteArrayOf(1)
        val relayIdBytes = take(1)?.let { take(it[0].toInt() and 0xFF) } ?: return byteArrayOf(1)
        val count = take(2)?.let { ((it[0].toInt() and 0xFF) shl 8) or (it[1].toInt() and 0xFF) } ?: return byteArrayOf(1)
        if (count > MAX_DELETE) return byteArrayOf(1)
        val seqs = ArrayList<Long>()
        repeat(count) { seqs += take(8)?.let(Wire::toLong) ?: return byteArrayOf(1) }
        val signature = take(64) ?: return byteArrayOf(1)
        if (pos != request.size) return byteArrayOf(1)
        val signed = Wire.concat(
            listOf(
                Wire.ascii("NEXUS/v2/relay-delete"), tagBytes, Wire.longBytes(ts), nonce, relayIdBytes
            ) + seqs.map(Wire::longBytes)
        )
        if (!authorized(tag, ts, nonce, relayIdBytes, signed, signature)) return byteArrayOf(1)
        val box = boxes[tag] ?: return byteArrayOf(0) + Wire.intBytes(0)
        var deleted = 0
        box.removeAll { blob ->
            (blob.seq in seqs).also { hit ->
                if (hit) { totalBytes -= blob.data.size; blob.file?.delete(); deleted++ }
            }
        }
        if (box.isEmpty()) boxes.remove(tag)
        return byteArrayOf(0) + Wire.intBytes(deleted)
    }

    private fun authorized(
        tag: String, ts: Long, nonce: ByteArray, relayIdBytes: ByteArray,
        signed: ByteArray, signature: ByteArray
    ): Boolean {
        val claim = claims[tag] ?: return false
        if (Math.abs(clock() - ts) > MAX_SKEW_MILLIS) return false
        if (relayId.isNotEmpty() && Wire.string(relayIdBytes) != relayId) return false
        val nonceKey = tag + ":" + Wire.hex(nonce)
        if (usedNonces.containsKey(nonceKey)) return false
        if (!IdentityVerifier.verify(claim.owner, signed, signature)) return false
        usedNonces[nonceKey] = clock() + NONCE_KEEP_MILLIS
        return true
    }

    private fun inboxTag(identityKey: ByteArray): ByteArray =
        MessageDigest.getInstance("SHA-512").run {
            update(Wire.ascii("NEXUS/v1/inbox")); digest(identityKey).copyOf(16)
        }

    private fun purge() {
        val now = clock()
        val iterator = boxes.entries.iterator()
        while (iterator.hasNext()) {
            val box = iterator.next().value
            box.removeAll { blob ->
                (blob.expiresAt <= now).also { expired ->
                    if (expired) { totalBytes -= blob.data.size; blob.file?.delete() }
                }
            }
            if (box.isEmpty()) iterator.remove()
        }
        claims.entries.removeAll { (tag, claim) ->
            (claim.expiresAt <= now).also { expired -> if (expired) dir?.let { File(it, "$tag.claim").delete() } }
        }
        usedNonces.entries.removeAll { it.value <= now }
    }

    private fun loadFromDisk(directory: File) {
        directory.mkdirs()
        for (file in directory.listFiles { f -> f.name.endsWith(".claim") } ?: emptyArray()) {
            try {
                val f = Wire.split(file.readBytes())
                val expiry = Wire.toLong(f[1])
                if (f[0].size != 32 || expiry <= clock()) { file.delete(); continue }
                claims[file.name.removeSuffix(".claim")] = Claim(f[0], expiry, f[2][0].toInt() == 1)
            } catch (_: Exception) { file.delete() }
        }
        for (file in directory.listFiles { f -> f.name.endsWith(".blob") } ?: return) {
            val parts = file.name.removeSuffix(".blob").split("_")
            val expiresAt = parts.getOrNull(1)?.toLongOrNull()
            if (parts.size != 3 || expiresAt == null || expiresAt <= clock()) { file.delete(); continue }
            val data = file.readBytes()
            val seq = parts[2].toLongOrNull() ?: 0
            boxes.getOrPut(parts[0]) { ArrayList() } += Blob(seq, expiresAt, data, file)
            totalBytes += data.size
            sequence = maxOf(sequence, seq)
        }
    }

    companion object {
        const val MIN_FETCH_BYTES = 64 * 1024
        const val MAX_FETCH_BYTES = 4 * 1024 * 1024
        const val MAX_DELETE = 512
        const val MAX_SKEW_MILLIS = 5L * 60 * 1000
        const val NONCE_KEEP_MILLIS = 10L * 60 * 1000
        const val MAX_CLAIM_MILLIS = 31L * 24 * 3600 * 1000
    }
}
