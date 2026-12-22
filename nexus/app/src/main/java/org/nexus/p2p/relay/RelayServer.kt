package org.nexus.p2p.relay

import java.io.DataInputStream
import java.io.DataOutputStream
import java.io.File
import java.net.ServerSocket
import java.net.Socket
import java.security.MessageDigest
import java.util.concurrent.ArrayBlockingQueue
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.RejectedExecutionException
import java.util.concurrent.Semaphore
import java.util.concurrent.ThreadPoolExecutor
import java.util.concurrent.TimeUnit
import org.nexus.p2p.security.IdentityVerifier
import org.nexus.p2p.security.Wire
import org.nexus.p2p.transport.Frames
import org.nexus.p2p.transport.RelayClient

/**
 * Nodo opaco store-and-forward, protocolo v2 (fase 1A).
 *
 * PUT sigue sin autenticar (cualquiera puede dejar un blob en un buzon), pero leer
 * y borrar piden un CLAIM firmado de propiedad: FETCH2 no destruye nada
 * y va paginado por cursor de secuencia, DELETE2 solo borra las secuencias que el dueño
 * confirma despues de guardarlas. El GET v1 destructivo esta muerto; el
 * FETCH v1 solo sirve tags sin reclamar (fragmentos de copia).
 *
 * Los claims de inbox (kind 0) se pueden verificar: el tag tiene que ser el tag de inbox derivado
 * de la clave del dueño, y un claim de inbox valido gana a cualkier claim de sesion sobre
 * ese tag, asi que tener la tarjeta de contacto de alguien no basta para okupar o
 * vaciar su inbox. Los claims de sesion (kind 1) son para el primero que llega asta que caducan.
 *
 * El relay aprende que tags son de una identidad; el anonimato contra el
 * relay es una fase posterior. Nunca aprende claves ni texto plano.
 */
class RelayServer(
    private val port: Int,
    private val dir: File? = null,
    private val maxTtlSeconds: Int = 90 * 24 * 3600,
    private val maxBlobBytes: Int = 8 * 1024 * 1024,
    private val maxPerTag: Int = 256,
    private val maxTotalBytes: Long = 256L * 1024 * 1024,
    private val clock: () -> Long = System::currentTimeMillis,
    /** "host:port" publico de este relay; si esta puesto, las peticiones firmadas lo tienen que nombrar. */
    private val relayId: String = "",
    /** Topes anti-DoS (fase 2): tags de buzon distintos, claims y ritmo de peticiones por IP. */
    private val maxTags: Int = 4096,
    private val maxClaims: Int = 8192,
    private val maxRequestsPerMinutePerIp: Int = 600,
    private val maxPutsPerMinutePerIp: Int = 300
) {
    private class Blob(val seq: Long, val expiresAt: Long, val data: ByteArray, val file: File?)
    private class Claim(val owner: ByteArray, val expiresAt: Long, val inbox: Boolean)

    private val boxes = HashMap<String, ArrayList<Blob>>()
    private val claims = HashMap<String, Claim>()
    private val usedNonces = HashMap<String, Long>()
    private var totalBytes = 0L
    private var sequence = 0L
    private var server: ServerSocket? = null

    // Con tope a proposito: nada de hilos/sockets sin limite, se conecte lo que se conecte.
    private val pool = ThreadPoolExecutor(
        16, 16, 0L, TimeUnit.MILLISECONDS, ArrayBlockingQueue(48),
        { r -> Thread(r, "nexus-relay").apply { isDaemon = true } }
    )
    private val slots = Semaphore(MAX_CONNECTIONS)
    private val perIp = ConcurrentHashMap<String, Semaphore>()
    private val rate = ConcurrentHashMap<String, LongArray>() // ip -> [windowStart, requests, puts]
    val boundPort: Int get() = server?.localPort ?: 0

    /** Fase 5C: olvida cada blob guardado (los claims se quedan). Purga que inicia el dueño. */
    @Synchronized fun purgeAll() {
        boxes.values.forEach { blobs -> blobs.forEach { it.file?.delete() } }
        boxes.clear()
        totalBytes = 0L
    }

    @Synchronized fun start() {
        if (server != null) return
        dir?.let { loadFromDisk(it) }
        val s = ServerSocket(port)
        server = s
        Thread({
            while (!s.isClosed) {
                val socket = try { s.accept() } catch (_: Exception) { break }
                val ip = socket.inetAddress?.hostAddress ?: "?"
                val ipSlots = perIp.getOrPut(ip) { Semaphore(MAX_PER_IP) }
                val gotSlot = slots.tryAcquire()
                if (!gotSlot || !ipSlots.tryAcquire()) {
                    if (gotSlot) slots.release()
                    try { socket.close() } catch (_: Exception) { }
                    continue
                }
                try {
                    pool.execute {
                        try { serve(socket, ip) } finally { slots.release(); ipSlots.release() }
                    }
                } catch (_: RejectedExecutionException) {
                    slots.release(); ipSlots.release()
                    try { socket.close() } catch (_: Exception) { }
                }
            }
        }, "nexus-relay-accept").apply { isDaemon = true }.start()
    }

    @Synchronized fun stop() {
        server?.close()
        server = null
    }

    private fun serve(socket: Socket, ip: String) {
        socket.use {
            try {
                socket.soTimeout = 15_000
                val deadline = System.currentTimeMillis() + CONNECTION_MILLIS
                val input = DataInputStream(socket.getInputStream().buffered())
                val output = DataOutputStream(socket.getOutputStream().buffered())
                var frames = 0
                while (frames < MAX_FRAMES_PER_CONNECTION && System.currentTimeMillis() < deadline) {
                    val request = Frames.read(input, maxBlobBytes + 4096) ?: break
                    frames++
                    if (!allowRequest(ip, request.isNotEmpty() && request[0] == RelayClient.PUT)) {
                        Frames.write(output, byteArrayOf(1))
                        continue
                    }
                    Frames.write(output, handle(request))
                }
            } catch (_: Exception) {
            }
        }
    }

    /** Limite de ritmo por IP en ventana fija; el propio mapa tiene tope y se barre. */
    private fun allowRequest(ip: String, isPut: Boolean): Boolean {
        val now = clock()
        if (rate.size > 4096) rate.entries.removeAll { now - it.value[0] > 60_000 }
        val entry = rate.getOrPut(ip) { longArrayOf(now, 0, 0) }
        synchronized(entry) {
            if (now - entry[0] > 60_000) { entry[0] = now; entry[1] = 0; entry[2] = 0 }
            entry[1]++
            if (isPut) entry[2]++
            return entry[1] <= maxRequestsPerMinutePerIp && entry[2] <= maxPutsPerMinutePerIp
        }
    }

    @Synchronized private fun handle(request: ByteArray): ByteArray {
        purge()
        if (request.size < 17) return byteArrayOf(1)
        val tagBytes = request.copyOfRange(1, 17)
        val tag = Wire.hex(tagBytes)
        return when (request[0]) {
            RelayClient.PUT -> put(tag, request)
            // el GET v1 destructivo esta muerto: nunca deve volver a vaciar un buzon.
            RelayClient.GET -> byteArrayOf(2)
            RelayClient.FETCH -> {
                // fetch v1 sin autenticar solo para tags sin reclamar (copias).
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
        if (!boxes.containsKey(tag) && boxes.size >= maxTags) return byteArrayOf(1)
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
        if (existing == null && claims.size >= maxClaims) return byteArrayOf(1)
        if (existing != null && !existing.owner.contentEquals(owner)) {
            // Un claim de inbox verificable gana a un claim de sesion okupa; nada
            // mas gana a un claim vivo de otro dueño.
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
        if (usedNonces.size >= MAX_NONCES) return false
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
        const val MAX_CONNECTIONS = 64
        const val MAX_PER_IP = 8
        const val MAX_FRAMES_PER_CONNECTION = 512
        const val CONNECTION_MILLIS = 60_000L
        const val MAX_NONCES = 16_384
    }
}
