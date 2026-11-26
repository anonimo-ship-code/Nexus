package org.nexus.p2p.relay

import java.io.DataInputStream
import java.io.DataOutputStream
import java.io.File
import java.net.ServerSocket
import java.net.Socket
import java.util.concurrent.Executors
import org.nexus.p2p.security.Wire
import org.nexus.p2p.transport.Frames
import org.nexus.p2p.transport.RelayClient

/**
 * Opaque store-and-forward node. It only ever sees a 16-byte rotating tag and an encrypted blob,
 * enforces TTL, per-tag and total quotas, and never learns keys or identities.
 * With [dir] set, blobs survive restarts (file name = tag, expiry, sequence).
 */
class RelayServer(
    private val port: Int,
    private val dir: File? = null,
    private val maxTtlSeconds: Int = 90 * 24 * 3600,
    private val maxBlobBytes: Int = 8 * 1024 * 1024,
    private val maxPerTag: Int = 256,
    private val maxTotalBytes: Long = 256L * 1024 * 1024,
    private val clock: () -> Long = System::currentTimeMillis
) {
    private class Blob(val expiresAt: Long, val data: ByteArray, val file: File?)

    private val boxes = HashMap<String, ArrayList<Blob>>()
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
                    val request = Frames.read(input, maxBlobBytes + 64) ?: break
                    Frames.write(output, handle(request))
                }
            } catch (_: Exception) {
            }
        }
    }

    @Synchronized private fun handle(request: ByteArray): ByteArray {
        purge()
        if (request.size < 17) return byteArrayOf(1)
        val tag = Wire.hex(request.copyOfRange(1, 17))
        return when (request[0]) {
            RelayClient.PUT -> {
                if (request.size < 21) return byteArrayOf(1)
                val ttl = Wire.toInt(request.copyOfRange(17, 21)).coerceIn(1, maxTtlSeconds)
                val blob = request.copyOfRange(21, request.size)
                if (blob.isEmpty() || blob.size > maxBlobBytes) return byteArrayOf(1)
                val box = boxes.getOrPut(tag) { ArrayList() }
                if (box.size >= maxPerTag || totalBytes + blob.size > maxTotalBytes) return byteArrayOf(1)
                val expiresAt = clock() + ttl * 1000L
                val file = dir?.let { File(it, "${tag}_${expiresAt}_${sequence++}.blob").also { f -> f.writeBytes(blob) } }
                box += Blob(expiresAt, blob, file)
                totalBytes += blob.size
                byteArrayOf(0)
            }
            RelayClient.GET -> {
                val box = boxes.remove(tag) ?: return byteArrayOf(0)
                box.forEach { totalBytes -= it.data.size; it.file?.delete() }
                byteArrayOf(0) + Wire.concat(box.map { it.data })
            }
            RelayClient.FETCH -> byteArrayOf(0) + Wire.concat((boxes[tag] ?: emptyList<Blob>()).map { it.data })
            else -> byteArrayOf(1)
        }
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
    }

    private fun loadFromDisk(directory: File) {
        directory.mkdirs()
        for (file in directory.listFiles { f -> f.name.endsWith(".blob") } ?: return) {
            val parts = file.name.removeSuffix(".blob").split("_")
            val expiresAt = parts.getOrNull(1)?.toLongOrNull()
            if (parts.size != 3 || expiresAt == null || expiresAt <= clock()) { file.delete(); continue }
            val data = file.readBytes()
            boxes.getOrPut(parts[0]) { ArrayList() } += Blob(expiresAt, data, file)
            totalBytes += data.size
            sequence = maxOf(sequence, (parts[2].toLongOrNull() ?: 0) + 1)
        }
    }
}
