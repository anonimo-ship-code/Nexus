package org.nexus.p2p.transport

import java.io.DataInputStream
import java.io.DataOutputStream
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.security.SecureRandom
import java.util.concurrent.Executors
import org.nexus.p2p.messaging.FrameResult
import org.nexus.p2p.security.Wire

/** "tcp:host:port" (direct peer) or "relay:host:port" (store-and-forward node). */
data class Address(val kind: String, val host: String, val port: Int) {
    override fun toString() = "$kind:$host:$port"

    companion object {
        fun parse(text: String): Address? {
            val first = text.indexOf(':')
            val last = text.lastIndexOf(':')
            if (first <= 0 || last <= first) return null
            val port = text.substring(last + 1).toIntOrNull() ?: return null
            val kind = text.substring(0, first)
            if (kind != "tcp" && kind != "relay") return null
            if (port !in 1..65535) return null
            return Address(kind, text.substring(first + 1, last), port)
        }
    }
}

/** Length-prefixed frames. Everything that travels is already end-to-end encrypted. */
object Frames {
    const val MAX_BYTES = 20 * 1024 * 1024

    fun write(out: DataOutputStream, data: ByteArray) {
        out.writeInt(data.size)
        out.write(data)
        out.flush()
    }

    fun read(input: DataInputStream, max: Int = MAX_BYTES): ByteArray? {
        val length = try { input.readInt() } catch (_: java.io.EOFException) { return null }
        if (length < 0 || length > max) throw java.io.IOException("Frame too large.")
        val buffer = ByteArray(length)
        input.readFully(buffer)
        return buffer
    }
}

/**
 * Receives frames from peers. ACK 1 is sent only when the handler reports the
 * frame accepted and persisted (or an already-persisted duplicate); every
 * other outcome gets ACK 0 so the sender keeps the message in its outbox.
 */
class TcpListener(private val port: Int, private val handler: (ByteArray) -> FrameResult) {
    private var server: ServerSocket? = null
    private val pool = Executors.newCachedThreadPool { r -> Thread(r, "nexus-tcp").apply { isDaemon = true } }
    val boundPort: Int get() = server?.localPort ?: 0

    @Synchronized fun start() {
        if (server != null) return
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
                socket.soTimeout = 30_000
                val input = DataInputStream(socket.getInputStream().buffered())
                val output = DataOutputStream(socket.getOutputStream().buffered())
                while (true) {
                    val frame = Frames.read(input) ?: break
                    val result = try { handler(frame) } catch (_: Exception) { FrameResult.InternalError }
                    output.writeByte(if (result.consumed) 1 else 0)
                    output.flush()
                }
            } catch (_: Exception) {
            }
        }
    }
}

/** What a direct TCP send learned. Accepted is a transport hint, never delivery. */
enum class TcpAck { ACCEPTED, REJECTED, NO_REPLY }

object TcpClient {
    fun send(host: String, port: Int, frame: ByteArray, timeoutMs: Int = 4000): TcpAck = try {
        Socket().use { socket ->
            socket.connect(InetSocketAddress(host, port), timeoutMs)
            socket.soTimeout = timeoutMs
            val out = DataOutputStream(socket.getOutputStream().buffered())
            Frames.write(out, frame)
            if (DataInputStream(socket.getInputStream()).readByte().toInt() == 1) TcpAck.ACCEPTED
            else TcpAck.REJECTED
        }
    } catch (_: Exception) {
        TcpAck.NO_REPLY
    }
}

/** One page of a FETCH2 reply: blobs with their relay sequences, plus the next cursor. */
class RelayPage(val blobs: List<Pair<Long, ByteArray>>, val nextCursor: Long, val hasMore: Boolean)

/**
 * Client for [org.nexus.p2p.relay.RelayServer], protocol v2.
 * [sign] signs with the local identity key; [owner] is its public key.
 */
object RelayClient {
    const val PUT: Byte = 1
    const val GET: Byte = 2 // deprecated destructive v1 read; server refuses
    const val FETCH: Byte = 3 // v1 unauthenticated read, unclaimed tags only (backups)
    const val CLAIM: Byte = 4
    const val FETCH2: Byte = 5
    const val DELETE2: Byte = 6

    private val random = SecureRandom()

    fun put(a: Address, tag: ByteArray, ttlSeconds: Int, blob: ByteArray, timeoutMs: Int = 4000): Boolean {
        val reply = call(a, byteArrayOf(PUT) + tag + Wire.intBytes(ttlSeconds) + blob, timeoutMs) ?: return false
        return reply.isNotEmpty() && reply[0].toInt() == 0
    }

    /** Reads without removing (backup fragments on unclaimed tags). */
    fun fetch(a: Address, tag: ByteArray, timeoutMs: Int = 4000): List<ByteArray> {
        val reply = call(a, byteArrayOf(FETCH) + tag, timeoutMs) ?: return emptyList()
        if (reply.isEmpty() || reply[0].toInt() != 0) return emptyList()
        return try { Wire.split(reply.copyOfRange(1, reply.size)) } catch (_: Exception) { emptyList() }
    }

    /** Claims [tag] for [owner] until [expiryMillis]. [inbox] tags are verifiable by the relay. */
    fun claim(
        a: Address, tag: ByteArray, inbox: Boolean, owner: ByteArray, expiryMillis: Long,
        sign: (ByteArray) -> ByteArray, timeoutMs: Int = 4000
    ): Boolean {
        val relayId = Wire.utf8("${a.host}:${a.port}")
        val kind = byteArrayOf(if (inbox) 0 else 1)
        val signed = Wire.concat(
            Wire.ascii("NEXUS/v2/relay-claim"), tag, kind, owner, Wire.longBytes(expiryMillis), relayId
        )
        val request = byteArrayOf(CLAIM) + tag + kind + owner + Wire.longBytes(expiryMillis) +
            byteArrayOf(relayId.size.toByte()) + relayId + sign(signed)
        val reply = call(a, request, timeoutMs) ?: return false
        return reply.isNotEmpty() && reply[0].toInt() == 0
    }

    /** Non-destructive paged read of a claimed mailbox. Null on any failure. */
    fun fetch2(
        a: Address, tag: ByteArray, afterSeq: Long, limitBytes: Int, nowMillis: Long,
        sign: (ByteArray) -> ByteArray, timeoutMs: Int = 8000
    ): RelayPage? {
        val relayId = Wire.utf8("${a.host}:${a.port}")
        val nonce = ByteArray(16).also(random::nextBytes)
        val signed = Wire.concat(
            Wire.ascii("NEXUS/v2/relay-fetch"), tag, Wire.longBytes(afterSeq),
            Wire.intBytes(limitBytes), Wire.longBytes(nowMillis), nonce, relayId
        )
        val request = byteArrayOf(FETCH2) + tag + Wire.longBytes(afterSeq) + Wire.intBytes(limitBytes) +
            Wire.longBytes(nowMillis) + nonce + byteArrayOf(relayId.size.toByte()) + relayId + sign(signed)
        val reply = call(a, request, timeoutMs) ?: return null
        if (reply.isEmpty() || reply[0].toInt() != 0) return null
        return try {
            val f = Wire.split(reply.copyOfRange(1, reply.size))
            if (f.size < 2) return null
            val blobs = f.drop(2).map { entry ->
                val parts = Wire.split(entry)
                Wire.toLong(parts[0]) to parts[1]
            }
            RelayPage(blobs, Wire.toLong(f[0]), f[1].isNotEmpty() && f[1][0].toInt() == 1)
        } catch (_: Exception) {
            null
        }
    }

    /** Deletes exactly [seqs] from a claimed mailbox. Returns how many were deleted, or -1. */
    fun delete2(
        a: Address, tag: ByteArray, seqs: List<Long>, nowMillis: Long,
        sign: (ByteArray) -> ByteArray, timeoutMs: Int = 8000
    ): Int {
        if (seqs.isEmpty()) return 0
        val relayId = Wire.utf8("${a.host}:${a.port}")
        val nonce = ByteArray(16).also(random::nextBytes)
        val signed = Wire.concat(
            listOf(Wire.ascii("NEXUS/v2/relay-delete"), tag, Wire.longBytes(nowMillis), nonce, relayId) +
                seqs.map(Wire::longBytes)
        )
        val count = byteArrayOf((seqs.size shr 8).toByte(), seqs.size.toByte())
        val request = byteArrayOf(DELETE2) + tag + Wire.longBytes(nowMillis) + nonce +
            byteArrayOf(relayId.size.toByte()) + relayId + count +
            seqs.fold(ByteArray(0)) { acc, seq -> acc + Wire.longBytes(seq) } + sign(signed)
        val reply = call(a, request, timeoutMs) ?: return -1
        if (reply.size < 5 || reply[0].toInt() != 0) return -1
        return Wire.toInt(reply.copyOfRange(1, 5))
    }

    private fun call(a: Address, request: ByteArray, timeoutMs: Int): ByteArray? = try {
        Socket().use { socket ->
            socket.connect(InetSocketAddress(a.host, a.port), timeoutMs)
            socket.soTimeout = timeoutMs
            Frames.write(DataOutputStream(socket.getOutputStream().buffered()), request)
            Frames.read(DataInputStream(socket.getInputStream().buffered()))
        }
    } catch (_: Exception) {
        null
    }
}
