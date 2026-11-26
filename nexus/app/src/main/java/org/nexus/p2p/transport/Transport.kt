package org.nexus.p2p.transport

import java.io.DataInputStream
import java.io.DataOutputStream
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.util.concurrent.Executors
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

/** Receives frames from peers; [handler] returns true when the frame was consumed (acknowledged). */
class TcpListener(private val port: Int, private val handler: (ByteArray) -> Boolean) {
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
                    val ok = try { handler(frame) } catch (_: Exception) { false }
                    output.writeByte(if (ok) 1 else 0)
                    output.flush()
                }
            } catch (_: Exception) {
            }
        }
    }
}

object TcpClient {
    /** True only if the peer acknowledged the frame. */
    fun send(host: String, port: Int, frame: ByteArray, timeoutMs: Int = 4000): Boolean = try {
        Socket().use { socket ->
            socket.connect(InetSocketAddress(host, port), timeoutMs)
            socket.soTimeout = timeoutMs
            val out = DataOutputStream(socket.getOutputStream().buffered())
            Frames.write(out, frame)
            DataInputStream(socket.getInputStream()).readByte().toInt() == 1
        }
    } catch (_: Exception) {
        false
    }
}

/** Client for [org.nexus.p2p.relay.RelayServer]. */
object RelayClient {
    const val PUT: Byte = 1
    const val GET: Byte = 2
    const val FETCH: Byte = 3

    fun put(a: Address, tag: ByteArray, ttlSeconds: Int, blob: ByteArray, timeoutMs: Int = 4000): Boolean {
        val reply = call(a, byteArrayOf(PUT) + tag + Wire.intBytes(ttlSeconds) + blob, timeoutMs) ?: return false
        return reply.isNotEmpty() && reply[0].toInt() == 0
    }

    /** Takes and removes everything waiting under [tag]. */
    fun get(a: Address, tag: ByteArray, timeoutMs: Int = 4000): List<ByteArray> = list(a, GET, tag, timeoutMs)

    /** Reads without removing (used for backup fragments). */
    fun fetch(a: Address, tag: ByteArray, timeoutMs: Int = 4000): List<ByteArray> = list(a, FETCH, tag, timeoutMs)

    private fun list(a: Address, cmd: Byte, tag: ByteArray, timeoutMs: Int): List<ByteArray> {
        val reply = call(a, byteArrayOf(cmd) + tag, timeoutMs) ?: return emptyList()
        if (reply.isEmpty() || reply[0].toInt() != 0) return emptyList()
        return try { Wire.split(reply.copyOfRange(1, reply.size)) } catch (_: Exception) { emptyList() }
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
