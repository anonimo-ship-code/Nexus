package org.nexus.p2p.transport

import java.io.DataInputStream
import java.io.DataOutputStream
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.security.SecureRandom
import java.util.concurrent.ArrayBlockingQueue
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.Executors
import java.util.concurrent.RejectedExecutionException
import java.util.concurrent.Semaphore
import java.util.concurrent.ThreadPoolExecutor
import java.util.concurrent.TimeUnit
import org.nexus.p2p.security.Wire

/** "tcp:host:port" (nodo directo) o "relay:host:port" (nodo store-and-forward). */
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

/** Frames con prefijo de longitud. Todo lo que viaja ya va cifrado de extremo a extremo. */
object Frames {
    /** Techo absoluto (respuestas del relay / fragmentos de copia). */
    const val MAX_BYTES = 20 * 1024 * 1024

    /**
     * Frame de mensajeria legitimo mas grande: una actualizacion de grupo de 64 miembros (cada tarjeta
     * lleva una clave ML-KEM-1024) o un texto de 16,000 caracteres, con margen. El TCP
     * directo y Messenger.handleFrame rechazan cualkier cosa mas grande antes de parsear.
     */
    const val MAX_MESSAGE_BYTES = 256 * 1024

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
 * Recibe frames de otros nodos. El ACK 1 solo se manda cuando el handler dice que el
 * frame se a aceptado y guardado (o que es un duplicado ya guardado); cualkier
 * otro resultado recibe ACK 0 para que el que manda se quede el mensaje en su outbox.
 */
class TcpListener(private val port: Int, private val handler: (ByteArray) -> FrameResult) {
    private var server: ServerSocket? = null

    // Con tope a proposito: un nodo de la LAN no deve poder crear hilos sin
    // limite ni quedarse sockets sin limite. Las conexiones que sobran se rechazan.
    private fun newPool() = ThreadPoolExecutor(
        8, 8, 0L, TimeUnit.MILLISECONDS, ArrayBlockingQueue(24),
        { r -> Thread(r, "nexus-tcp").apply { isDaemon = true } }
    )
    private var pool = newPool()
    private val slots = Semaphore(MAX_CONNECTIONS)
    private val perIp = ConcurrentHashMap<String, Semaphore>()
    // Sockets vivos, para poder cerrarlos al parar i k ningun hilo se kede
    // procesando frames (i escribiendo el vault) despues del stop().
    private val active = java.util.Collections.newSetFromMap(ConcurrentHashMap<Socket, Boolean>())
    val boundPort: Int get() = server?.localPort ?: 0

    @Synchronized fun start() {
        if (server != null) return
        if (pool.isShutdown) pool = newPool()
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
                        try { serve(socket) } finally { slots.release(); ipSlots.release() }
                    }
                } catch (_: RejectedExecutionException) {
                    slots.release(); ipSlots.release()
                    try { socket.close() } catch (_: Exception) { }
                }
            }
        }, "nexus-tcp-accept").apply { isDaemon = true }.start()
    }

    /**
     * Para de verdad: cierra el servidor i los sockets vivos i espera a k
     * los hilos en vuelo terminen. Antes solo se cerraba el servidor i un
     * handler podia seguir guardando en el vault despues de parar, pisando
     * la instancia nueba de un reinicio. Con tope de espera para no colgar
     * la UI si un handler se atasca.
     */
    fun stop() {
        val s: ServerSocket?
        val p: ThreadPoolExecutor
        synchronized(this) {
            s = server; server = null; p = pool
        }
        try { s?.close() } catch (_: Exception) { }
        for (socket in active) try { socket.close() } catch (_: Exception) { }
        p.shutdown()
        try {
            if (!p.awaitTermination(2, TimeUnit.SECONDS)) p.shutdownNow()
        } catch (_: InterruptedException) {
            p.shutdownNow()
            Thread.currentThread().interrupt()
        }
    }

    private fun serve(socket: Socket) {
        active += socket
        try {
            serveInner(socket)
        } finally {
            active -= socket
        }
    }

    private fun serveInner(socket: Socket) {
        socket.use {
            try {
                socket.soTimeout = 15_000
                val deadline = System.currentTimeMillis() + CONNECTION_MILLIS
                val input = DataInputStream(socket.getInputStream().buffered())
                val output = DataOutputStream(socket.getOutputStream().buffered())
                var frames = 0
                while (frames < MAX_FRAMES_PER_CONNECTION && System.currentTimeMillis() < deadline) {
                    val frame = Frames.read(input, Frames.MAX_MESSAGE_BYTES) ?: break
                    frames++
                    val result = try { handler(frame) } catch (_: Exception) { FrameResult.InternalError }
                    output.writeByte(if (result.consumed) 1 else 0)
                    output.flush()
                }
            } catch (_: Exception) {
            }
        }
    }

    companion object {
        const val MAX_CONNECTIONS = 32
        const val MAX_PER_IP = 4
        const val MAX_FRAMES_PER_CONNECTION = 256
        const val CONNECTION_MILLIS = 60_000L
    }
}

/** Lo que a aprendido un envio TCP directo. Aceptado es una pista del transporte, nunca entrega. */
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

/** Una pagina de una respuesta FETCH2: blobs con sus secuencias del relay, mas el cursor siguiente. */
class RelayPage(val blobs: List<Pair<Long, ByteArray>>, val nextCursor: Long, val hasMore: Boolean)

/**
 * Cliente para [org.nexus.p2p.relay.RelayServer], protocolo v3 (fase 5D3).
 * [owner] i [sign] son de la clave de reclamacion efimera del buzon
 * (ver LocalIdentity.relayClaimKey), nunca de la identidad: el rele no
 * aprende kien reclama ni puede enlazar buzones entre si.
 */
object RelayClient {
    const val PUT: Byte = 1
    const val GET: Byte = 2 // lectura v1 destructiva obsoleta; el servidor la rechaza
    const val FETCH: Byte = 3 // lectura v1 sin autenticar, solo tags sin reclamar (copias)
    // v2 (4/5/6) retirado en 5D3: el servidor lo rechaza, sin lectura dual.
    const val CLAIM: Byte = 7
    const val FETCH2: Byte = 8
    const val DELETE2: Byte = 9

    private val random = SecureRandom()

    fun put(a: Address, tag: ByteArray, ttlSeconds: Int, blob: ByteArray, timeoutMs: Int = 4000): Boolean {
        val reply = call(a, byteArrayOf(PUT) + tag + Wire.intBytes(ttlSeconds) + blob, timeoutMs) ?: return false
        return reply.isNotEmpty() && reply[0].toInt() == 0
    }

    /** Lee sin borrar (fragmentos de copia en tags sin reclamar). */
    fun fetch(a: Address, tag: ByteArray, timeoutMs: Int = 4000): List<ByteArray> {
        val reply = call(a, byteArrayOf(FETCH) + tag, timeoutMs, MAX_REPLY_BYTES) ?: return emptyList()
        if (reply.isEmpty() || reply[0].toInt() != 0) return emptyList()
        return try { Wire.split(reply.copyOfRange(1, reply.size)) } catch (_: Exception) { emptyList() }
    }

    /** Reclama [tag] para la clave efimera [owner] asta [expiryMillis]. */
    fun claim(
        a: Address, tag: ByteArray, owner: ByteArray, expiryMillis: Long,
        sign: (ByteArray) -> ByteArray, timeoutMs: Int = 4000
    ): Boolean {
        val relayId = Wire.utf8("${a.host}:${a.port}")
        val signed = Wire.concat(
            Wire.ascii("NEXUS/v3/relay-claim"), tag, owner, Wire.longBytes(expiryMillis), relayId
        )
        val request = byteArrayOf(CLAIM) + tag + owner + Wire.longBytes(expiryMillis) +
            byteArrayOf(relayId.size.toByte()) + relayId + sign(signed)
        val reply = call(a, request, timeoutMs) ?: return false
        return reply.isNotEmpty() && reply[0].toInt() == 0
    }

    /** Lectura paginada que no destruye de un buzon reclamado. Null si falla algo. */
    fun fetch2(
        a: Address, tag: ByteArray, afterSeq: Long, limitBytes: Int, nowMillis: Long,
        sign: (ByteArray) -> ByteArray, timeoutMs: Int = 8000
    ): RelayPage? {
        val relayId = Wire.utf8("${a.host}:${a.port}")
        val nonce = ByteArray(16).also(random::nextBytes)
        val signed = Wire.concat(
            Wire.ascii("NEXUS/v3/relay-fetch"), tag, Wire.longBytes(afterSeq),
            Wire.intBytes(limitBytes), Wire.longBytes(nowMillis), nonce, relayId
        )
        val request = byteArrayOf(FETCH2) + tag + Wire.longBytes(afterSeq) + Wire.intBytes(limitBytes) +
            Wire.longBytes(nowMillis) + nonce + byteArrayOf(relayId.size.toByte()) + relayId + sign(signed)
        val reply = call(a, request, timeoutMs, MAX_FETCH_REPLY_BYTES) ?: return null
        if (reply.isEmpty() || reply[0].toInt() != 0) return null
        return try {
            val f = Wire.split(reply.copyOfRange(1, reply.size), maxFields = 1026, maxFieldBytes = MAX_FETCH_REPLY_BYTES)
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

    /** Borra justo [seqs] de un buzon reclamado. Devuelve cuantos se an borrado, o -1. */
    fun delete2(
        a: Address, tag: ByteArray, seqs: List<Long>, nowMillis: Long,
        sign: (ByteArray) -> ByteArray, timeoutMs: Int = 8000
    ): Int {
        if (seqs.isEmpty()) return 0
        val relayId = Wire.utf8("${a.host}:${a.port}")
        val nonce = ByteArray(16).also(random::nextBytes)
        val signed = Wire.concat(
            listOf(Wire.ascii("NEXUS/v3/relay-delete"), tag, Wire.longBytes(nowMillis), nonce, relayId) +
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

    /** Respuesta mas grande que aceptamos para operaciones pequeñas y FETCH de copia (un blob de 8 MiB + encuadre). */
    const val MAX_REPLY_BYTES = 9 * 1024 * 1024

    /** Las paginas FETCH2 las capa el servidor a 4 MiB; solo se deja margen para el encuadre. */
    const val MAX_FETCH_REPLY_BYTES = 4 * 1024 * 1024 + 64 * 1024

    private fun call(a: Address, request: ByteArray, timeoutMs: Int, maxReply: Int = 64 * 1024): ByteArray? = try {
        Socket().use { socket ->
            socket.connect(InetSocketAddress(a.host, a.port), timeoutMs)
            socket.soTimeout = timeoutMs
            Frames.write(DataOutputStream(socket.getOutputStream().buffered()), request)
            Frames.read(DataInputStream(socket.getInputStream().buffered()), maxReply)
        }
    } catch (_: Exception) {
        null
    }
}
