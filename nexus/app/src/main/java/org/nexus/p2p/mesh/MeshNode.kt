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
    /** Red Bluetooth desactivada. */
    OFF,
    /** Usa la mesh solo para los mensajes propios del usuario; no guarda nada de otros. */
    ENDPOINT,
    /** Tambien lleva mensajes cifrados de otra jente (opt-in, automatico, con cuota). */
    RELAY
}

/**
 * Nodo store-and-forward para la mesh Bluetooth. Trata frames opacos, ya cifrados de extremo a extremo,
 * etiquetados con los mismos tags rotativos de 16 bytes que usan los relays de internet, asi nunca sabe quien abla con quien.
 *
 * Dos nodos que se encuentran ejecutan [session]: se intercambian inventarios, piden lo que les falta y se pasan blobs.
 * - Un blob cuyo tag es nuestro ([interestTags]) se pasa a [deliver] y se consume.
 * - Un nodo que hace de relay tambien guarda blobs de otros (con limite de saltos, de TTL y de cuota) y los pasa.
 * - Un nodo que no hace de relay solo comparte los blobs que a publicado el mismo.
 * El transporte (Bluetooth, o sockets en los tests) solo tiene que dar un par de streams.
 */
class MeshNode(
    private val interestTags: () -> Collection<ByteArray>,
    private val deliver: (ByteArray) -> Boolean,
    private val clock: () -> Long = System::currentTimeMillis,
    private val maxRelayedBlobs: Int = 512,
    private val maxRelayedBytes: Long = 16L * 1024 * 1024
) {
    @Volatile var relaying = false

    /**
     * Fase 7F: intercambio de copias distribuidas dentro de la sesion.
     * Recibe el payload del otro (null la primera vez) i devuelve el
     * nuestro. Solo se usa si los dos lados lo anuncian en el HELLO; con un
     * movil viejo la sesion es la v2 de siempre, sin tocar nada.
     */
    @Volatile var backupExchange: ((ByteArray?) -> ByteArray?)? = null

    private class Entry(val id: ByteArray, val tag: ByteArray, val blob: ByteArray, val expiresAt: Long, val hops: Int, val own: Boolean)
    /** Registro de inventario tal como se ve en el cable en v2: hashes con salt, nunca el tag/id de verdad. */
    private class Record(val tagProof: ByteArray, val ephemeralId: ByteArray, val ttlSeconds: Int, val hops: Int)

    private val store = LinkedHashMap<String, Entry>()
    private val seen = LinkedHashMap<String, Long>()
    private var relayedBytes = 0L
    private var relayedCount = 0

    /** Blobs de otra gente que se llevan ahora, y su tamaño total. */
    @Synchronized fun carried(): Pair<Int, Long> = relayedCount to relayedBytes

    /** Encola uno de nuestros frames salientes para la mesh. Idempotente. */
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
     * Una sincronizacion con otro nodo. Bloqueante; simetrica (los dos lados ejecutan el mismo codigo).
     * Las escrituras van por su propio hilo: en un enlace Bluetooth de verdad los dos moviles igual tienen megas que mandar
     * a la vez, y si cada uno se bloqueara en write() esperando a que el otro lea, la sesion se quedaria en deadlock.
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

        /** [wait]: dejar que los datos en cola se vacien (final normal). Si no, tirarlos (el otro se a portado mal o se a ido). */
        fun close(wait: Boolean) {
            executor.shutdown()
            if (wait) executor.awaitTermination(20, TimeUnit.SECONDS) else executor.shutdownNow()
        }

        fun failure(): Throwable? = error.get()
    }

    /** El protocolo en si. Devuelve true solo si todas las fases se an echo bien. */
    private fun run(input: DataInputStream, output: AsyncWriter): Boolean {
        // Fase 5C (mesh v2): salt de sesion nuevo, sin anunciar el papel de relay,
        // y un inventario de hashes con salt en vez de tags/ids de verdad. Un nodo
        // v1 se rechaza: aceptarlo volveria a abrir la fuga del inventario,
        // porque un atacante simplemente se presentaria como v1.
        val mySalt = ByteArray(MeshPrivacy.SALT_BYTES).also(SecureRandom()::nextBytes)
        // Tercer byte del HELLO: capacidades. Bit 0 = intercambio de copias
        // de la fase 7F. Los moviles viejos mandan 0 i lo ignoran al recibir.
        val myCaps = if (backupExchange != null) CAP_BACKUP else 0
        output.send(byteArrayOf(HELLO, VERSION, myCaps) + mySalt)
        val hello = receive(input, 3 + MeshPrivacy.SALT_BYTES) ?: return false
        if (hello.size < 3 + MeshPrivacy.SALT_BYTES || hello[0] != HELLO || hello[1] != VERSION) return false
        val peerCaps = hello[2]
        val peerSalt = hello.copyOfRange(3, 3 + MeshPrivacy.SALT_BYTES)

        // 1. Inventario (con tope y mezclado: nada de almacen entero ni orden por edad)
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

        // 2. Pedir lo que nos falta y podemos usar. Reconocemos nuestros propios
        // buzones por su prueba con salt; un nodo relay pide a ciegas
        // (con tope MAX_WANT y el tope de almacen por sesion) porque el
        // tag de verdad solo se enseña con los blobs que recibe de verdad.
        val interest = interestTags().map(Wire::hex).toSet()
        val interestProofs = interestTags().map { Wire.hex(MeshPrivacy.tagProof(it, peerSalt)) }.toSet()
        val wanted = peerInventory.distinctBy { Wire.hex(it.ephemeralId) }
            .filter { r -> Wire.hex(r.tagProof) in interestProofs || relaying }
            .sortedByDescending { Wire.hex(it.tagProof) in interestProofs }
            .take(MAX_WANT)
        output.send(byteArrayOf(WANT) + wanted.fold(ByteArray(0)) { acc, r -> acc + r.ephemeralId })
        val peerWant = receive(input, 1 + MAX_WANT * 8) ?: return false
        if (peerWant.isEmpty() || peerWant[0] != WANT || (peerWant.size - 1) % 8 != 0) return false

        // 3. Mandar lo que el otro a pedido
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

        // 4. Recibir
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
            val id = idOf(f[0], blob) // ata el tag y el contenido: una copia reetiquetada es otro mensaje
            val key = Wire.hex(id)
            // El blob tiene que ser el anunciado con este id efimero;
            // cualkier otra cosa (incluidas copias reetiquetadas) se ignora.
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
        // Fase 7F: si los dos sabemos de copias, dos rondas de intercambio
        // despues de los blobs: resumen de tabla, trozo de entradas i sobres
        // encolados. Con tope propio, para k una sesion no se coma la radio.
        // Si el otro es viejo, BYE como siempre i a otra cosa.
        val exchange = backupExchange
        if (exchange != null && (peerCaps.toInt() and CAP_BACKUP.toInt()) != 0) {
            val mine = try { exchange(null) } catch (_: Exception) { null }
            output.send(byteArrayOf(BACKUP) + (mine ?: ByteArray(0)))
            val peerFirst = receive(input, 1 + MAX_BACKUP_FRAME_BYTES)
            if (peerFirst != null && peerFirst.isNotEmpty() && peerFirst[0] == BACKUP) {
                val answer = try {
                    exchange(peerFirst.copyOfRange(1, peerFirst.size))
                } catch (_: Exception) { null }
                output.send(byteArrayOf(BACKUP) + (answer ?: ByteArray(0)))
                val peerSecond = receive(input, 1 + MAX_BACKUP_FRAME_BYTES)
                if (peerSecond != null && peerSecond.isNotEmpty() && peerSecond[0] == BACKUP) {
                    try {
                        exchange(peerSecond.copyOfRange(1, peerSecond.size))
                    } catch (_: Exception) { }
                }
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
        // Un tag (un buzon) no puede acaparar el almacen, y un encuentro no lo puede llenar.
        if (store.values.count { !it.own && it.tag.contentEquals(e.tag) } >= MAX_RELAYED_PER_TAG) return false
        store[key] = e
        relayedCount++
        relayedBytes += e.blob.size
        return true
    }

    /** Olvida todo lo que se lleva para otros (se usa cuando el usuario deja el papel de relay). */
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

    /** Cada fase tiene su propio limite de tamaño, para que un nodo hostil no nos haga reservar megas por un mensaje de 16 bytes. */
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
        private const val BACKUP: Byte = 6
        private const val CAP_BACKUP: Byte = 1
        private const val MAX_BACKUP_FRAME_BYTES = 1024 * 1024

        fun idOf(tag: ByteArray, blob: ByteArray): ByteArray =
            MessageDigest.getInstance("SHA-256").run { update(tag); digest(blob).copyOf(8) }
    }
}
