package org.nexus.p2p.storage

import java.io.File
import java.io.FileOutputStream
import java.security.MessageDigest
import org.nexus.p2p.security.CryptoFailure
import org.nexus.p2p.security.Hkdf
import org.nexus.p2p.security.KalynaGcm
import org.nexus.p2p.security.Wire

/** Da la clave maestra de 64 bytes. En Android va envuelta por el Keystore (ver AndroidKeystoreMasterKey). */
interface MasterKeySource {
    fun load(): ByteArray
}

/**
 * Estado local cifrado: un mapa nombre -> bytes, guardado como un solo archivo Kalyna-512/512-GCM,
 * reescrito atomicamente en cada cambio. [file] == null lo deja todo en memoria (tests).
 * Ojo: no se detecta si un atacante cambia el archivo por una copia mas vieja (todabia no ay contador anti-rollback).
 */
class Vault(private val file: File?, masterKey: ByteArray) {
    private val key = Hkdf.sha512(masterKey, ByteArray(0), Wire.ascii("NEXUS/v1/vault"), KalynaGcm.KEY_BYTES)
    private val aad = MessageDigest.getInstance("SHA-512").digest(Wire.ascii("NEXUS/v1/vault-aad"))
    private val data = LinkedHashMap<String, ByteArray>()
    private var batchDepth = 0
    private var dirty = false

    init {
        if (file != null && file.exists()) {
            val raw = file.readBytes()
            if (raw.size < KalynaGcm.NONCE_BYTES + 128) throw CryptoFailure("Vault file is corrupt.")
            val packet = KalynaGcm.Packet(
                raw.copyOfRange(0, KalynaGcm.NONCE_BYTES),
                raw.copyOfRange(KalynaGcm.NONCE_BYTES, raw.size)
            )
            load(KalynaGcm.decrypt(key, aad, packet))
        }
    }

    @Synchronized fun get(name: String): ByteArray? = data[name]?.copyOf()

    /**
     * Junta varios puts/deletes en un solo commit: sin esto, cada guardado parcial
     * (sesion, chat, outbox...) buelve a cifrar i reescribe el archivo entero,
     * i un peer muy charlatan puede convertir eso en gasto de bateria i desgaste de almacenamiento. Los batches
     * anidados hacen commit una sola vez, al salir del de mas fuera; si algo falla igual se hace commit de lo
     * k ya estaba aplicado en memoria, igual k el comportamiento anterior por put.
     */
    @Synchronized fun <T> batch(block: () -> T): T {
        batchDepth++
        try {
            return block()
        } finally {
            batchDepth--
            if (batchDepth == 0 && dirty) commit()
        }
    }

    @Synchronized fun put(name: String, value: ByteArray) {
        data[name] = value.copyOf()
        commit()
    }

    @Synchronized fun putAll(values: Map<String, ByteArray>) {
        for ((name, value) in values) data[name] = value.copyOf()
        commit()
    }

    @Synchronized fun delete(name: String) {
        if (data.remove(name) != null) commit()
    }

    @Synchronized fun names(prefix: String = ""): List<String> = data.keys.filter { it.startsWith(prefix) }

    /** Serializacion en plano de las entradas elegidas (para backups). Quien llama tiene k cifrarla. */
    @Synchronized fun snapshot(excludePrefixes: List<String> = emptyList()): ByteArray =
        serialize(data.filterKeys { name -> excludePrefixes.none { name.startsWith(it) } })

    /** Contador de commits monotono guardado dentro del contenido autenticado. */
    @Synchronized fun generation(): Long = data[GEN_KEY]?.let { runCatching { Wire.toLong(it) }.getOrNull() } ?: 0L

    /**
     * Cambia todo el contenido por [snapshot] (nunca mezcla): las entradas k no esten
     * en el snapshot desaparecen, i las entradas de [dropPrefixes] se borran aunque
     * esten. El snapshot se parsea entero antes de tocar nada, asi k un snapshot
     * corrupto deja el vault como estaba. Un solo commit al final.
     */
    @Synchronized fun replaceAll(snapshot: ByteArray, dropPrefixes: List<String> = emptyList()) {
        val fields = Wire.split(snapshot)
        if (fields.size % 2 != 0) throw CryptoFailure("Vault content is corrupt.")
        val fresh = LinkedHashMap<String, ByteArray>()
        for (i in fields.indices step 2) {
            val name = Wire.string(fields[i])
            if (dropPrefixes.none { name.startsWith(it) }) fresh[name] = fields[i + 1]
        }
        val gen = maxOf(generation(), fresh[GEN_KEY]?.let { runCatching { Wire.toLong(it) }.getOrNull() } ?: 0L)
        data.clear(); data.putAll(fresh)
        data[GEN_KEY] = Wire.longBytes(gen + 1)
        commit()
    }

    /** Alias compatible para atras: restore ahora reemplaza en vez de mezclar. */
    @Synchronized fun restore(snapshot: ByteArray) = replaceAll(snapshot)

    private fun serialize(map: Map<String, ByteArray>): ByteArray =
        Wire.concat(map.flatMap { listOf(Wire.utf8(it.key), it.value) })

    private fun load(plain: ByteArray) {
        val fields = Wire.split(plain)
        if (fields.size % 2 != 0) throw CryptoFailure("Vault content is corrupt.")
        for (i in fields.indices step 2) data[Wire.string(fields[i])] = fields[i + 1]
    }

    private fun commit() {
        if (batchDepth > 0) { dirty = true; return }
        dirty = false
        if (file == null) return
        data[GEN_KEY] = Wire.longBytes(generation() + 1)
        val packet = KalynaGcm.encrypt(key, aad, serialize(data))
        // Temporal unico por commit: si dos instancias del vault (la vieja
        // todabia cerrandose i la nueba de un reinicio) escriben a la bez,
        // no se pisan el temporal entre ellas i el archivo final siempre es
        // uno entero, nunca una mezcla de dos escrituras.
        val temp = File(file.parentFile, file.name + ".tmp-" + java.util.UUID.randomUUID())
        try {
            FileOutputStream(temp).use { out ->
                out.write(packet.nonce + packet.ciphertextAndTag)
                out.flush(); out.fd.sync()
            }
            moveOver(temp, file)
        } catch (e: Exception) {
            temp.delete()
            if (e is CryptoFailure) throw e
            throw CryptoFailure("Could not write the vault.")
        }
        file.parentFile?.let { parent ->
            runCatching { java.io.RandomAccessFile(parent, "r").use { it.fd.sync() } }
        }
    }

    /**
     * Pone el temporal encima del vault sin pasar por ningun estado a
     * medias. Sin tocar android.* a proposito: este archivo tambien lo
     * compila el core de desktop (D1), donde no ay Android. I sin
     * referencias directas a java.nio.file tampoco: en Android eso es
     * API 26 i el minimo es 23, asi k lint lo rechaza aunque en tiempo
     * de ejecucion se cayera al renameTo. Por eso el move atomico va
     * por reflexion (ver [nioMoveOver]): donde java.nio.file existe
     * (Android 8+, desktop) se usa, i donde no (Android 6-7) se cae al
     * renameTo de toda la vida, k en Linux reemplaza atomicamente.
     */
    private fun moveOver(temp: File, target: File) {
        val mover = nioMoveOver
        if (mover != null) {
            // Primero atomico; si el sistema se niega (Windows con el
            // destino presente, sistema de archivos sin atomico...) se
            // prueba el move normal antes de darlo por perdido.
            try { mover(temp, target, true); return } catch (_: Throwable) { }
            try { mover(temp, target, false); return } catch (_: Throwable) { }
        }
        if (!renameOver(temp, target)) throw CryptoFailure("Could not write the vault.")
    }

    private fun renameOver(temp: File, target: File): Boolean {
        if (temp.renameTo(target)) return true
        if (target.exists()) target.delete()
        return temp.renameTo(target)
    }
}

private const val GEN_KEY = "vaultGen"

/**
 * Files.move buscado por reflexion, o null si java.nio.file no existe
 * en esta maquina (Android 6-7). Se busca una sola vez i se guarda: los
 * commits del vault no tienen k pagar la busqueda cada vez. La funcion
 * recibe temporal, destino i si el move tiene k ser atomico, i lanza
 * lo k lance Files.move (envuelto por la reflexion); quien llama ya
 * cae al move normal i al renameTo si algo sale mal.
 */
private val nioMoveOver: ((File, File, Boolean) -> Unit)? by lazy {
    runCatching {
        val filesClass = Class.forName("java.nio.file.Files")
        val pathClass = Class.forName("java.nio.file.Path")
        val copyOptionClass = Class.forName("java.nio.file.CopyOption")
        val optionsClass = java.lang.reflect.Array.newInstance(copyOptionClass, 0).javaClass
        val move = filesClass.getMethod("move", pathClass, pathClass, optionsClass)
        val toPath = File::class.java.getMethod("toPath")
        val standardClass = Class.forName("java.nio.file.StandardCopyOption")
        val replaceExisting = standardClass.getField("REPLACE_EXISTING").get(null)
        val atomicMove = standardClass.getField("ATOMIC_MOVE").get(null)
        val mover: (File, File, Boolean) -> Unit = { temp, target, atomic ->
            val options = java.lang.reflect.Array.newInstance(copyOptionClass, if (atomic) 2 else 1)
            java.lang.reflect.Array.set(options, 0, replaceExisting)
            if (atomic) java.lang.reflect.Array.set(options, 1, atomicMove)
            move.invoke(null, toPath.invoke(temp), toPath.invoke(target), options)
        }
        mover
    }.getOrNull()
}
