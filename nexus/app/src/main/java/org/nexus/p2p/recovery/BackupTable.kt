package org.nexus.p2p.recovery

import java.security.MessageDigest
import org.nexus.p2p.security.IdentityVerifier
import org.nexus.p2p.security.LocalIdentity
import org.nexus.p2p.security.Wire

/**
 * Fase 7B de la copia distribuida: la tabla k tienen todos, tipo blockchain pero
 * sin mineria ni consenso, k eso gastaria bateria i no hace falta. Es un registro
 * de entradas firmadas k se propagan i se fusionan por union: cada entrada abla
 * solo de su firmante, asi k si dos tablas difieren se juntan las entradas validas
 * i no ay conflictos k votar. Nadie puede falsificar la entrada de otro por k va
 * firmada, i el numero de usuario tiene k salir de la clave k firma.
 *
 * Tipos de entrada:
 * - ANUNCIO: un voluntario dice su clave X25519 de copias, en k reles tiene buzon
 *   i cuanta cuota ofrece. Caduca en 48 h i se renueva con un latido diario. Sin
 *   anuncio vigente nadie es elegible como guardian.
 * - GUARDA: un guardian dice k guarda una parte concreta, con un token firmado
 *   por la clave de la copia k le autoriza a guardar esa parte i ninguna otra.
 *   Sin token del dueño la entrada no vale: nadie se inventa guardas de copias
 *   ajenas ni inunda la tabla con copias k no existen.
 * - REVOCA: el dueño invalida una copia entera asta una epoca.
 * - LIBERA: un guardian anuncia k deja una parte, para k la reparacion actue ya.
 * - MANIFIESTO: el manifiesto NXB3 firmado de la 7A, para saber k partes ay.
 *
 * Cada entrada lleva una prueva de trabajo de 20 bits a cero: crear un numero de
 * usuario es gratis, asi k esto no elimina el Sybil pero hace caro inundar la
 * tabla con miles de identidades basura. Las entradas caducadas se purgan: la
 * tabla es una foto viva de quien guarda k ahora, no una cadena eterna.
 *
 * La sincronizacion entre dos nodos es por resumen: raices de Merkle por cubos
 * de ids + un filtro de Bloom. Solo viajan los ids de los cubos k difieren i
 * luego las entradas k faltan, nada de mandar la tabla entera cada vez. Aqui
 * todabia no ay red de verdad: los mensajes son bytes i el transporte k los
 * mueva (buzon de rele o Bluetooth) viene en fases siguientes.
 */

enum class TipoEntrada { ANUNCIO, GUARDA, REVOCA, LIBERA, MANIFIESTO }

/** Una entrada de la tabla ya verificada. Los campos k no aplican a su tipo van a null o 0. */
class EntradaTabla internal constructor(
    val tipo: TipoEntrada,
    val id: ByteArray,
    val numeroFirmante: ByteArray,
    val claveFirmante: ByteArray,
    val emitidaEn: Long,
    val caducaEn: Long,
    val raw: ByteArray,
    val claveX25519: ByteArray? = null,
    val reles: List<String> = emptyList(),
    val cuotaBytes: Long = 0,
    val versionProtocolo: Int = 0,
    val numeroCopia: ByteArray? = null,
    val claveDueno: ByteArray? = null,
    val epoca: Long = 0,
    val franja: Int = 0,
    val indice: Int = 0,
    val hashParte: ByteArray? = null,
    val tamanoParte: Int = 0,
    val manifiesto: DistributedBackup.ManifestInfo? = null
)

/** Referencia a una parte i cuantas replicas vivas tiene segun la tabla. */
class ReferenciaParte(val franja: Int, val indice: Int, val replicas: Int)

/**
 * Crear i parsear entradas. Parsear es estricto como en la fase 2: formato,
 * tamaños, rangos, caducidad, numero sacado de la clave, prueva de trabajo i
 * firma. Lo k no pasa devuelve null i no se repropaga.
 */
object EntradasTabla {
    const val POW_BITS = 20
    const val VERSION_PROTOCOLO = 1
    const val TTL_ANUNCIO_MS = 48L * 3600 * 1000
    const val TTL_GUARDA_MS = 30L * 24 * 3600 * 1000
    const val TTL_LIBERA_MS = 30L * 24 * 3600 * 1000
    const val TTL_REVOCA_MS = 90L * 24 * 3600 * 1000
    const val TTL_MANIFIESTO_MS = 90L * 24 * 3600 * 1000
    const val MAX_ENTRADA_BYTES = 32 * 1024
    const val MAX_RELES = 8
    const val MAX_CUOTA_BYTES = 1024L * 1024 * 1024

    private const val DESFASE_MS = 5L * 60 * 1000
    private const val MAX_FRANJAS = 64

    /** Anuncio de voluntario: clave X25519 de copias, reles con buzon i cuota ofrecida. */
    fun anuncio(
        identidad: LocalIdentity,
        claveX25519: ByteArray,
        reles: List<String>,
        cuotaBytes: Long,
        ahora: Long,
        ttlMs: Long = TTL_ANUNCIO_MS,
        powBits: Int = POW_BITS
    ): ByteArray {
        require(claveX25519.size == 32 && claveX25519.any { it != 0.toByte() }) { "Invalid X25519 key." }
        require(reles.size <= MAX_RELES && reles.distinct().size == reles.size &&
            reles.all { releValido(it) }) { "Invalid relays." }
        require(cuotaBytes in 0..MAX_CUOTA_BYTES) { "Invalid quota." }
        val campos = base(TipoEntrada.ANUNCIO, identidad.signingPublicKey, ahora, ttlMs) + listOf(
            claveX25519,
            Wire.concat(reles.map { Wire.utf8(it) }),
            Wire.longBytes(cuotaBytes),
            Wire.intBytes(VERSION_PROTOCOLO)
        )
        return sellar(campos, powBits) { identidad.sign(it) }
    }

    /**
     * Token de colocacion: el dueño autoriza a un numero de usuario concreto a
     * guardar una parte concreta asta una fecha. Sin esto no ay GUARDA valido.
     */
    fun tokenColocacion(
        claves: DistributedBackup.CopyKeys,
        numeroGuardian: ByteArray,
        epoca: Long,
        franja: Int,
        indice: Int,
        hashParte: ByteArray,
        caducaEn: Long
    ): ByteArray {
        require(numeroGuardian.size == DistributedBackup.NUMBER_BYTES) { "Invalid user number." }
        require(epoca >= 0 && franja in 0 until MAX_FRANJAS && indice in 0 until DistributedBackup.N) {
            "Invalid part reference."
        }
        require(hashParte.size == 64) { "Invalid part hash." }
        val campos = listOf(
            Wire.ascii("NXB3T"), claves.copyNumber, claves.ownerPublicKey, numeroGuardian,
            Wire.longBytes(epoca), Wire.intBytes(franja), Wire.intBytes(indice),
            hashParte, Wire.longBytes(caducaEn)
        )
        return Wire.concat(campos + claves.sign(Wire.concat(campos)))
    }

    /** El guardian anuncia k guarda una parte, con el token del dueño dentro. */
    fun guarda(
        identidad: LocalIdentity,
        numeroCopia: ByteArray,
        claveDueno: ByteArray,
        epoca: Long,
        franja: Int,
        indice: Int,
        hashParte: ByteArray,
        tamanoParte: Int,
        token: ByteArray,
        ahora: Long,
        ttlMs: Long = TTL_GUARDA_MS,
        powBits: Int = POW_BITS
    ): ByteArray {
        require(numeroCopia.size == DistributedBackup.NUMBER_BYTES && claveDueno.size == 32) {
            "Invalid copy reference."
        }
        require(epoca >= 0 && franja in 0 until MAX_FRANJAS && indice in 0 until DistributedBackup.N) {
            "Invalid part reference."
        }
        require(hashParte.size == 64 && tamanoParte in 1..128 * 1024) { "Invalid part." }
        val campos = base(TipoEntrada.GUARDA, identidad.signingPublicKey, ahora, ttlMs) + listOf(
            numeroCopia, claveDueno, Wire.longBytes(epoca), Wire.intBytes(franja),
            Wire.intBytes(indice), hashParte, Wire.intBytes(tamanoParte), token
        )
        return sellar(campos, powBits) { identidad.sign(it) }
    }

    /** El dueño invalida su copia asta esa epoca incluida. Firma la clave de la copia. */
    fun revoca(
        claves: DistributedBackup.CopyKeys,
        epoca: Long,
        ahora: Long,
        ttlMs: Long = TTL_REVOCA_MS,
        powBits: Int = POW_BITS
    ): ByteArray {
        require(epoca >= 0) { "Invalid epoch." }
        val campos = base(TipoEntrada.REVOCA, claves.ownerPublicKey, ahora, ttlMs) + listOf(
            claves.copyNumber, Wire.longBytes(epoca)
        )
        return sellar(campos, powBits) { claves.sign(it) }
    }

    /** Un guardian deja una parte: la reparacion tiene k enterarse ya, sin esperar caducidades. */
    fun libera(
        identidad: LocalIdentity,
        numeroCopia: ByteArray,
        epoca: Long,
        franja: Int,
        indice: Int,
        hashParte: ByteArray,
        ahora: Long,
        ttlMs: Long = TTL_LIBERA_MS,
        powBits: Int = POW_BITS
    ): ByteArray {
        require(numeroCopia.size == DistributedBackup.NUMBER_BYTES && hashParte.size == 64) {
            "Invalid part reference."
        }
        require(epoca >= 0 && franja in 0 until MAX_FRANJAS && indice in 0 until DistributedBackup.N) {
            "Invalid part reference."
        }
        val campos = base(TipoEntrada.LIBERA, identidad.signingPublicKey, ahora, ttlMs) + listOf(
            numeroCopia, Wire.longBytes(epoca), Wire.intBytes(franja),
            Wire.intBytes(indice), hashParte
        )
        return sellar(campos, powBits) { identidad.sign(it) }
    }

    /** El manifiesto NXB3 de la 7A metido en la tabla, firmado por la clave de la copia. */
    fun manifiesto(
        claves: DistributedBackup.CopyKeys,
        manifiestoRaw: ByteArray,
        ahora: Long,
        ttlMs: Long = TTL_MANIFIESTO_MS,
        powBits: Int = POW_BITS
    ): ByteArray {
        val info = DistributedBackup.parseManifest(manifiestoRaw)
        require(info != null && info.copyNumber.contentEquals(claves.copyNumber) &&
            info.ownerPublicKey.contentEquals(claves.ownerPublicKey)) { "Manifest does not match this copy." }
        val campos = base(TipoEntrada.MANIFIESTO, claves.ownerPublicKey, ahora, ttlMs) +
            listOf(manifiestoRaw)
        return sellar(campos, powBits) { claves.sign(it) }
    }

    /**
     * Verifica una entrada suelta contra el reloj [ahora]. Caducada, falsificada,
     * sin prueva de trabajo o con el token mal: null, i a otra cosa.
     */
    fun parse(raw: ByteArray, ahora: Long, powBits: Int = POW_BITS): EntradaTabla? = try {
        if (raw.size !in 100..MAX_ENTRADA_BYTES) null else parseInterno(raw, ahora, powBits)
    } catch (_: Exception) {
        null
    }

    private fun parseInterno(raw: ByteArray, ahora: Long, powBits: Int): EntradaTabla? {
        val f = Wire.split(raw, maxFields = 16, maxFieldBytes = MAX_ENTRADA_BYTES)
        if (f.size < 8 || Wire.string(f[0]) != "NXBT1") return null
        val tipo = TipoEntrada.values().firstOrNull { it.name == Wire.string(f[1]) } ?: return null
        val camposEsperados = when (tipo) {
            TipoEntrada.ANUNCIO -> 12
            TipoEntrada.GUARDA -> 16
            TipoEntrada.REVOCA -> 10
            TipoEntrada.LIBERA -> 13
            TipoEntrada.MANIFIESTO -> 9
        }
        if (f.size != camposEsperados) return null
        if (f[2].size != DistributedBackup.NUMBER_BYTES || f[3].size != 32 ||
            f[4].size != 8 || f[5].size != 8 ||
            f[f.size - 2].size != 8 || f[f.size - 1].size != 64
        ) return null
        val emitida = Wire.toLong(f[4])
        val caduca = Wire.toLong(f[5])
        val ttlMax = when (tipo) {
            TipoEntrada.ANUNCIO -> TTL_ANUNCIO_MS
            TipoEntrada.GUARDA -> TTL_GUARDA_MS
            TipoEntrada.LIBERA -> TTL_LIBERA_MS
            TipoEntrada.REVOCA -> TTL_REVOCA_MS
            TipoEntrada.MANIFIESTO -> TTL_MANIFIESTO_MS
        }
        // Relojes con un poco de desfase si, viajes en el tiempo no: ni emitida
        // en el futuro lejano ni caducidades absurdas k llenen la tabla para siempre.
        if (emitida > ahora + DESFASE_MS || caduca <= ahora || caduca <= emitida ||
            caduca - emitida > ttlMax + DESFASE_MS
        ) return null
        // El numero tiene k salir de la clave k firma, si no cualquiera anuncia
        // el numero de otro i la tabla no vale na.
        if (!DistributedBackup.userNumber(f[3]).contentEquals(f[2])) return null
        if (!powValida(f, powBits)) return null
        if (!IdentityVerifier.verify(f[3], Wire.concat(f.dropLast(1)), f[f.size - 1])) return null

        val id = sha512(raw).copyOf(16)
        return when (tipo) {
            TipoEntrada.ANUNCIO -> {
                if (f[6].size != 32 || f[6].all { it == 0.toByte() } ||
                    f[8].size != 8 || f[9].size != 4
                ) return null
                val reles = Wire.split(f[7], maxFields = MAX_RELES, maxFieldBytes = 128)
                    .map { Wire.string(it) }
                val cuota = Wire.toLong(f[8])
                if (reles.distinct().size != reles.size || !reles.all { releValido(it) } ||
                    cuota !in 0..MAX_CUOTA_BYTES || Wire.toInt(f[9]) != VERSION_PROTOCOLO
                ) return null
                EntradaTabla(
                    tipo, id, f[2], f[3], emitida, caduca, raw,
                    claveX25519 = f[6], reles = reles, cuotaBytes = cuota,
                    versionProtocolo = VERSION_PROTOCOLO
                )
            }
            TipoEntrada.GUARDA -> {
                if (f[6].size != DistributedBackup.NUMBER_BYTES || f[7].size != 32 ||
                    f[8].size != 8 || f[9].size != 4 || f[10].size != 4 ||
                    f[11].size != 64 || f[12].size != 4
                ) return null
                val epoca = Wire.toLong(f[8])
                val franja = Wire.toInt(f[9])
                val indice = Wire.toInt(f[10])
                val tamano = Wire.toInt(f[12])
                if (epoca < 0 || franja !in 0 until MAX_FRANJAS ||
                    indice !in 0 until DistributedBackup.N || tamano !in 1..128 * 1024
                ) return null
                // El numero de copia sale de la clave del dueño i el token tiene
                // k autorizar a este guardian esa parte exacta: ni otra parte,
                // ni otro guardian, ni caducado.
                if (!numeroCopiaDe(f[7]).contentEquals(f[6])) return null
                if (!tokenValido(f[13], f[6], f[7], f[2], epoca, franja, indice, f[11], ahora, caduca)) {
                    return null
                }
                EntradaTabla(
                    tipo, id, f[2], f[3], emitida, caduca, raw,
                    numeroCopia = f[6], claveDueno = f[7], epoca = epoca, franja = franja,
                    indice = indice, hashParte = f[11], tamanoParte = tamano
                )
            }
            TipoEntrada.REVOCA -> {
                if (f[6].size != DistributedBackup.NUMBER_BYTES || f[7].size != 8) return null
                val epoca = Wire.toLong(f[7])
                // Solo el dueño revoca: la clave k firma es la de la copia i el
                // numero de copia tiene k salir de ella.
                if (epoca < 0 || !numeroCopiaDe(f[3]).contentEquals(f[6])) return null
                EntradaTabla(
                    tipo, id, f[2], f[3], emitida, caduca, raw,
                    numeroCopia = f[6], claveDueno = f[3], epoca = epoca
                )
            }
            TipoEntrada.LIBERA -> {
                if (f[6].size != DistributedBackup.NUMBER_BYTES || f[7].size != 8 ||
                    f[8].size != 4 || f[9].size != 4 || f[10].size != 64
                ) return null
                val epoca = Wire.toLong(f[7])
                val franja = Wire.toInt(f[8])
                val indice = Wire.toInt(f[9])
                if (epoca < 0 || franja !in 0 until MAX_FRANJAS ||
                    indice !in 0 until DistributedBackup.N
                ) return null
                EntradaTabla(
                    tipo, id, f[2], f[3], emitida, caduca, raw,
                    numeroCopia = f[6], epoca = epoca, franja = franja,
                    indice = indice, hashParte = f[10]
                )
            }
            TipoEntrada.MANIFIESTO -> {
                val info = DistributedBackup.parseManifest(f[6]) ?: return null
                if (!info.ownerPublicKey.contentEquals(f[3]) ||
                    !info.copyNumber.contentEquals(numeroCopiaDe(f[3]))
                ) return null
                EntradaTabla(
                    tipo, id, f[2], f[3], emitida, caduca, raw,
                    numeroCopia = info.copyNumber, claveDueno = info.ownerPublicKey,
                    epoca = info.epoch, manifiesto = info
                )
            }
        }
    }

    private fun tokenValido(
        token: ByteArray,
        numeroCopia: ByteArray,
        claveDueno: ByteArray,
        numeroGuardian: ByteArray,
        epoca: Long,
        franja: Int,
        indice: Int,
        hashParte: ByteArray,
        ahora: Long,
        caducaGuarda: Long
    ): Boolean = try {
        // Fase 7E: tambien vale el token de reparacion pre-firmado por el
        // dueño (NXB3RT, sin guardian concreto pero con maximo de usos). K
        // de verdad falten replicas i keden usos lo comprueva el guardian
        // nuevo contra su tabla antes de guardar; aqui solo la firma i k
        // autoriza esta parte exacta asta una fecha k cubra el GUARDA.
        val reparacion = TokensReparacion.parse(token)
        if (reparacion != null) {
            reparacion.numeroCopia.contentEquals(numeroCopia) &&
                reparacion.claveDueno.contentEquals(claveDueno) &&
                reparacion.epoca == epoca && reparacion.franja == franja &&
                reparacion.indice == indice &&
                reparacion.hashParte.contentEquals(hashParte) &&
                reparacion.caducaEn > ahora && reparacion.caducaEn >= caducaGuarda
        } else {
        val t = Wire.split(token, maxFields = 10, maxFieldBytes = 64)
        t.size == 10 && Wire.string(t[0]) == "NXB3T" &&
            t[1].contentEquals(numeroCopia) && t[2].contentEquals(claveDueno) &&
            t[3].contentEquals(numeroGuardian) &&
            t[4].size == 8 && Wire.toLong(t[4]) == epoca &&
            t[5].size == 4 && Wire.toInt(t[5]) == franja &&
            t[6].size == 4 && Wire.toInt(t[6]) == indice &&
            t[7].contentEquals(hashParte) &&
            t[8].size == 8 && Wire.toLong(t[8]) > ahora && Wire.toLong(t[8]) >= caducaGuarda &&
            t[9].size == 64 &&
            IdentityVerifier.verify(claveDueno, Wire.concat(t.dropLast(1)), t[9])
        }
    } catch (_: Exception) {
        false
    }

    private fun base(tipo: TipoEntrada, clavePublica: ByteArray, ahora: Long, ttlMs: Long): List<ByteArray> {
        require(ttlMs > 0) { "Invalid TTL." }
        return listOf(
            Wire.ascii("NXBT1"), Wire.ascii(tipo.name),
            DistributedBackup.userNumber(clavePublica), clavePublica,
            Wire.longBytes(ahora), Wire.longBytes(ahora + ttlMs)
        )
    }

    // Busca un nonce con los bits a cero pedidos i firma todo junto. Con 20 bits
    // es como un segundo en un movil modesto, una vez por entrada.
    private fun sellar(campos: List<ByteArray>, powBits: Int, firmar: (ByteArray) -> ByteArray): ByteArray {
        require(powBits in 0..32) { "Invalid proof-of-work bits." }
        val cuerpo = Wire.concat(campos)
        var nonce = 0L
        while (true) {
            val nonceBytes = Wire.longBytes(nonce)
            if (bitsACero(sha512("NEXUS/table-pow/v1", cuerpo, nonceBytes)) >= powBits) {
                val conNonce = campos + nonceBytes
                return Wire.concat(conNonce + firmar(Wire.concat(conNonce)))
            }
            nonce++
        }
    }

    private fun powValida(campos: List<ByteArray>, powBits: Int): Boolean {
        if (powBits <= 0) return true
        val cuerpo = Wire.concat(campos.dropLast(2))
        return bitsACero(sha512("NEXUS/table-pow/v1", cuerpo, campos[campos.size - 2])) >= powBits
    }

    private fun bitsACero(hash: ByteArray): Int {
        var bits = 0
        for (byte in hash) {
            val valor = byte.toInt() and 0xff
            if (valor == 0) {
                bits += 8
            } else {
                bits += Integer.numberOfLeadingZeros(valor) - 24
                return bits
            }
        }
        return bits
    }

    private fun numeroCopiaDe(claveDueno: ByteArray): ByteArray =
        sha512("NEXUS/copy-number/v1", claveDueno).copyOf(DistributedBackup.NUMBER_BYTES)

    private fun releValido(rele: String): Boolean {
        if (rele.isEmpty() || rele.length > 128 || rele.any { it.isWhitespace() || it.isISOControl() } ||
            rele.contains("://")
        ) return false
        val corte = rele.lastIndexOf(':')
        if (corte <= 0 || corte == rele.length - 1) return false
        val puerto = rele.substring(corte + 1)
        if (!puerto.all { it.isDigit() }) return false
        val numeroPuerto = puerto.toIntOrNull() ?: return false
        return numeroPuerto in 1..65535
    }

    internal fun sha512(label: String, vararg partes: ByteArray): ByteArray {
        val digest = MessageDigest.getInstance("SHA-512")
        digest.update(Wire.ascii(label))
        partes.forEach(digest::update)
        return digest.digest()
    }

    internal fun sha512(datos: ByteArray): ByteArray =
        MessageDigest.getInstance("SHA-512").digest(datos)
}

/**
 * La tabla local: entradas verificadas, fusion por union, consultas de replicas
 * i sincronizacion por resumen. No es secreta (es publica entre usuarios), asi k
 * se puede guardar fuera del Vault con [serializar] i recuperar con [restaurar]
 * cuando la fase de red la enganche; aqui todabia nadie la persiste solo.
 *
 * Los topes se aplican de forma determinista segun el conjunto de entradas, no
 * segun el orden de llegada: si no, dos nodos k reciben lo mismo en distinto
 * orden se quedarian con tablas distintas i la fusion no convergeria.
 */
class BackupTable(
    private val reloj: () -> Long = System::currentTimeMillis,
    private val maxBytes: Long = MAX_TABLA_BYTES,
    private val maxEntradas: Int = 250_000,
    private val maxGuardaPorUsuario: Int = 16_384,
    private val powBits: Int = EntradasTabla.POW_BITS
) {
    private val entradas = LinkedHashMap<String, EntradaTabla>()
    private var bytes = 0L

    // Primera vez k se vio cada numero anunciandose, para la antiguedad de la
    // eleccion de guardianes: una identidad recien creada entra ultima en la cola.
    private val primeraVezVisto = HashMap<String, Long>()

    val cantidad: Int get() = entradas.size
    val tamanoBytes: Long get() = bytes

    /** Mete una entrada suelta. Invalida, caducada o repetida: false i no se guarda. */
    @Synchronized
    fun agregar(raw: ByteArray): Boolean {
        val entrada = EntradasTabla.parse(raw, reloj(), powBits) ?: return false
        if (!insertar(entrada)) return false
        aplicarTopes()
        return entradas.containsKey(Wire.hex(entrada.id))
    }

    /**
     * Fusion por union con entradas sueltas: devuelve cuantas nuevas entraron.
     * Idempotente i conmutativa, k es lo k hace k el gossip converja sin votar na.
     */
    @Synchronized
    fun fusionar(raws: List<ByteArray>): Int {
        var nuevas = 0
        for (raw in raws) {
            val entrada = EntradasTabla.parse(raw, reloj(), powBits) ?: continue
            if (insertar(entrada)) nuevas++
        }
        if (nuevas > 0) aplicarTopes()
        return nuevas
    }

    /** Fusion con otra tabla entera, como cuando dos nodos se encuentran. */
    fun fusionar(otra: BackupTable): Int = fusionar(otra.entradasRaw())

    /** Todas las entradas en crudo, ordenadas por id para k el resultado sea estable. */
    @Synchronized
    fun entradasRaw(): List<ByteArray> =
        entradas.values.sortedBy { Wire.hex(it.id) }.map { it.raw.copyOf() }

    /** Purga caducadas. Devuelve cuantas se fueron. */
    @Synchronized
    fun purgarCaducadas(): Int {
        val ahora = reloj()
        val muertas = entradas.values.filter { it.caducaEn <= ahora }
        for (entrada in muertas) quitar(entrada)
        return muertas.size
    }

    /** El anuncio vigente mas nuevo de un usuario, o null si no se anuncia o caduco. */
    @Synchronized
    fun anuncioDe(numeroUsuario: ByteArray): EntradaTabla? {
        val ahora = reloj()
        return entradas.values
            .filter {
                it.tipo == TipoEntrada.ANUNCIO && it.caducaEn > ahora &&
                    it.numeroFirmante.contentEquals(numeroUsuario)
            }
            .maxWithOrNull(compareBy({ it.emitidaEn }, { Wire.hex(it.id) }))
    }

    /** Voluntarios con anuncio vigente, uno por numero de usuario, el mas nuevo. */
    @Synchronized
    fun voluntarios(): List<EntradaTabla> {
        val ahora = reloj()
        return entradas.values
            .filter { it.tipo == TipoEntrada.ANUNCIO && it.caducaEn > ahora }
            .groupBy { Wire.hex(it.numeroFirmante) }
            .values.map { grupo -> grupo.maxWith(compareBy({ it.emitidaEn }, { Wire.hex(it.id) })) }
            .sortedBy { Wire.hex(it.numeroFirmante) }
    }

    /** Primera vez k se vio anunciar a ese numero en esta tabla, o null si nunca. */
    @Synchronized
    fun primeraVezVisto(numeroUsuario: ByteArray): Long? =
        primeraVezVisto[Wire.hex(numeroUsuario)]

    /** El manifiesto vigente de una copia: la epoca mas nueva k no este revocada. */
    @Synchronized
    fun manifiestoDe(numeroCopia: ByteArray): EntradaTabla? {
        val ahora = reloj()
        val revocadaHasta = epocaRevocadaHasta(numeroCopia)
        return entradas.values
            .filter {
                it.tipo == TipoEntrada.MANIFIESTO && it.caducaEn > ahora &&
                    it.numeroCopia?.contentEquals(numeroCopia) == true && it.epoca > revocadaHasta
            }
            .maxWithOrNull(compareBy({ it.epoca }, { it.emitidaEn }, { Wire.hex(it.id) }))
    }

    /** Numeros de copia conocidos por manifiesto o por guardas vivos. */
    @Synchronized
    fun copiasConocidas(): List<ByteArray> {
        val ahora = reloj()
        return entradas.values
            .filter {
                (it.tipo == TipoEntrada.MANIFIESTO || it.tipo == TipoEntrada.GUARDA) &&
                    it.caducaEn > ahora && it.numeroCopia != null
            }
            .map { it.numeroCopia!! }
            .distinctBy { Wire.hex(it) }
            .sortedBy { Wire.hex(it) }
    }

    /**
     * Guardianes vivos de una parte concreta: GUARDA no caducado, sin LIBERA
     * posterior, copia no revocada en esa epoca i anuncio vigente del guardian.
     * Un guardian cuenta una sola vez aunque anuncie la misma parte dos veces, i
     * si guarda dos indices distintos de la misma franja (prohibido) solo le
     * cuenta el indice menor: la violacion se ve con [violaciones] pero no
     * infla las replicas.
     */
    @Synchronized
    fun guardianesDe(numeroCopia: ByteArray, epoca: Long, franja: Int, indice: Int): List<EntradaTabla> {
        if (epoca <= epocaRevocadaHasta(numeroCopia)) return emptyList()
        val ahora = reloj()
        val conAnuncio = voluntarios().map { Wire.hex(it.numeroFirmante) }.toSet()
        val candidatos = entradas.values.filter {
            it.tipo == TipoEntrada.GUARDA && it.caducaEn > ahora &&
                it.numeroCopia?.contentEquals(numeroCopia) == true &&
                it.epoca == epoca && it.franja == franja &&
                Wire.hex(it.numeroFirmante) in conAnuncio &&
                !liberada(it)
        }
        // Una persona, una parte por franja: de cada guardian solo cuenta su
        // indice menor en esa franja, los demas son violacion, no replica.
        val indiceQueCuenta = candidatos.groupBy { Wire.hex(it.numeroFirmante) }
            .mapValues { (_, grupo) -> grupo.minOf { it.indice } }
        return candidatos
            .filter { it.indice == indice && indiceQueCuenta[Wire.hex(it.numeroFirmante)] == indice }
            .groupBy { Wire.hex(it.numeroFirmante) }
            .values.map { grupo -> grupo.maxWith(compareBy({ it.emitidaEn }, { Wire.hex(it.id) })) }
            .sortedBy { Wire.hex(it.numeroFirmante) }
    }

    /** Cuantas replicas vivas tiene una parte. Lo pedido son minimo 3 personas. */
    fun replicasDe(numeroCopia: ByteArray, epoca: Long, franja: Int, indice: Int): Int =
        guardianesDe(numeroCopia, epoca, franja, indice).size

    /**
     * Partes de la epoca vigente de una copia por debajo del minimo de replicas,
     * para k la reparacion sepa donde actuar. Las franjas salen del manifiesto;
     * sin manifiesto se infieren de los guardas k aya.
     */
    @Synchronized
    fun partesBajoMinimo(numeroCopia: ByteArray, minimo: Int = 3): List<ReferenciaParte> {
        val manifiesto = manifiestoDe(numeroCopia)
        val epoca: Long
        val franjas: Int
        if (manifiesto?.manifiesto != null) {
            epoca = manifiesto.epoca
            franjas = manifiesto.manifiesto.stripeCount
        } else {
            val ahora = reloj()
            val guardas = entradas.values.filter {
                it.tipo == TipoEntrada.GUARDA && it.caducaEn > ahora &&
                    it.numeroCopia?.contentEquals(numeroCopia) == true
            }
            if (guardas.isEmpty()) return emptyList()
            epoca = guardas.maxOf { it.epoca }
            if (epoca <= epocaRevocadaHasta(numeroCopia)) return emptyList()
            franjas = guardas.filter { it.epoca == epoca }.maxOf { it.franja } + 1
        }
        val resultado = ArrayList<ReferenciaParte>()
        for (franja in 0 until franjas) {
            for (indice in 0 until DistributedBackup.N) {
                val replicas = replicasDe(numeroCopia, epoca, franja, indice)
                if (replicas < minimo) resultado += ReferenciaParte(franja, indice, replicas)
            }
        }
        return resultado
    }

    /**
     * Guardas vivos k rompen la regla de una parte por persona i franja: el
     * mismo guardian con dos indices distintos de la misma franja de una copia.
     * Se devuelven los k sobran (todos menos el indice menor de cada guardian).
     */
    @Synchronized
    fun violaciones(): List<EntradaTabla> {
        val ahora = reloj()
        return entradas.values
            .filter { it.tipo == TipoEntrada.GUARDA && it.caducaEn > ahora && !liberada(it) }
            .groupBy {
                "${Wire.hex(it.numeroFirmante)}|${Wire.hex(it.numeroCopia!!)}|${it.epoca}|${it.franja}"
            }
            .values.flatMap { grupo ->
                val indices = grupo.map { it.indice }.distinct()
                if (indices.size <= 1) emptyList()
                else grupo.filter { it.indice != indices.min() }
            }
            .sortedBy { Wire.hex(it.id) }
    }

    // ------------------------------------------------------------ sincronizar

    /**
     * Resumen para el otro nodo: raiz de Merkle, filtro de Bloom de ids i raiz
     * de cada uno de los 256 cubos de ids. Con esto el otro sabe k cubos
     * difieren sin k viaje la tabla entera.
     */
    @Synchronized
    fun resumen(): ByteArray {
        val raices = raicesCubos()
        val raiz = EntradasTabla.sha512(raices.fold(ByteArray(0)) { acc, r -> acc + r }).copyOf(32)
        return Wire.concat(
            Wire.ascii("NXBT-SYNC1"), Wire.intBytes(entradas.size), raiz, bloom(),
            raices.fold(ByteArray(0)) { acc, r -> acc + r }
        )
    }

    /**
     * Mis ids en los cubos cuya raiz difiere de la del resumen remoto. Si las
     * raices coinciden todos, la lista va vacia: ya estamos sincronizados.
     */
    @Synchronized
    fun idsEnCubosDistintos(resumenRemoto: ByteArray): ByteArray {
        val remoto = parseResumen(resumenRemoto) ?: return mensajeIds(emptyList())
        val mias = raicesCubos()
        val cubos = (0 until CUBOS).filter { !mias[it].contentEquals(remoto[it]) }.toSet()
        if (cubos.isEmpty()) return mensajeIds(emptyList())
        val ids = entradas.values.map { it.id }
            .filter { (it[0].toInt() and 0xff) in cubos }
            .sortedBy { Wire.hex(it) }
        return mensajeIds(ids)
    }

    /** De los ids k me enseña el otro, los k yo no tengo i le pido. */
    @Synchronized
    fun pedirIds(idsRemotos: ByteArray): ByteArray {
        val ids = parseIds(idsRemotos)
        return mensajeIds(ids.filter { !entradas.containsKey(Wire.hex(it)) })
    }

    /** Las entradas en crudo de los ids pedidos, en un solo mensaje. */
    @Synchronized
    fun entradasPara(idsPedidos: ByteArray): ByteArray {
        val raws = parseIds(idsPedidos).mapNotNull { entradas[Wire.hex(it)]?.raw }
        return Wire.concat(listOf(Wire.ascii("NXBT-ENT1")) + raws)
    }

    /** Recibe un mensaje de entradas del otro i las fusiona. Devuelve las nuevas. */
    fun recibirEntradas(mensaje: ByteArray): Int {
        val campos = try {
            Wire.split(mensaje, maxFields = 65_536, maxFieldBytes = EntradasTabla.MAX_ENTRADA_BYTES)
        } catch (_: Exception) {
            return 0
        }
        if (campos.isEmpty() || Wire.string(campos[0]) != "NXBT-ENT1") return 0
        return fusionar(campos.drop(1))
    }

    /**
     * Sincroniza con otra tabla usando solo los mensajes de bytes de arriba, en
     * los dos sentidos, como aran el buzon de rele i el Bluetooth. Devuelve
     * cuantas entradas nuevas entraron entre las dos. Repetirlo no mueve nada.
     */
    fun sincronizarCon(otra: BackupTable): Int {
        var movidas = 0
        // Yo le pido a la otra lo k me falta i ella a mi, troceando los ids
        // para k ningun mensaje se aga gigante con tablas grandes.
        val idsOtra = parseIds(otra.idsEnCubosDistintos(resumen()))
        for (trozo in idsOtra.chunked(MAX_IDS_POR_MENSAJE)) {
            movidas += recibirEntradas(otra.entradasPara(pedirIds(mensajeIds(trozo))))
        }
        val idsMios = parseIds(idsEnCubosDistintos(otra.resumen()))
        for (trozo in idsMios.chunked(MAX_IDS_POR_MENSAJE)) {
            movidas += otra.recibirEntradas(entradasPara(otra.pedirIds(mensajeIds(trozo))))
        }
        return movidas
    }

    // ------------------------------------------------------------- persistir

    /** La tabla entera en bytes, para guardarla donde toque. No es secreta. */
    @Synchronized
    fun serializar(): ByteArray {
        val antiguedad = primeraVezVisto.entries.sortedBy { it.key }
            .flatMap { listOf(Wire.unhex(it.key), Wire.longBytes(it.value)) }
        return Wire.concat(
            listOf(Wire.ascii("NXBT-TABLA1"), Wire.concat(antiguedad)) + entradasRaw()
        )
    }

    companion object {
        const val MAX_TABLA_BYTES = 64L * 1024 * 1024
        private const val CUBOS = 256
        private const val BLOOM_BYTES = 1024
        private const val MAX_IDS_POR_MENSAJE = 10_000

        /**
         * Recupera una tabla serializada verificando cada entrada otra vez: lo
         * guardado en disco no se cree a ciegas, i lo caducado no resucita.
         */
        fun restaurar(
            datos: ByteArray,
            reloj: () -> Long = System::currentTimeMillis,
            maxBytes: Long = MAX_TABLA_BYTES,
            maxEntradas: Int = 250_000,
            maxGuardaPorUsuario: Int = 16_384,
            powBits: Int = EntradasTabla.POW_BITS
        ): BackupTable {
            val tabla = BackupTable(reloj, maxBytes, maxEntradas, maxGuardaPorUsuario, powBits)
            val campos = try {
                Wire.split(datos, maxFields = 300_000, maxFieldBytes = 4 * 1024 * 1024)
            } catch (_: Exception) {
                return tabla
            }
            if (campos.size < 2 || Wire.string(campos[0]) != "NXBT-TABLA1") return tabla
            tabla.fusionar(campos.drop(2))
            // La antiguedad guardada manda si es anterior a la de ahora.
            try {
                val pares = Wire.split(campos[1], maxFields = 200_000, maxFieldBytes = 16)
                var i = 0
                while (i + 1 < pares.size) {
                    if (pares[i].size == DistributedBackup.NUMBER_BYTES && pares[i + 1].size == 8) {
                        val clave = Wire.hex(pares[i])
                        val cuando = Wire.toLong(pares[i + 1])
                        val previa = tabla.primeraVezVisto[clave]
                        if (previa == null || cuando < previa) tabla.primeraVezVisto[clave] = cuando
                    }
                    i += 2
                }
            } catch (_: Exception) {
                // Antiguedad rota: se ignora, las entradas ya estan verificadas.
            }
            return tabla
        }
    }

    // ---------------------------------------------------------------- interno

    private fun insertar(entrada: EntradaTabla): Boolean {
        val clave = Wire.hex(entrada.id)
        if (entradas.containsKey(clave)) return false
        entradas[clave] = entrada
        bytes += entrada.raw.size
        if (entrada.tipo == TipoEntrada.ANUNCIO) {
            val numero = Wire.hex(entrada.numeroFirmante)
            val previa = primeraVezVisto[numero]
            if (previa == null || reloj() < previa) primeraVezVisto[numero] = reloj()
        }
        return true
    }

    private fun quitar(entrada: EntradaTabla) {
        if (entradas.remove(Wire.hex(entrada.id)) != null) bytes -= entrada.raw.size
    }

    private fun epocaRevocadaHasta(numeroCopia: ByteArray): Long {
        val ahora = reloj()
        return entradas.values
            .filter {
                it.tipo == TipoEntrada.REVOCA && it.caducaEn > ahora &&
                    it.numeroCopia?.contentEquals(numeroCopia) == true
            }
            .maxOfOrNull { it.epoca } ?: -1L
    }

    private fun liberada(guarda: EntradaTabla): Boolean = entradas.values.any {
        it.tipo == TipoEntrada.LIBERA &&
            it.numeroFirmante.contentEquals(guarda.numeroFirmante) &&
            it.numeroCopia?.contentEquals(guarda.numeroCopia!!) == true &&
            it.epoca == guarda.epoca && it.franja == guarda.franja &&
            it.indice == guarda.indice &&
            it.hashParte?.contentEquals(guarda.hashParte!!) == true &&
            it.emitidaEn >= guarda.emitidaEn
    }

    // Topes deterministicos: el resultado depende del conjunto, no del orden.
    private fun aplicarTopes() {
        // Anuncios por usuario: se quedan los 4 mas nuevos, el resto es ruido.
        val anuncios = entradas.values.filter { it.tipo == TipoEntrada.ANUNCIO }
            .groupBy { Wire.hex(it.numeroFirmante) }
        for (grupo in anuncios.values) {
            if (grupo.size > 4) {
                grupo.sortedWith(compareByDescending<EntradaTabla> { it.emitidaEn }.thenBy { Wire.hex(it.id) })
                    .drop(4).forEach { quitar(it) }
            }
        }
        // Guardas por usuario segun un tope duro: ni con cuota de 1 GiB caben mas.
        val guardas = entradas.values.filter { it.tipo == TipoEntrada.GUARDA }
            .groupBy { Wire.hex(it.numeroFirmante) }
        for (grupo in guardas.values) {
            if (grupo.size > maxGuardaPorUsuario) {
                grupo.sortedWith(compareByDescending<EntradaTabla> { it.caducaEn }.thenBy { Wire.hex(it.id) })
                    .drop(maxGuardaPorUsuario).forEach { quitar(it) }
            }
        }
        // Tope total: primero fuera anuncios i guardas viejos; revocas, liberas i
        // manifiestos se quedan asta el final por k son los k evitan resucitar.
        while (entradas.size > maxEntradas || bytes > maxBytes) {
            val victima = entradas.values.minWithOrNull(
                compareBy({ prioridadBorrado(it.tipo) }, { it.caducaEn }, { Wire.hex(it.id) })
            ) ?: break
            quitar(victima)
        }
    }

    private fun prioridadBorrado(tipo: TipoEntrada): Int = when (tipo) {
        TipoEntrada.ANUNCIO -> 0
        TipoEntrada.GUARDA -> 1
        TipoEntrada.MANIFIESTO -> 2
        TipoEntrada.LIBERA -> 3
        TipoEntrada.REVOCA -> 4
    }

    private fun raicesCubos(): List<ByteArray> {
        val porCubo = entradas.values.groupBy { it.id[0].toInt() and 0xff }
        return (0 until CUBOS).map { cubo ->
            val ids = porCubo[cubo].orEmpty().map { it.id }.sortedBy { Wire.hex(it) }
            EntradasTabla.sha512(ids.fold(ByteArray(0)) { acc, id -> acc + id }).copyOf(32)
        }
    }

    private fun bloom(): ByteArray {
        val filtro = ByteArray(BLOOM_BYTES)
        for (entrada in entradas.values) {
            val hash = EntradasTabla.sha512(entrada.id)
            for (i in 0 until 4) {
                val posicion = ((hash[i * 2].toInt() and 0xff) shl 8 or (hash[i * 2 + 1].toInt() and 0xff)) %
                    (BLOOM_BYTES * 8)
                filtro[posicion / 8] = (filtro[posicion / 8].toInt() or (1 shl (posicion % 8))).toByte()
            }
        }
        return filtro
    }

    private fun parseResumen(resumen: ByteArray): List<ByteArray>? = try {
        val f = Wire.split(resumen, maxFields = 5, maxFieldBytes = CUBOS * 32)
        if (f.size != 5 || Wire.string(f[0]) != "NXBT-SYNC1" || f[1].size != 4 ||
            f[2].size != 32 || f[3].size != BLOOM_BYTES || f[4].size != CUBOS * 32
        ) null else (0 until CUBOS).map { f[4].copyOfRange(it * 32, (it + 1) * 32) }
    } catch (_: Exception) {
        null
    }

    private fun mensajeIds(ids: List<ByteArray>): ByteArray =
        Wire.concat(listOf(Wire.ascii("NXBT-IDS1")) + ids)

    private fun parseIds(mensaje: ByteArray): List<ByteArray> = try {
        val f = Wire.split(mensaje, maxFields = 65_536, maxFieldBytes = 16)
        if (f.isEmpty() || Wire.string(f[0]) != "NXBT-IDS1" ||
            f.drop(1).any { it.size != 16 }
        ) emptyList() else f.drop(1)
    } catch (_: Exception) {
        emptyList()
    }
}
