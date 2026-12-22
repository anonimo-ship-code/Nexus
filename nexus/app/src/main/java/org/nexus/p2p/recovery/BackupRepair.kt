package org.nexus.p2p.recovery

import java.security.SecureRandom
import org.nexus.p2p.security.IdentityVerifier
import org.nexus.p2p.security.LocalIdentity
import org.nexus.p2p.security.Wire
import org.nexus.p2p.transport.Address
import org.nexus.p2p.transport.RelayClient

/**
 * Fase 7E de la copia distribuida: retos de almacenamiento i reparacion.
 *
 * Firmar un GUARDA en la tabla no prueva k la parte siga en el movil: el
 * guardian pudo borrarla, desinstalar o perder el telefono. Por eso ay retos:
 * el dueño, o un guardian de la misma copia, pide un trozo concreto de 1 KiB
 * de la parte, elegido al azar, i el guardian responde con ese trozo firmado
 * i atado al nonce del reto. Quien reta comprueva el hash del trozo contra un
 * compromiso firmado por el dueño (los hashes de los 64 trozos de la parte,
 * sin la parte) o contra su propia replica si la tiene. La parte entera no
 * viaja ni se revela: solo 1 KiB de 64 KiB, i es un fragmento de un cifrado.
 * Dos fallos seguidos, o no responder en 7 dias, i ese GUARDA se marca muerto
 * en local: deja de contar como replica viva para quien lo comprovo.
 *
 * Cuando una parte baja de 3 replicas vivas, se repara sin esperar al dueño:
 * al colocar, el dueño pre-firma un token de reparacion k autoriza a crear
 * replicas extra de esa parte concreta si bajan de 3, con caducidad i un
 * maximo de usos. Una replica viva transfiere la parte a un guardian nuevo
 * (sobre cifrado como en la 7C, una parte por persona i franja como siempre),
 * el nuevo verifica token, atestacion del reparador i k en su tabla de verdad
 * faltan replicas, guarda, publica su GUARDA i la tabla vuelve a enseñar 3.
 * El reparador solo tiene su parte (1 indice por franja) i el token solo vale
 * para esa parte: ni aprende contenido ni puede juntar indices ni pedir
 * partes ajenas, k para pedir sigue haciendo falta la firma del dueño (7D).
 *
 * Limite honesto, como dice el diseño: un guardian tramposo podria pedir el
 * trozo a otra replica cuando le retan en vez de guardarlo. El reto detecta
 * borrado i desaparicion, k es el fallo comun; el engaño coordinado no.
 *
 * Fase 7F: el token i el compromiso ya viajan dentro de la oferta de
 * colocacion NXB3P2, i la oferta de reparacion NXB3RP2 lleva el compromiso
 * al guardian nuevo. Quien reta i repara periodicamente es BackupNode.kt,
 * con el consentimiento i las cuotas de Ajustes.
 */

/**
 * Token de reparacion pre-firmado por el dueño: autoriza a crear replicas
 * extra de UNA parte concreta si las vivas bajan de 3, asta [maxUsos] veces
 * i asta una fecha. No autoriza a leer ni a pedir la parte: solo a guardarla
 * en un guardian nuevo, k es lo k el GUARDA de la tabla comprueva desde la
 * 7E ademas del token de colocacion de la 7B.
 */
object TokensReparacion {
    const val MAX_USOS_TOPE = 32

    class Info(
        val numeroCopia: ByteArray,
        val claveDueno: ByteArray,
        val epoca: Long,
        val franja: Int,
        val indice: Int,
        val hashParte: ByteArray,
        val maxUsos: Int,
        val caducaEn: Long,
        val serie: ByteArray
    )

    fun crear(
        claves: DistributedBackup.CopyKeys,
        epoca: Long,
        franja: Int,
        indice: Int,
        hashParte: ByteArray,
        maxUsos: Int,
        caducaEn: Long,
        serie: ByteArray = ByteArray(16).also(SecureRandom()::nextBytes)
    ): ByteArray {
        require(epoca >= 0 && franja in 0 until 64 && indice in 0 until DistributedBackup.N) {
            "Invalid part reference."
        }
        require(hashParte.size == 64 && maxUsos in 1..MAX_USOS_TOPE && serie.size == 16) {
            "Invalid repair token."
        }
        val campos = listOf(
            Wire.ascii("NXB3RT"), claves.copyNumber, claves.ownerPublicKey,
            Wire.longBytes(epoca), Wire.intBytes(franja), Wire.intBytes(indice),
            hashParte, Wire.intBytes(maxUsos), Wire.longBytes(caducaEn), serie
        )
        return Wire.concat(campos + claves.sign(Wire.concat(campos)))
    }

    /** Parse estricto con firma del dueño i numero sacado de su clave. */
    fun parse(token: ByteArray): Info? = try {
        val f = Wire.split(token, maxFields = 11, maxFieldBytes = 64)
        if (f.size != 11 || Wire.string(f[0]) != "NXB3RT" ||
            f[1].size != DistributedBackup.NUMBER_BYTES || f[2].size != 32 ||
            f[3].size != 8 || f[4].size != 4 || f[5].size != 4 || f[6].size != 64 ||
            f[7].size != 4 || f[8].size != 8 || f[9].size != 16 || f[10].size != 64
        ) {
            null
        } else {
            val epoca = Wire.toLong(f[3])
            val franja = Wire.toInt(f[4])
            val indice = Wire.toInt(f[5])
            val maxUsos = Wire.toInt(f[7])
            val valido = epoca >= 0 && franja in 0 until 64 &&
                indice in 0 until DistributedBackup.N && maxUsos in 1..MAX_USOS_TOPE &&
                SobresCopias.sha512("NEXUS/copy-number/v1", f[2])
                    .copyOf(DistributedBackup.NUMBER_BYTES).contentEquals(f[1]) &&
                IdentityVerifier.verify(f[2], Wire.concat(f.dropLast(1)), f[10])
            if (!valido) null else Info(
                f[1], f[2], epoca, franja, indice, f[6], maxUsos, Wire.toLong(f[8]), f[9]
            )
        }
    } catch (_: Exception) {
        null
    }
}

/**
 * Compromiso de reto firmado por el dueño: el hash corto de cada trozo de
 * 1 KiB de los datos de una parte. Con esto cualkier guardian de la copia
 * puede retar a otro i verificar la respuesta sin tener la parte i sin k la
 * respuesta revele mas k el trozo pedido. El compromiso no es secreto: son
 * hashes de un fragmento cifrado.
 */
object CompromisosReto {
    const val TROZO_BYTES = 1024
    const val TROZOS = DistributedBackup.PART_BYTES / TROZO_BYTES

    class Info(
        val numeroCopia: ByteArray,
        val claveDueno: ByteArray,
        val epoca: Long,
        val franja: Int,
        val indice: Int,
        val hashParte: ByteArray,
        val hashesTrozo: List<ByteArray>
    )

    /** Los datos de una parte cruda NXB3, o null si la parte no verifica. */
    fun datosDeParte(parteRaw: ByteArray): ByteArray? {
        if (DistributedBackup.parsePart(parteRaw) == null) return null
        return try {
            val f = Wire.split(parteRaw, maxFields = 12, maxFieldBytes = DistributedBackup.PART_BYTES)
            if (f.size == 12 && f[10].size == DistributedBackup.PART_BYTES) f[10] else null
        } catch (_: Exception) {
            null
        }
    }

    fun crear(claves: DistributedBackup.CopyKeys, parteRaw: ByteArray): ByteArray {
        val info = DistributedBackup.parsePart(parteRaw)
            ?: throw IllegalArgumentException("Part does not verify.")
        require(info.copyNumber.contentEquals(claves.copyNumber) &&
            info.ownerPublicKey.contentEquals(claves.ownerPublicKey)) {
            "Part does not belong to this copy."
        }
        val datos = datosDeParte(parteRaw) ?: throw IllegalArgumentException("Part does not verify.")
        val hashes = (0 until TROZOS).map { trozo ->
            EntradasTabla.sha512(
                datos.copyOfRange(trozo * TROZO_BYTES, (trozo + 1) * TROZO_BYTES)
            ).copyOf(32)
        }
        val campos = listOf(
            Wire.ascii("NXB3C1"), claves.copyNumber, claves.ownerPublicKey,
            Wire.longBytes(info.epoch), Wire.intBytes(info.stripe),
            Wire.intBytes(info.index), info.partHash,
            hashes.fold(ByteArray(0)) { acc, hash -> acc + hash }
        )
        return Wire.concat(campos + claves.sign(Wire.concat(campos)))
    }

    fun parse(raw: ByteArray): Info? = try {
        val f = Wire.split(raw, maxFields = 9, maxFieldBytes = TROZOS * 32)
        if (f.size != 9 || Wire.string(f[0]) != "NXB3C1" ||
            f[1].size != DistributedBackup.NUMBER_BYTES || f[2].size != 32 ||
            f[3].size != 8 || f[4].size != 4 || f[5].size != 4 || f[6].size != 64 ||
            f[7].size != TROZOS * 32 || f[8].size != 64
        ) {
            null
        } else {
            val epoca = Wire.toLong(f[3])
            val franja = Wire.toInt(f[4])
            val indice = Wire.toInt(f[5])
            val valido = epoca >= 0 && franja in 0 until 64 &&
                indice in 0 until DistributedBackup.N &&
                SobresCopias.sha512("NEXUS/copy-number/v1", f[2])
                    .copyOf(DistributedBackup.NUMBER_BYTES).contentEquals(f[1]) &&
                IdentityVerifier.verify(f[2], Wire.concat(f.dropLast(1)), f[8])
            if (!valido) null else Info(
                f[1], f[2], epoca, franja, indice, f[6],
                (0 until TROZOS).map { f[7].copyOfRange(it * 32, (it + 1) * 32) }
            )
        }
    } catch (_: Exception) {
        null
    }
}

/** Quien reta: el dueño con la clave de la copia, o un guardian con su identidad. */
enum class TipoRetador { DUENO, GUARDIAN }

/** Formato del reto i de su respuesta, dentro del sobre cifrado de la 7C. */
object RetosCopias {
    /** Plazo para responder: el movil puede estar apagado, 24 horas como el diseño. */
    const val TTL_RETO_MS = 24L * 3600 * 1000

    class Reto(
        val tipoRetador: TipoRetador,
        val claveRetador: ByteArray,
        val numeroCopia: ByteArray,
        val claveDueno: ByteArray,
        val epoca: Long,
        val franja: Int,
        val indice: Int,
        val numeroGuardian: ByteArray,
        val trozo: Int,
        val nonce: ByteArray,
        val emitidaEn: Long,
        val caducaEn: Long,
        val releRespuesta: String,
        val etiquetaRespuesta: ByteArray,
        val claveRespuesta: ByteArray
    )

    fun crear(
        tipoRetador: TipoRetador,
        claveRetador: ByteArray,
        firmar: (ByteArray) -> ByteArray,
        numeroCopia: ByteArray,
        claveDueno: ByteArray,
        epoca: Long,
        franja: Int,
        indice: Int,
        numeroGuardian: ByteArray,
        trozo: Int,
        releRespuesta: String,
        etiquetaRespuesta: ByteArray,
        claveRespuesta: ByteArray,
        ahora: Long,
        nonce: ByteArray = ByteArray(16).also(SecureRandom()::nextBytes)
    ): ByteArray {
        require(trozo in 0 until CompromisosReto.TROZOS) { "Invalid chunk." }
        val campos = listOf(
            Wire.ascii("NXB3CH1"), byteArrayOf(tipoRetador.ordinal.toByte()), claveRetador,
            numeroCopia, claveDueno, Wire.longBytes(epoca), Wire.intBytes(franja),
            Wire.intBytes(indice), numeroGuardian, Wire.intBytes(trozo), nonce,
            Wire.longBytes(ahora), Wire.longBytes(ahora + TTL_RETO_MS),
            Wire.utf8(releRespuesta), etiquetaRespuesta, claveRespuesta
        )
        return Wire.concat(campos + firmar(Wire.concat(campos)))
    }

    /** Parse estricto con firma del retador. Basura o falsificado: null. */
    fun parse(plano: ByteArray): Reto? = try {
        val f = Wire.split(plano, maxFields = 17, maxFieldBytes = 1024)
        if (f.size != 17 || Wire.string(f[0]) != "NXB3CH1" || f[1].size != 1 ||
            f[2].size != 32 || f[3].size != DistributedBackup.NUMBER_BYTES ||
            f[4].size != 32 || f[5].size != 8 || f[6].size != 4 || f[7].size != 4 ||
            f[8].size != DistributedBackup.NUMBER_BYTES || f[9].size != 4 ||
            f[10].size != 16 || f[11].size != 8 || f[12].size != 8 ||
            f[14].size != 16 || f[15].size != 32 || f[16].size != 64
        ) {
            null
        } else {
            val tipo = TipoRetador.values().firstOrNull { it.ordinal == f[1][0].toInt() }
            val epoca = Wire.toLong(f[5])
            val franja = Wire.toInt(f[6])
            val indice = Wire.toInt(f[7])
            val trozo = Wire.toInt(f[9])
            val emitida = Wire.toLong(f[11])
            val caduca = Wire.toLong(f[12])
            val valido = tipo != null && epoca >= 0 && franja in 0 until 64 &&
                indice in 0 until DistributedBackup.N &&
                trozo in 0 until CompromisosReto.TROZOS &&
                caduca > emitida && caduca - emitida <= TTL_RETO_MS &&
                SobresCopias.sha512("NEXUS/copy-number/v1", f[4])
                    .copyOf(DistributedBackup.NUMBER_BYTES).contentEquals(f[3]) &&
                // Si reta el dueño, su clave tiene k ser la de la copia.
                (tipo != TipoRetador.DUENO || f[2].contentEquals(f[4])) &&
                IdentityVerifier.verify(f[2], Wire.concat(f.dropLast(1)), f[16])
            if (!valido) null else Reto(
                tipo!!, f[2], f[3], f[4], epoca, franja, indice, f[8], trozo, f[10],
                emitida, caduca, Wire.string(f[13]), f[14], f[15]
            )
        }
    } catch (_: Exception) {
        null
    }

    /**
     * Respuesta del guardian: el trozo pedido, firmado con su identidad i
     * atado al nonce, asi una respuesta vieja no vale para un reto nuevo.
     */
    fun respuesta(identidad: LocalIdentity, reto: Reto, trozoDatos: ByteArray): ByteArray {
        val campos = listOf(
            Wire.ascii("NXB3CR1"), reto.numeroCopia, Wire.longBytes(reto.epoca),
            Wire.intBytes(reto.franja), Wire.intBytes(reto.indice),
            Wire.intBytes(reto.trozo), reto.nonce,
            DistributedBackup.userNumber(identidad.signingPublicKey),
            identidad.signingPublicKey, trozoDatos
        )
        return Wire.concat(campos + identidad.sign(Wire.concat(campos)))
    }

    class Respuesta(
        val numeroCopia: ByteArray,
        val epoca: Long,
        val franja: Int,
        val indice: Int,
        val trozo: Int,
        val nonce: ByteArray,
        val numeroGuardian: ByteArray,
        val claveGuardian: ByteArray,
        val trozoDatos: ByteArray
    )

    fun parseRespuesta(plano: ByteArray): Respuesta? = try {
        val f = Wire.split(plano, maxFields = 11, maxFieldBytes = CompromisosReto.TROZO_BYTES)
        if (f.size != 11 || Wire.string(f[0]) != "NXB3CR1" ||
            f[1].size != DistributedBackup.NUMBER_BYTES || f[2].size != 8 ||
            f[3].size != 4 || f[4].size != 4 || f[5].size != 4 || f[6].size != 16 ||
            f[7].size != DistributedBackup.NUMBER_BYTES || f[8].size != 32 ||
            f[9].size != CompromisosReto.TROZO_BYTES || f[10].size != 64
        ) {
            null
        } else {
            val valido = DistributedBackup.userNumber(f[8]).contentEquals(f[7]) &&
                IdentityVerifier.verify(f[8], Wire.concat(f.dropLast(1)), f[10])
            if (!valido) null else Respuesta(
                f[1], Wire.toLong(f[2]), Wire.toInt(f[3]), Wire.toInt(f[4]),
                Wire.toInt(f[5]), f[6], f[7], f[8], f[9]
            )
        }
    } catch (_: Exception) {
        null
    }

    /**
     * Comprueva una respuesta contra el reto k se mando i contra el hash
     * esperado del trozo (del compromiso del dueño o de la replica propia).
     * Trozo tocado, de otra parte o respuesta de otro guardian: false.
     */
    fun verificarRespuesta(
        reto: Reto,
        planoRespuesta: ByteArray,
        hashTrozoEsperado: ByteArray
    ): Boolean {
        val respuesta = parseRespuesta(planoRespuesta) ?: return false
        return respuesta.numeroCopia.contentEquals(reto.numeroCopia) &&
            respuesta.epoca == reto.epoca && respuesta.franja == reto.franja &&
            respuesta.indice == reto.indice && respuesta.trozo == reto.trozo &&
            respuesta.nonce.contentEquals(reto.nonce) &&
            respuesta.numeroGuardian.contentEquals(reto.numeroGuardian) &&
            EntradasTabla.sha512(respuesta.trozoDatos).copyOf(32)
                .contentEquals(hashTrozoEsperado.copyOf(32))
    }
}

/** Formato de la oferta de reparacion, dentro del sobre cifrado. */
object OfertasReparacion {
    class Oferta(
        val numeroCopia: ByteArray,
        val claveDueno: ByteArray,
        val epoca: Long,
        val franja: Int,
        val indice: Int,
        val hashParte: ByteArray,
        val token: ByteArray,
        val tokenInfo: TokensReparacion.Info,
        val parte: ByteArray,
        val manifiesto: ByteArray,
        val manifiestoEntrada: ByteArray,
        val claveReparador: ByteArray,
        val numeroReparador: ByteArray,
        val replicasObservadas: Int,
        val numeroMuerto: ByteArray?,
        val releRespuesta: String,
        val etiquetaRespuesta: ByteArray,
        val claveRespuesta: ByteArray,
        val caducaEn: Long,
        val compromisoReto: ByteArray = ByteArray(0)
    )

    /**
     * La firma el reparador con su identidad: atestigua k a visto menos de 3
     * replicas vivas (i cual es la muerta, si la ay) i transfiere la parte.
     * La autorizacion de verdad es el token del dueño, no su palabra.
     */
    fun crear(
        identidadReparador: LocalIdentity,
        parte: ByteArray,
        manifiesto: ByteArray,
        manifiestoEntrada: ByteArray,
        token: ByteArray,
        replicasObservadas: Int,
        numeroMuerto: ByteArray?,
        releRespuesta: String,
        etiquetaRespuesta: ByteArray,
        claveRespuesta: ByteArray,
        caducaEn: Long,
        compromisoReto: ByteArray = ByteArray(0)
    ): ByteArray {
        val info = DistributedBackup.parsePart(parte)
            ?: throw IllegalArgumentException("Part does not verify.")
        val campos = listOf(
            Wire.ascii(if (compromisoReto.isEmpty()) "NXB3RP1" else "NXB3RP2"),
            info.copyNumber, info.ownerPublicKey,
            Wire.longBytes(info.epoch), Wire.intBytes(info.stripe),
            Wire.intBytes(info.index), info.partHash, token, parte, manifiesto,
            manifiestoEntrada, identidadReparador.signingPublicKey,
            DistributedBackup.userNumber(identidadReparador.signingPublicKey),
            Wire.intBytes(replicasObservadas), numeroMuerto ?: ByteArray(0),
            Wire.utf8(releRespuesta), etiquetaRespuesta, claveRespuesta,
            Wire.longBytes(caducaEn)
        ) + if (compromisoReto.isEmpty()) emptyList() else listOf(compromisoReto)
        return Wire.concat(campos + identidadReparador.sign(Wire.concat(campos)))
    }

    fun parse(plano: ByteArray): Oferta? = try {
        val f = Wire.split(plano, maxFields = 21, maxFieldBytes = 256 * 1024)
        val version = if (f.isEmpty()) "" else Wire.string(f[0])
        val esperados = when (version) {
            "NXB3RP1" -> 20
            "NXB3RP2" -> 21
            else -> -1
        }
        if (f.size != esperados ||
            f[1].size != DistributedBackup.NUMBER_BYTES || f[2].size != 32 ||
            f[3].size != 8 || f[4].size != 4 || f[5].size != 4 || f[6].size != 64 ||
            f[11].size != 32 || f[12].size != DistributedBackup.NUMBER_BYTES ||
            f[13].size != 4 || f[16].size != 16 || f[17].size != 32 ||
            f[18].size != 8 || f.last().size != 64
        ) {
            null
        } else {
            val tokenInfo = TokensReparacion.parse(f[7])
            val epoca = Wire.toLong(f[3])
            val franja = Wire.toInt(f[4])
            val indice = Wire.toInt(f[5])
            val replicas = Wire.toInt(f[13])
            val compromiso = if (version == "NXB3RP2") f[19] else ByteArray(0)
            val compromisoValido = version == "NXB3RP1" || run {
                val info = CompromisosReto.parse(compromiso)
                info != null && info.numeroCopia.contentEquals(f[1]) &&
                    info.claveDueno.contentEquals(f[2]) && info.epoca == epoca &&
                    info.franja == franja && info.indice == indice &&
                    info.hashParte.contentEquals(f[6])
            }
            val valido = tokenInfo != null && epoca >= 0 && franja in 0 until 64 &&
                indice in 0 until DistributedBackup.N && replicas in 0 until 3 &&
                compromisoValido &&
                (f[14].isEmpty() || f[14].size == DistributedBackup.NUMBER_BYTES) &&
                DistributedBackup.userNumber(f[11]).contentEquals(f[12]) &&
                IdentityVerifier.verify(f[11], Wire.concat(f.dropLast(1)), f.last())
            if (!valido) null else Oferta(
                f[1], f[2], epoca, franja, indice, f[6], f[7], tokenInfo!!,
                f[8], f[9], f[10], f[11], f[12], replicas,
                f[14].takeIf { it.isNotEmpty() }, Wire.string(f[15]), f[16], f[17],
                Wire.toLong(f[18]), compromiso
            )
        }
    } catch (_: Exception) {
        null
    }
}

/**
 * El lado guardian de retos i reparacion. Retos: solo del dueño o de un
 * guardian de la misma copia segun mi tabla, frescos, sin nonce repetido i
 * con cuota por copia i dia; a lo demas silencio. Reparacion: solo con token
 * del dueño vigente, reparador k sea guardian de la copia, menos de 3
 * replicas vivas en mi tabla (descontando la muerta atestiguada) i usos del
 * token sin agotar segun los GUARDA k ya ay de esa parte.
 */
class AtendedorRetosYReparacion(
    private val identidad: LocalIdentity,
    private val almacen: AlmacenPartes,
    private val tabla: BackupTable,
    private val reloj: () -> Long = System::currentTimeMillis,
    private val powBits: Int = EntradasTabla.POW_BITS,
    private val aceptando: () -> Boolean = { true },
    private val maxRetosPorCopiaDia: Int = MAX_RETOS_POR_COPIA_DIA,
    private val maxRetosDia: Int = MAX_RETOS_DIA,
    private val alAceptarParte: (OfertasReparacion.Oferta) -> Unit = {}
) {
    val numeroUsuario: ByteArray = DistributedBackup.userNumber(identidad.signingPublicKey)

    private val noncesVistos = HashMap<String, Long>()
    private val retosPorDia = HashMap<String, Int>()

    /** Procesa el plano ya abierto. Null si no toca responder nada. */
    @Synchronized
    fun procesarPlano(plano: ByteArray): AtendedorPeticiones.Entrega? {
        RetosCopias.parse(plano)?.let { return atenderReto(it) }
        OfertasReparacion.parse(plano)?.let { oferta ->
            val respuesta = decidirReparacion(oferta)
            return AtendedorPeticiones.Entrega(
                SobresCopias.sellar(oferta.claveRespuesta, respuesta),
                oferta.releRespuesta, oferta.etiquetaRespuesta
            )
        }
        return null
    }

    private fun atenderReto(reto: RetosCopias.Reto): AtendedorPeticiones.Entrega? {
        val ahora = reloj()
        if (!reto.numeroGuardian.contentEquals(numeroUsuario)) return null
        if (reto.caducaEn <= ahora || reto.emitidaEn > ahora + MARGEN_RELOJ_MS) return null
        // Kien puede retar: el dueño (clave de la copia) o un guardian de la
        // misma copia segun la tabla. Un extraño con la tabla en la mano no.
        val manifiesto = tabla.manifiestoDe(reto.numeroCopia)?.manifiesto ?: return null
        if (manifiesto.epoch != reto.epoca ||
            !manifiesto.ownerPublicKey.contentEquals(reto.claveDueno) ||
            reto.franja >= manifiesto.stripeCount
        ) {
            return null
        }
        val autorizado = when (reto.tipoRetador) {
            TipoRetador.DUENO -> reto.claveRetador.contentEquals(manifiesto.ownerPublicKey)
            TipoRetador.GUARDIAN -> esGuardianDeLaCopia(
                DistributedBackup.userNumber(reto.claveRetador), reto.numeroCopia, reto.epoca
            )
        }
        if (!autorizado) return null
        val parte = almacen.parte(reto.numeroCopia, reto.epoca, reto.franja, reto.indice)
            ?: return null
        val info = DistributedBackup.parsePart(parte) ?: return null
        if (!info.partHash.copyOf(32).contentEquals(
                manifiesto.partHashes[reto.franja * DistributedBackup.N + reto.indice]
            )
        ) {
            return null
        }
        purgar(ahora)
        val claveNonce = "${Wire.hex(reto.numeroCopia)}|${Wire.hex(reto.nonce)}"
        if (noncesVistos.containsKey(claveNonce)) return null
        noncesVistos[claveNonce] = ahora
        // Cuotas: retar es barato para kien reta i despierta al guardian, asi
        // k por copia i en total ay tope diario.
        val dia = ahora / DIA_MS
        val claveCopia = "${Wire.hex(reto.numeroCopia)}|$dia"
        val claveTotal = "total|$dia"
        if ((retosPorDia[claveCopia] ?: 0) >= maxRetosPorCopiaDia ||
            (retosPorDia[claveTotal] ?: 0) >= maxRetosDia
        ) {
            return null
        }
        retosPorDia[claveCopia] = (retosPorDia[claveCopia] ?: 0) + 1
        retosPorDia[claveTotal] = (retosPorDia[claveTotal] ?: 0) + 1
        val datos = CompromisosReto.datosDeParte(parte) ?: return null
        val trozo = datos.copyOfRange(
            reto.trozo * CompromisosReto.TROZO_BYTES,
            (reto.trozo + 1) * CompromisosReto.TROZO_BYTES
        )
        val sobre = SobresCopias.sellar(
            reto.claveRespuesta, RetosCopias.respuesta(identidad, reto, trozo)
        )
        return AtendedorPeticiones.Entrega(sobre, reto.releRespuesta, reto.etiquetaRespuesta)
    }

    private fun decidirReparacion(oferta: OfertasReparacion.Oferta): ByteArray {
        fun rechazo(motivo: RechazoColocacion): ByteArray = Wire.concat(
            Wire.ascii("NXB3RR1"), byteArrayOf(0), Wire.ascii(motivo.name),
            oferta.numeroCopia, Wire.longBytes(oferta.epoca),
            Wire.intBytes(oferta.franja), Wire.intBytes(oferta.indice), ByteArray(0)
        )

        if (!aceptando()) return rechazo(RechazoColocacion.DESACTIVADO)
        if (oferta.caducaEn <= reloj()) return rechazo(RechazoColocacion.CADUCADA)
        val token = oferta.tokenInfo
        // El token manda: esta parte exacta, vigente, firmado por el dueño.
        if (!token.numeroCopia.contentEquals(oferta.numeroCopia) ||
            !token.claveDueno.contentEquals(oferta.claveDueno) ||
            token.epoca != oferta.epoca || token.franja != oferta.franja ||
            token.indice != oferta.indice || !token.hashParte.contentEquals(oferta.hashParte) ||
            token.caducaEn <= reloj()
        ) {
            return rechazo(RechazoColocacion.TOKEN_INVALIDO)
        }
        val info = DistributedBackup.parsePart(oferta.parte)
            ?: return rechazo(RechazoColocacion.PARTE_INVALIDA)
        if (!info.copyNumber.contentEquals(oferta.numeroCopia) ||
            !info.ownerPublicKey.contentEquals(oferta.claveDueno) ||
            info.epoch != oferta.epoca || info.stripe != oferta.franja ||
            info.index != oferta.indice || !info.partHash.contentEquals(oferta.hashParte)
        ) {
            return rechazo(RechazoColocacion.PARTE_INVALIDA)
        }
        val manifiesto = DistributedBackup.parseManifest(oferta.manifiesto)
        if (manifiesto == null || !manifiesto.copyNumber.contentEquals(oferta.numeroCopia) ||
            manifiesto.epoch != oferta.epoca || oferta.franja >= manifiesto.stripeCount ||
            !manifiesto.partHashes[oferta.franja * DistributedBackup.N + oferta.indice]
                .contentEquals(oferta.hashParte.copyOf(32))
        ) {
            return rechazo(RechazoColocacion.PARTE_INVALIDA)
        }
        // El reparador tiene k ser guardian de esta copia segun mi tabla, i en
        // mi tabla tienen k faltar replicas de verdad: si ya ay 3 vivas, el
        // token no autoriza una cuarta por mucho k lo diga la atestacion.
        if (!esGuardianDeLaCopia(oferta.numeroReparador, oferta.numeroCopia, oferta.epoca)) {
            return rechazo(RechazoColocacion.TOKEN_INVALIDO)
        }
        val vivas = tabla.guardianesDe(oferta.numeroCopia, oferta.epoca, oferta.franja, oferta.indice)
            .filter { oferta.numeroMuerto == null || !it.numeroFirmante.contentEquals(oferta.numeroMuerto) }
        if (vivas.size >= ColocadorCopias.REPLICAS) {
            return rechazo(RechazoColocacion.TOKEN_INVALIDO)
        }
        // Maximo de usos: los GUARDA distintos k ya ay de esta parte en la
        // tabla cuentan contra 3 + maxUsos. Agotado el token, no ay mas.
        if (guardasDistintos(oferta) >= ColocadorCopias.REPLICAS + token.maxUsos) {
            return rechazo(RechazoColocacion.TOKEN_INVALIDO)
        }
        val caducaGuarda = minOf(reloj() + EntradasTabla.TTL_GUARDA_MS, token.caducaEn)
        if (caducaGuarda <= reloj()) return rechazo(RechazoColocacion.TOKEN_INVALIDO)
        val guarda = EntradasTabla.guarda(
            identidad, oferta.numeroCopia, oferta.claveDueno, oferta.epoca,
            oferta.franja, oferta.indice, oferta.hashParte, oferta.parte.size,
            oferta.token, reloj(), ttlMs = caducaGuarda - reloj(), powBits = powBits
        )
        if (EntradasTabla.parse(guarda, reloj(), powBits) == null) {
            return rechazo(RechazoColocacion.TOKEN_INVALIDO)
        }
        val yaTiene = almacen.parte(oferta.numeroCopia, oferta.epoca, oferta.franja, oferta.indice)
        if (yaTiene == null) {
            val franjaOcupada = almacen.referencias().any {
                it.copyNumber.contentEquals(oferta.numeroCopia) &&
                    it.epoch == oferta.epoca && it.stripe == oferta.franja
            }
            if (franjaOcupada) return rechazo(RechazoColocacion.FRANJA_OCUPADA)
            if (almacen.bytesUsados + oferta.parte.size > almacen.cuotaBytes) {
                return rechazo(RechazoColocacion.SIN_CUOTA)
            }
        }
        if (!almacen.guardar(oferta.parte, caducaGuarda)) {
            return rechazo(RechazoColocacion.SIN_CUOTA)
        }
        tabla.agregar(oferta.manifiestoEntrada)
        tabla.agregar(guarda)
        try { alAceptarParte(oferta) } catch (_: Exception) { }
        return Wire.concat(
            Wire.ascii("NXB3RR1"), byteArrayOf(1), Wire.ascii(""),
            oferta.numeroCopia, Wire.longBytes(oferta.epoca),
            Wire.intBytes(oferta.franja), Wire.intBytes(oferta.indice), guarda
        )
    }

    /** True si ese numero guarda algo de esta copia i epoca segun la tabla. */
    private fun esGuardianDeLaCopia(
        numeroUsuario: ByteArray,
        numeroCopia: ByteArray,
        epoca: Long
    ): Boolean {
        val manifiesto = tabla.manifiestoDe(numeroCopia)?.manifiesto ?: return false
        if (manifiesto.epoch != epoca) return false
        for (franja in 0 until manifiesto.stripeCount) {
            for (indice in 0 until DistributedBackup.N) {
                if (tabla.guardianesDe(numeroCopia, epoca, franja, indice)
                        .any { it.numeroFirmante.contentEquals(numeroUsuario) }
                ) {
                    return true
                }
            }
        }
        return false
    }

    /** Guardianes distintos con GUARDA de esta parte en la tabla, vivos o no. */
    private fun guardasDistintos(oferta: OfertasReparacion.Oferta): Int {
        val ahora = reloj()
        return tabla.entradasRaw()
            .mapNotNull { EntradasTabla.parse(it, ahora, powBits) }
            .filter {
                it.tipo == TipoEntrada.GUARDA &&
                    it.numeroCopia?.contentEquals(oferta.numeroCopia) == true &&
                    it.epoca == oferta.epoca && it.franja == oferta.franja &&
                    it.indice == oferta.indice
            }
            .map { Wire.hex(it.numeroFirmante) }
            .distinct().size
    }

    private fun purgar(ahora: Long) {
        noncesVistos.entries.removeAll { ahora - it.value > DIA_MS }
        val hoy = ahora / DIA_MS
        retosPorDia.keys.removeAll {
            (it.substringAfterLast('|').toLongOrNull() ?: hoy) < hoy
        }
    }

    companion object {
        const val MAX_RETOS_POR_COPIA_DIA = 24
        const val MAX_RETOS_DIA = 200
        private const val DIA_MS = 24L * 3600 * 1000
        private const val MARGEN_RELOJ_MS = 5L * 60 * 1000
    }
}

/** Como acabo un reto concreto. */
enum class ResultadoReto { OK, FALLO, SIN_RESPUESTA, DEPOSITADO }

/** Estado honesto de una pasada de reparacion, segun la tabla del reparador. */
class EstadoReparacion(
    val partesBajoMinimo: Int,
    val reparadas: Int,
    val pendientes: Int,
    val sinFuente: Int
) {
    /** True si ya no queda ninguna parte por debajo de 3 replicas vivas. */
    val completa: Boolean get() = pendientes == 0 && sinFuente == 0
}

/**
 * El vigilante: reta guardianes, marca muertos los k fallan dos veces o no
 * responden en 7 dias, i repara las partes k bajan de 3 replicas vivas usando
 * su propia replica como fuente i el token pre-firmado del dueño. Sin
 * voluntarios nuevos, o sin fuente, el estado lo dice i no se inventa nada.
 */
class VigilanteCopias(
    private val identidad: LocalIdentity,
    private val almacen: AlmacenPartes,
    private val tabla: BackupTable,
    private val transporte: TransporteCopias,
    private val reloj: () -> Long = System::currentTimeMillis,
    private val powBits: Int = EntradasTabla.POW_BITS
) {
    val numeroUsuario: ByteArray = DistributedBackup.userNumber(identidad.signingPublicKey)

    private class Pendiente(
        val rele: String,
        val etiqueta: ByteArray,
        val identidadEfimera: LocalIdentity,
        val claveRespuesta: ClaveCopiasGuardian,
        val reto: RetosCopias.Reto,
        val hashTrozoEsperado: ByteArray
    )

    private class PendienteReparacion(
        val rele: String,
        val etiqueta: ByteArray,
        val identidadEfimera: LocalIdentity,
        val claveRespuesta: ClaveCopiasGuardian
    )

    private val pendientes = ArrayList<Pendiente>()
    private val pendientesReparacion = ArrayList<PendienteReparacion>()
    private val muertos = HashSet<String>()
    private val fallosSeguidos = HashMap<String, Int>()
    private val primerFalloEn = HashMap<String, Long>()
    private val random = SecureRandom()

    /** Etiquetas de respuesta pendientes, para reconocer sobres por Bluetooth. */
    fun etiquetasPendientes(): List<ByteArray> =
        pendientes.map { it.etiqueta.copyOf() } +
            pendientesReparacion.map { it.etiqueta.copyOf() }

    /** Acepta una respuesta de reto o de reparacion k vino por malla. */
    fun aceptarRespuestaSobre(sobre: ByteArray): Boolean {
        for (pendiente in pendientes.toList()) {
            val plano = SobresCopias.abrir(pendiente.claveRespuesta, sobre) ?: continue
            pendientes.remove(pendiente)
            val ok = RetosCopias.verificarRespuesta(
                pendiente.reto, plano, pendiente.hashTrozoEsperado
            )
            if (ok) registrarExito(pendiente.reto) else registrarFallo(pendiente.reto)
            return ok
        }
        for (pendiente in pendientesReparacion.toList()) {
            val plano = SobresCopias.abrir(pendiente.claveRespuesta, sobre) ?: continue
            pendientesReparacion.remove(pendiente)
            return aceptarGuardaReparacion(plano)
        }
        return false
    }

    /** Estado de muertos i fallos en bytes, para k no se pierda al reiniciar. */
    fun serializarEstado(): ByteArray {
        val campos = ArrayList<ByteArray>()
        campos += Wire.ascii("NXB3-VIGILANTE1")
        for (clave in muertos.sorted()) campos += Wire.concat(
            Wire.ascii("M"), Wire.utf8(clave), Wire.longBytes(primerFalloEn[clave] ?: 0L)
        )
        for ((clave, fallos) in fallosSeguidos.entries.sortedBy { it.key }) campos += Wire.concat(
            Wire.ascii("F"), Wire.utf8(clave), Wire.intBytes(fallos),
            Wire.longBytes(primerFalloEn[clave] ?: 0L)
        )
        return Wire.concat(campos)
    }

    fun restaurarEstado(datos: ByteArray) {
        try {
            val campos = Wire.split(datos, maxFields = 100_000, maxFieldBytes = 4096)
            if (campos.isEmpty() || Wire.string(campos[0]) != "NXB3-VIGILANTE1") return
            for (campo in campos.drop(1)) {
                val f = Wire.split(campo)
                if (f.size < 3) continue
                val clave = Wire.string(f[1])
                when (Wire.string(f[0])) {
                    "M" -> {
                        muertos += clave
                        if (Wire.toLong(f[2]) > 0) primerFalloEn[clave] = Wire.toLong(f[2])
                    }
                    "F" -> if (f.size >= 4) {
                        fallosSeguidos[clave] = Wire.toInt(f[2]).coerceIn(0, 2)
                        if (Wire.toLong(f[3]) > 0) primerFalloEn[clave] = Wire.toLong(f[3])
                    }
                }
            }
        } catch (_: Exception) { }
    }

    /**
     * Reta a un guardian por una parte. El hash esperado sale del compromiso
     * del dueño o de la replica propia si se tiene esa parte; sin ninguno de
     * los dos no ay contra k verificar i se devuelve SIN_RESPUESTA sin mandar
     * nada. Un fallo suma; dos seguidos marcan muerto a ese guardian para
     * esa parte. Si el sobre queda depositado, el reto queda pendiente asta
     * [recogerRespuestas] o asta k caduque.
     */
    fun retar(
        anuncioGuardian: EntradaTabla,
        numeroCopia: ByteArray,
        claveDueno: ByteArray,
        epoca: Long,
        franja: Int,
        indice: Int,
        compromiso: ByteArray? = null,
        trozo: Int = random.nextInt(CompromisosReto.TROZOS)
    ): ResultadoReto {
        val claveGuardian = anuncioGuardian.claveX25519 ?: return ResultadoReto.SIN_RESPUESTA
        val hashEsperado = hashTrozoEsperado(
            numeroCopia, epoca, franja, indice, trozo, compromiso
        ) ?: return ResultadoReto.SIN_RESPUESTA
        val claveRespuesta = ClaveCopiasGuardian.generar()
        val etiquetaRespuesta = ByteArray(16).also(random::nextBytes)
        val plano = RetosCopias.crear(
            TipoRetador.GUARDIAN, identidad.signingPublicKey, { identidad.sign(it) },
            numeroCopia, claveDueno, epoca, franja, indice,
            anuncioGuardian.numeroFirmante, trozo,
            anuncioGuardian.reles.firstOrNull() ?: "mesh", etiquetaRespuesta, claveRespuesta.publica, reloj()
        )
        val reto = RetosCopias.parse(plano) ?: return ResultadoReto.SIN_RESPUESTA
        val sobre = SobresCopias.sellar(claveGuardian, plano)
        val etiqueta = BuzonCopias.etiqueta(anuncioGuardian.numeroFirmante, reloj())
        val entrega = transporte.entregar(anuncioGuardian, etiqueta, sobre)
        val respuestaSobre = entrega.respuesta
        if (respuestaSobre == null) {
            if (!entrega.depositado) {
                registrarFallo(reto)
                return ResultadoReto.SIN_RESPUESTA
            }
            val identidadEfimera = LocalIdentity.restore(
                ByteArray(LocalIdentity.ID_BYTES).also(random::nextBytes),
                ByteArray(32).also(random::nextBytes)
            )
            pendientes += Pendiente(
                anuncioGuardian.reles.firstOrNull() ?: "mesh", etiquetaRespuesta, identidadEfimera,
                claveRespuesta, reto, hashEsperado
            )
            return ResultadoReto.DEPOSITADO
        }
        val planoRespuesta = SobresCopias.abrir(claveRespuesta, respuestaSobre)
        val ok = planoRespuesta != null &&
            RetosCopias.verificarRespuesta(reto, planoRespuesta, hashEsperado)
        return if (ok) {
            registrarExito(reto)
            ResultadoReto.OK
        } else {
            registrarFallo(reto)
            ResultadoReto.FALLO
        }
    }

    /**
     * Recoge respuestas tardias de retos depositados i marca fallo los k ya
     * caducaron sin responder. Devuelve cuantos retos se resolvieron bien.
     */
    fun recogerRespuestas(): Int {
        var bien = 0
        val quedan = ArrayList<Pendiente>()
        for (pendiente in pendientes) {
            if (pendiente.reto.caducaEn <= reloj()) {
                registrarFallo(pendiente.reto)
                continue
            }
            val direccion = Address.parse("relay:${pendiente.rele}")
            if (direccion == null) continue
            val claimOk = RelayClient.claim(
                direccion, pendiente.etiqueta, false,
                pendiente.identidadEfimera.signingPublicKey,
                reloj() + 8L * 24 * 3600 * 1000, { pendiente.identidadEfimera.sign(it) }
            )
            if (!claimOk) {
                quedan += pendiente
                continue
            }
            val pagina = RelayClient.fetch2(
                direccion, pendiente.etiqueta, 0, 4 * 1024 * 1024,
                reloj(), { pendiente.identidadEfimera.sign(it) }
            )
            if (pagina == null || pagina.blobs.isEmpty()) {
                quedan += pendiente
                continue
            }
            var resuelto = false
            for ((_, sobre) in pagina.blobs) {
                val plano = SobresCopias.abrir(pendiente.claveRespuesta, sobre) ?: continue
                if (RetosCopias.verificarRespuesta(
                        pendiente.reto, plano, pendiente.hashTrozoEsperado
                    )
                ) {
                    registrarExito(pendiente.reto)
                    bien++
                    resuelto = true
                }
            }
            if (!resuelto) registrarFallo(pendiente.reto)
            RelayClient.delete2(
                direccion, pendiente.etiqueta, pagina.blobs.map { it.first },
                reloj(), { pendiente.identidadEfimera.sign(it) }
            )
        }
        pendientes.clear()
        pendientes += quedan
        // Respuestas tardias de ofertas de reparacion depositadas en buzon.
        val quedanReparacion = ArrayList<PendienteReparacion>()
        for (pendiente in pendientesReparacion) {
            val direccion = Address.parse("relay:${pendiente.rele}")
            if (direccion == null) { quedanReparacion += pendiente; continue }
            val claimOk = RelayClient.claim(
                direccion, pendiente.etiqueta, false,
                pendiente.identidadEfimera.signingPublicKey,
                reloj() + 8L * 24 * 3600 * 1000, { pendiente.identidadEfimera.sign(it) }
            )
            if (!claimOk) { quedanReparacion += pendiente; continue }
            val pagina = RelayClient.fetch2(
                direccion, pendiente.etiqueta, 0, 4 * 1024 * 1024,
                reloj(), { pendiente.identidadEfimera.sign(it) }
            )
            if (pagina == null || pagina.blobs.isEmpty()) {
                quedanReparacion += pendiente; continue
            }
            for ((_, sobre) in pagina.blobs) {
                val plano = SobresCopias.abrir(pendiente.claveRespuesta, sobre) ?: continue
                if (aceptarGuardaReparacion(plano)) bien++
            }
            RelayClient.delete2(
                direccion, pendiente.etiqueta, pagina.blobs.map { it.first },
                reloj(), { pendiente.identidadEfimera.sign(it) }
            )
        }
        pendientesReparacion.clear()
        pendientesReparacion += quedanReparacion
        return bien
    }

    private fun aceptarGuardaReparacion(planoRespuesta: ByteArray): Boolean {
        val f = try {
            Wire.split(planoRespuesta, maxFields = 8, maxFieldBytes = 64 * 1024)
        } catch (_: Exception) {
            return false
        }
        if (f.size != 8 || Wire.string(f[0]) != "NXB3RR1" || f[1].size != 1 ||
            f[1][0].toInt() != 1 || f[7].isEmpty()
        ) {
            return false
        }
        return tabla.agregar(f[7])
    }

    /** True si ese guardian esta marcado muerto para esa parte en este nodo. */
    fun estaMuerto(
        numeroCopia: ByteArray, epoca: Long, franja: Int, indice: Int,
        numeroGuardian: ByteArray
    ): Boolean = claveMuerto(numeroCopia, epoca, franja, indice, numeroGuardian) in muertos

    /**
     * Replicas vivas de una parte segun la tabla menos los muertos detectados
     * aqui. La caducidad de GUARDA i anuncio ya la descuenta la tabla sola.
     */
    fun replicasVivas(numeroCopia: ByteArray, epoca: Long, franja: Int, indice: Int): Int =
        tabla.guardianesDe(numeroCopia, epoca, franja, indice)
            .count { !estaMuerto(numeroCopia, epoca, franja, indice, it.numeroFirmante) }

    /**
     * Una pasada de reparacion de una copia: para cada parte por debajo de 3
     * replicas vivas, si tengo la parte en mi almacen i un token del dueño
     * para ella, la ofrezco a voluntarios nuevos asta volver a 3 o asta
     * quedarme sin candidatos. [tokens] va por "franja|indice". El estado
     * final es honesto: pendientes si faltan voluntarios o el token se agoto,
     * sinFuente si ni siquiera tengo la parte para transferirla.
     */
    fun reparar(
        numeroCopia: ByteArray,
        manifiestoRaw: ByteArray,
        manifiestoEntrada: ByteArray,
        tokens: Map<String, ByteArray>,
        compromisos: Map<String, ByteArray> = emptyMap(),
        maxOfertas: Int = Int.MAX_VALUE
    ): EstadoReparacion {
        var ofertasHechas = 0
        val manifiesto = DistributedBackup.parseManifest(manifiestoRaw)
            ?: return EstadoReparacion(0, 0, 0, 0)
        var bajoMinimo = 0
        var reparadas = 0
        var pendientes = 0
        var sinFuente = 0
        for (franja in 0 until manifiesto.stripeCount) {
            for (indice in 0 until DistributedBackup.N) {
                if (replicasVivas(numeroCopia, manifiesto.epoch, franja, indice) >=
                    ColocadorCopias.REPLICAS
                ) {
                    continue
                }
                bajoMinimo++
                val parte = almacen.parte(numeroCopia, manifiesto.epoch, franja, indice)
                val token = tokens["$franja|$indice"]
                if (parte == null || token == null) {
                    sinFuente++
                    continue
                }
                // Usos k kedan del token segun mi tabla: 3 replicas originales
                // mas maxUsos reparaciones, ni una mas aunque aya voluntarios.
                val tokenInfo = TokensReparacion.parse(token)
                var usosRestantes = if (tokenInfo == null) 0 else
                    ColocadorCopias.REPLICAS + tokenInfo.maxUsos -
                        guardasDistintos(numeroCopia, manifiesto.epoch, franja, indice)
                var colocada = false
                for (candidato in candidatos(numeroCopia, manifiesto.epoch, franja, indice)) {
                    if (usosRestantes <= 0 || ofertasHechas >= maxOfertas) break
                    if (replicasVivas(numeroCopia, manifiesto.epoch, franja, indice) >=
                        ColocadorCopias.REPLICAS
                    ) {
                        break
                    }
                    ofertasHechas++
                    if (ofertarReparacion(
                            candidato, parte, manifiestoRaw, manifiestoEntrada, token,
                            numeroCopia, manifiesto.epoch, franja, indice,
                            compromisos["$franja|$indice"] ?: ByteArray(0)
                        )
                    ) {
                        colocada = true
                        usosRestantes--
                    }
                }
                if (replicasVivas(numeroCopia, manifiesto.epoch, franja, indice) >=
                    ColocadorCopias.REPLICAS
                ) {
                    reparadas++
                } else {
                    pendientes++
                    if (!colocada) {
                        // Ni una replica nueva entro: se cuenta pendiente i ya,
                        // el estado no finge k la parte esta a salvo.
                    }
                }
            }
        }
        return EstadoReparacion(bajoMinimo, reparadas, pendientes, sinFuente)
    }

    /** Guardianes distintos con GUARDA de esta parte en mi tabla. */
    private fun guardasDistintos(
        numeroCopia: ByteArray, epoca: Long, franja: Int, indice: Int
    ): Int = tabla.entradasRaw()
        .mapNotNull { EntradasTabla.parse(it, reloj(), powBits) }
        .filter {
            it.tipo == TipoEntrada.GUARDA &&
                it.numeroCopia?.contentEquals(numeroCopia) == true &&
                it.epoca == epoca && it.franja == franja && it.indice == indice
        }
        .map { Wire.hex(it.numeroFirmante) }
        .distinct().size

    private fun ofertarReparacion(
        candidato: EntradaTabla,
        parte: ByteArray,
        manifiestoRaw: ByteArray,
        manifiestoEntrada: ByteArray,
        token: ByteArray,
        numeroCopia: ByteArray,
        epoca: Long,
        franja: Int,
        indice: Int,
        compromiso: ByteArray = ByteArray(0)
    ): Boolean {
        val claveGuardian = candidato.claveX25519 ?: return false
        val muerto = tabla.guardianesDe(numeroCopia, epoca, franja, indice)
            .firstOrNull { estaMuerto(numeroCopia, epoca, franja, indice, it.numeroFirmante) }
            ?.numeroFirmante
        val claveRespuesta = ClaveCopiasGuardian.generar()
        val etiquetaRespuesta = ByteArray(16).also(random::nextBytes)
        val plano = OfertasReparacion.crear(
            identidad, parte, manifiestoRaw, manifiestoEntrada, token,
            replicasVivas(numeroCopia, epoca, franja, indice), muerto,
            candidato.reles.firstOrNull() ?: "mesh", etiquetaRespuesta, claveRespuesta.publica,
            reloj() + BuzonCopias.TTL_SOBRE_SEGUNDOS * 1000L, compromiso
        )
        val sobre = SobresCopias.sellar(claveGuardian, plano)
        val etiqueta = BuzonCopias.etiqueta(candidato.numeroFirmante, reloj())
        val entrega = transporte.entregar(candidato, etiqueta, sobre)
        val respuestaSobre = entrega.respuesta
        if (respuestaSobre == null) {
            if (!entrega.depositado) return false
            val identidadEfimera = LocalIdentity.restore(
                ByteArray(LocalIdentity.ID_BYTES).also(random::nextBytes),
                ByteArray(32).also(random::nextBytes)
            )
            pendientesReparacion += PendienteReparacion(
                candidato.reles.firstOrNull() ?: "mesh", etiquetaRespuesta,
                identidadEfimera, claveRespuesta
            )
            return false
        }
        val planoRespuesta = SobresCopias.abrir(claveRespuesta, respuestaSobre) ?: return false
        return aceptarGuardaReparacion(planoRespuesta)
    }

    /**
     * Candidatos a guardian nuevo de una parte: anuncio vigente, rele, cuota,
     * k no guarden ya nada de esa franja (ni esa parte ni otra) i k no sean
     * yo. Veteranos primero i rendezvous hashing despues, como en la 7C.
     */
    private fun candidatos(
        numeroCopia: ByteArray,
        epoca: Long,
        franja: Int,
        indice: Int
    ): List<EntradaTabla> {
        val ocupados = HashSet<String>()
        for (otro in 0 until DistributedBackup.N) {
            for (guardian in tabla.guardianesDe(numeroCopia, epoca, franja, otro)) {
                ocupados += Wire.hex(guardian.numeroFirmante)
            }
        }
        val ahora = reloj()
        return tabla.voluntarios()
            .filter {
                it.cuotaBytes >= DistributedBackup.PART_BYTES &&
                    it.claveX25519 != null &&
                    Wire.hex(it.numeroFirmante) !in ocupados &&
                    !it.numeroFirmante.contentEquals(numeroUsuario)
            }
            .sortedWith(
                compareBy<EntradaTabla> { grupoAntiguedad(it, ahora) }
                    .thenBy {
                        Wire.hex(
                            SobresCopias.sha512(
                                "NEXUS/backup-rendezvous/v1", numeroCopia,
                                Wire.intBytes(franja), Wire.intBytes(indice), it.numeroFirmante
                            )
                        )
                    }
            )
    }

    private fun grupoAntiguedad(anuncio: EntradaTabla, ahora: Long): Int {
        val primeraVez = tabla.primeraVezVisto(anuncio.numeroFirmante) ?: ahora
        val antiguedad = ahora - primeraVez
        return when {
            antiguedad >= 7L * 24 * 3600 * 1000 -> 0
            antiguedad >= 24L * 3600 * 1000 -> 1
            else -> 2
        }
    }

    private fun hashTrozoEsperado(
        numeroCopia: ByteArray,
        epoca: Long,
        franja: Int,
        indice: Int,
        trozo: Int,
        compromiso: ByteArray?
    ): ByteArray? {
        if (compromiso != null) {
            val info = CompromisosReto.parse(compromiso) ?: return null
            if (!info.numeroCopia.contentEquals(numeroCopia) || info.epoca != epoca ||
                info.franja != franja || info.indice != indice
            ) {
                return null
            }
            return info.hashesTrozo[trozo]
        }
        val parte = almacen.parte(numeroCopia, epoca, franja, indice) ?: return null
        val datos = CompromisosReto.datosDeParte(parte) ?: return null
        return EntradasTabla.sha512(
            datos.copyOfRange(
                trozo * CompromisosReto.TROZO_BYTES,
                (trozo + 1) * CompromisosReto.TROZO_BYTES
            )
        ).copyOf(32)
    }

    private fun registrarExito(reto: RetosCopias.Reto) {
        val clave = claveMuerto(
            reto.numeroCopia, reto.epoca, reto.franja, reto.indice, reto.numeroGuardian
        )
        fallosSeguidos.remove(clave)
        primerFalloEn.remove(clave)
        muertos.remove(clave)
    }

    private fun registrarFallo(reto: RetosCopias.Reto) {
        val clave = claveMuerto(
            reto.numeroCopia, reto.epoca, reto.franja, reto.indice, reto.numeroGuardian
        )
        val fallos = (fallosSeguidos[clave] ?: 0) + 1
        fallosSeguidos[clave] = fallos
        val primero = primerFalloEn.getOrPut(clave) { reloj() }
        // Dos fallos seguidos, o una semana sin responder: muerto.
        if (fallos >= 2 || reloj() - primero >= 7L * 24 * 3600 * 1000) {
            muertos += clave
        }
    }

    private fun claveMuerto(
        numeroCopia: ByteArray, epoca: Long, franja: Int, indice: Int,
        numeroGuardian: ByteArray
    ): String = "${Wire.hex(numeroCopia)}|$epoca|$franja|$indice|${Wire.hex(numeroGuardian)}"
}
