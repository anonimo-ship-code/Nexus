package org.nexus.p2p.recovery

import java.security.SecureRandom
import org.nexus.p2p.security.CryptoFailure
import org.nexus.p2p.security.IdentityVerifier
import org.nexus.p2p.security.LocalIdentity
import org.nexus.p2p.security.Wire
import org.nexus.p2p.transport.Address
import org.nexus.p2p.transport.RelayClient

/**
 * Fase 7D de la copia distribuida: la restauracion invisible. Con la frase i la
 * contraseña se derivan el numero i las claves de la copia, se mira la tabla
 * (manifiesto vigente i guardianes de cada parte) i se pide cada fragmento con
 * un mensaje interno BACKUP_FETCH_V1 firmado por la clave de la copia. No es
 * un mensaje de chat: no crea contacto, no aparece en ninguna conversacion i
 * no genera notificacion en ningun movil. Viaja en el mismo sobre cifrado de
 * la 7C, sellado para la clave X25519 de copias del guardian, asi el rele no
 * sabe quien pide ni k copia es (remitente sellado estilo 5D1: dentro no va
 * ninguna identidad, solo la firma de la copia).
 *
 * La firma es la autenticacion: solo kien tiene frase i contraseña puede
 * firmar como dueño. Un extraño k vea la tabla sabe k partes existen pero no
 * puede pedirlas. El guardian verifica firma, frescura (caducidad de 1 hora),
 * nonce no visto (anti-replay de 24 horas) i cuota por copia i dia antes de
 * soltar su parte, i a lo k no verifica no le responde nada k confirme nada.
 *
 * El restaurador junta k=6 indices distintos por franja probando replicas
 * alternativas si un guardian no contesta o manda basura, verifica el hash de
 * cada parte contra el manifiesto i reconstruye con [DistributedBackup.recover].
 * Si no se juntan partes, se cae a la copia NXB2 de los reles como manda el
 * diseño, i si tampoco ay, error honesto con los numeros: nada de estados a
 * medias ni de fingir k se restauro.
 *
 * Fase 7F: el enganche con Ajustes vive en BackupNode.kt, k primero siembra
 * la tabla desde los reles dados i luego llama aki. Las respuestas k vengan
 * por Bluetooth entran por [RestauradorCopias.aceptarRespuestaSobre].
 */

/** Formato de la peticion invisible i de su respuesta, dentro del sobre cifrado. */
object PeticionesCopias {
    /** Caducidad de una peticion: corta, k no vale para pedir mañana. */
    const val TTL_PETICION_MS = 3600_000L

    class Peticion(
        val numeroCopia: ByteArray,
        val claveDueno: ByteArray,
        val epoca: Long,
        val franja: Int,
        val indice: Int,
        val nonce: ByteArray,
        val emitidaEn: Long,
        val caducaEn: Long,
        val releRespuesta: String,
        val etiquetaRespuesta: ByteArray,
        val claveRespuesta: ByteArray
    )

    /**
     * Crea una peticion firmada por la clave de la copia. Sin frase i
     * contraseña no ay claves, i sin claves no ay firma k valga.
     */
    fun crear(
        claves: DistributedBackup.CopyKeys,
        epoca: Long,
        franja: Int,
        indice: Int,
        releRespuesta: String,
        etiquetaRespuesta: ByteArray,
        claveRespuesta: ByteArray,
        ahora: Long,
        nonce: ByteArray = ByteArray(16).also(SecureRandom()::nextBytes)
    ): ByteArray {
        val campos = listOf(
            Wire.ascii("BACKUP_FETCH_V1"), claves.copyNumber, claves.ownerPublicKey,
            Wire.longBytes(epoca), Wire.intBytes(franja), Wire.intBytes(indice),
            nonce, Wire.longBytes(ahora), Wire.longBytes(ahora + TTL_PETICION_MS),
            Wire.utf8(releRespuesta), etiquetaRespuesta, claveRespuesta
        )
        return Wire.concat(campos + claves.sign(Wire.concat(campos)))
    }

    /**
     * Parse estricto con firma del dueño: el numero tiene k salir de la clave
     * i la firma tiene k verificar contra ella. Basura o falsificado: null.
     */
    fun parse(plano: ByteArray): Peticion? = try {
        val f = Wire.split(plano, maxFields = 13, maxFieldBytes = 1024)
        if (f.size != 13 || Wire.string(f[0]) != "BACKUP_FETCH_V1" ||
            f[1].size != DistributedBackup.NUMBER_BYTES || f[2].size != 32 ||
            f[3].size != 8 || f[4].size != 4 || f[5].size != 4 || f[6].size != 16 ||
            f[7].size != 8 || f[8].size != 8 || f[10].size != 16 ||
            f[11].size != 32 || f[12].size != 64
        ) {
            null
        } else {
            val epoca = Wire.toLong(f[3])
            val franja = Wire.toInt(f[4])
            val indice = Wire.toInt(f[5])
            val emitida = Wire.toLong(f[7])
            val caduca = Wire.toLong(f[8])
            val valida = epoca >= 0 && franja in 0 until 64 &&
                indice in 0 until DistributedBackup.N &&
                caduca > emitida && caduca - emitida <= TTL_PETICION_MS &&
                SobresCopias.sha512("NEXUS/copy-number/v1", f[2])
                    .copyOf(DistributedBackup.NUMBER_BYTES).contentEquals(f[1]) &&
                IdentityVerifier.verify(f[2], Wire.concat(f.dropLast(1)), f[12])
            if (!valida) {
                null
            } else {
                Peticion(
                    f[1], f[2], epoca, franja, indice, f[6], emitida, caduca,
                    Wire.string(f[9]), f[10], f[11]
                )
            }
        }
    } catch (_: Exception) {
        null
    }

    /** Respuesta del guardian: la parte pedida, atada al nonce de la peticion. */
    fun respuesta(peticion: Peticion, parte: ByteArray): ByteArray = Wire.concat(
        Wire.ascii("NXB3F1"), peticion.numeroCopia, Wire.longBytes(peticion.epoca),
        Wire.intBytes(peticion.franja), Wire.intBytes(peticion.indice),
        peticion.nonce, parte
    )

    class Respuesta(
        val numeroCopia: ByteArray,
        val epoca: Long,
        val franja: Int,
        val indice: Int,
        val nonce: ByteArray,
        val parte: ByteArray
    )

    fun parseRespuesta(plano: ByteArray): Respuesta? = try {
        val f = Wire.split(plano, maxFields = 7, maxFieldBytes = 256 * 1024)
        if (f.size != 7 || Wire.string(f[0]) != "NXB3F1" ||
            f[1].size != DistributedBackup.NUMBER_BYTES || f[2].size != 8 ||
            f[3].size != 4 || f[4].size != 4 || f[5].size != 16
        ) {
            null
        } else {
            Respuesta(
                f[1], Wire.toLong(f[2]), Wire.toInt(f[3]), Wire.toInt(f[4]), f[5], f[6]
            )
        }
    } catch (_: Exception) {
        null
    }
}

/**
 * El lado guardian de la restauracion: atiende peticiones invisibles de las
 * partes k guarda. Solo responde si la firma es del dueño de esa copia, la
 * peticion esta fresca, el nonce no se a visto en 24 horas, la parte esta en
 * su almacen i cuadra con el manifiesto de su tabla, i no se a pasado la
 * cuota por copia i dia. A todo lo demas, silencio: ni confirma k guarda la
 * parte ni k la copia exista.
 */
class AtendedorPeticiones(
    private val almacen: AlmacenPartes,
    private val tabla: BackupTable,
    private val reloj: () -> Long = System::currentTimeMillis,
    private val maxPorCopiaDia: Int = MAX_POR_COPIA_DIA
) {
    /** Respuesta lista para depositar en el buzon temporal del solicitante. */
    class Entrega(val sobre: ByteArray, val rele: String, val etiqueta: ByteArray)

    private val noncesVistos = HashMap<String, Long>()
    private val atendidasPorDia = HashMap<String, Int>()

    /**
     * Procesa el plano ya abierto de un sobre. Devuelve la respuesta cifrada
     * para la clave efimera del solicitante, o null si no toca responder.
     */
    @Synchronized
    fun procesarPlano(plano: ByteArray): Entrega? {
        val peticion = PeticionesCopias.parse(plano) ?: return null
        val ahora = reloj()
        // Frescura: ni caducada ni emitida en el futuro mas alla del reloj torcido.
        if (peticion.caducaEn <= ahora || peticion.emitidaEn > ahora + MARGEN_RELOJ_MS) {
            return null
        }
        // El manifiesto vigente de mi tabla manda: epoca i clave tienen k ser
        // las de la copia de verdad, no las k diga la peticion.
        val manifiesto = tabla.manifiestoDe(peticion.numeroCopia)?.manifiesto ?: return null
        if (manifiesto.epoch != peticion.epoca ||
            !manifiesto.ownerPublicKey.contentEquals(peticion.claveDueno) ||
            peticion.franja >= manifiesto.stripeCount
        ) {
            return null
        }
        val parte = almacen.parte(
            peticion.numeroCopia, peticion.epoca, peticion.franja, peticion.indice
        ) ?: return null
        val info = DistributedBackup.parsePart(parte) ?: return null
        if (!info.partHash.copyOf(32).contentEquals(
                manifiesto.partHashes[peticion.franja * DistributedBackup.N + peticion.indice]
            )
        ) {
            return null
        }
        // Anti-replay: el mismo nonce de la misma copia no se atiende dos veces.
        purgar(ahora)
        val claveNonce = "${Wire.hex(peticion.numeroCopia)}|${Wire.hex(peticion.nonce)}"
        if (noncesVistos.containsKey(claveNonce)) return null
        noncesVistos[claveNonce] = ahora
        // Cuota por copia i dia: una restauracion legitima pide decenas de
        // partes; el tope corta el abuso sin estorbar reintentos.
        val claveCuota = "${Wire.hex(peticion.numeroCopia)}|${ahora / DIA_MS}"
        val atendidas = atendidasPorDia[claveCuota] ?: 0
        if (atendidas >= maxPorCopiaDia) return null
        atendidasPorDia[claveCuota] = atendidas + 1
        // La parte ya tiene tamaño fijo (64 KiB mas cabecera): la respuesta no
        // filtra por tamaño nada k la tabla no diga ya.
        val sobre = SobresCopias.sellar(
            peticion.claveRespuesta, PeticionesCopias.respuesta(peticion, parte)
        )
        return Entrega(sobre, peticion.releRespuesta, peticion.etiquetaRespuesta)
    }

    private fun purgar(ahora: Long) {
        noncesVistos.entries.removeAll { ahora - it.value > DIA_MS }
        val hoy = ahora / DIA_MS
        atendidasPorDia.keys.removeAll {
            (it.substringAfterLast('|').toLongOrNull() ?: hoy) < hoy
        }
    }

    companion object {
        const val MAX_POR_COPIA_DIA = 40
        private const val DIA_MS = 24L * 3600 * 1000
        private const val MARGEN_RELOJ_MS = 5L * 60 * 1000
    }
}

/** De donde salio la foto restaurada, para decirselo al usuario sin mentir. */
enum class FuenteRestauracion { DISTRIBUIDA, NXB2 }

class ResultadoRestauracion(
    val snapshot: ByteArray,
    val fuente: FuenteRestauracion,
    val partesRecogidas: Int,
    val franjas: Int
)

/**
 * El lado restaurador: deriva el numero de copia de frase i contraseña, busca
 * el manifiesto i los guardianes en la tabla, pide partes con peticiones
 * invisibles i reconstruye. Si la distribuida no junta k indices por franja,
 * cae a la NXB2 de los reles indicados; si tampoco, [CryptoFailure] honesto
 * con cuantas partes se recogieron. Nunca devuelve una foto a medias.
 */
class RestauradorCopias(
    private val tabla: BackupTable,
    private val transporte: TransporteCopias,
    private val reloj: () -> Long = System::currentTimeMillis,
    private val scryptN: Int = DistributedBackup.DEFAULT_SCRYPT_N,
    private val restauradorNxb2: (String, String, List<String>) -> ByteArray =
        { frase, password, reles ->
            val direcciones = reles.mapNotNull { Address.parse("relay:$it") }
            BackupManager.recover(BackupManager.collect(frase, direcciones), frase, password)
        }
) {
    private class Pendiente(
        val rele: String,
        val etiqueta: ByteArray,
        val identidadEfimera: LocalIdentity,
        val claveRespuesta: ClaveCopiasGuardian,
        val numeroCopia: ByteArray,
        val epoca: Long,
        val franja: Int,
        val indice: Int,
        val nonce: ByteArray
    )

    private val pendientes = ArrayList<Pendiente>()
    private val partesCache = HashMap<String, ByteArray>()

    /** Etiquetas de respuesta pendientes, para reconocer sobres por Bluetooth. */
    fun etiquetasPendientes(): List<ByteArray> = pendientes.map { it.etiqueta.copyOf() }

    /** Acepta una parte k vino por malla i la deja en cache para restaurar. */
    fun aceptarRespuestaSobre(sobre: ByteArray): Boolean {
        for (pendiente in pendientes.toList()) {
            val parte = abrirRespuesta(
                pendiente.claveRespuesta, sobre, pendiente.numeroCopia,
                pendiente.epoca, pendiente.franja, pendiente.indice, pendiente.nonce
            ) ?: continue
            pendientes.remove(pendiente)
            return guardarEnCache(parte)
        }
        return false
    }
    private val random = SecureRandom()

    /**
     * Restaura la foto. Primero la distribuida; si no ay manifiesto o no se
     * juntan partes i ay reles NXB2, se prueba la de reles. El resultado dice
     * de donde salio. Si nada funciona, excepcion con los numeros reales.
     */
    fun restaurar(
        frase: String,
        password: String,
        relesNxb2: List<String> = emptyList()
    ): ResultadoRestauracion {
        val claves = DistributedBackup.deriveCopyKeys(frase, password, scryptN)
        try {
            val manifiesto = tabla.manifiestoDe(claves.copyNumber)?.manifiesto
            var recogidas = 0
            var franjas = 0
            var detalle = "no ay manifiesto de esa copia en la tabla"
            if (manifiesto != null &&
                manifiesto.ownerPublicKey.contentEquals(claves.ownerPublicKey)
            ) {
                franjas = manifiesto.stripeCount
                val partes = recogerPartes(claves, manifiesto)
                recogidas = partes.size
                val porFranja = partes.mapNotNull { DistributedBackup.parsePart(it) }
                    .groupBy { it.stripe }
                    .mapValues { (_, infos) -> infos.map { it.index }.distinct().size }
                val completa = (0 until franjas).all {
                    (porFranja[it] ?: 0) >= DistributedBackup.K
                }
                if (completa) {
                    val snapshot = DistributedBackup.recover(
                        partes, frase, password, scryptN = scryptN
                    )
                    return ResultadoRestauracion(
                        snapshot, FuenteRestauracion.DISTRIBUIDA, recogidas, franjas
                    )
                }
                val peor = (0 until franjas).minOf { porFranja[it] ?: 0 }
                detalle = "la franja mas floja tiene $peor de ${DistributedBackup.K} " +
                    "indices i se recogieron $recogidas partes en total"
            }
            // Caida a NXB2: la copia de reles de siempre, con la misma frase.
            if (relesNxb2.isNotEmpty()) {
                try {
                    val snapshot = restauradorNxb2(frase, password, relesNxb2)
                    return ResultadoRestauracion(
                        snapshot, FuenteRestauracion.NXB2, recogidas, franjas
                    )
                } catch (e: Exception) {
                    throw CryptoFailure(
                        "No se pudo restaurar: distribuida incompleta ($detalle) " +
                            "i la copia de reles tampoco salio (${e.message})."
                    )
                }
            }
            throw CryptoFailure("No se pudo restaurar la copia distribuida: $detalle.")
        } finally {
            claves.wipe()
        }
    }

    /**
     * Recoge respuestas tardias de los buzones temporales i las mete en la
     * cache de partes. Devuelve cuantas partes nuevas entraron; despues se
     * puede volver a llamar a [restaurar] sin pedir otra vez lo ya recogido.
     */
    fun recogerRespuestasTardias(): Int {
        var nuevas = 0
        val quedan = ArrayList<Pendiente>()
        for (pendiente in pendientes) {
            val direccion = Address.parse("relay:${pendiente.rele}")
            if (direccion == null) { quedan += pendiente; continue }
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
            for ((_, sobre) in pagina.blobs) {
                val parte = abrirRespuesta(
                    pendiente.claveRespuesta, sobre, pendiente.numeroCopia,
                    pendiente.epoca, pendiente.franja, pendiente.indice, pendiente.nonce
                ) ?: continue
                if (guardarEnCache(parte)) nuevas++
            }
            RelayClient.delete2(
                direccion, pendiente.etiqueta, pagina.blobs.map { it.first },
                reloj(), { pendiente.identidadEfimera.sign(it) }
            )
        }
        pendientes.clear()
        pendientes += quedan
        return nuevas
    }

    /**
     * Junta partes franja a franja asta k indices distintos, probando cada
     * indice en sus replicas asta k una responda bien. Lo ya recogido en
     * pasadas anteriores sale de la cache i no se vuelve a pedir.
     */
    private fun recogerPartes(
        claves: DistributedBackup.CopyKeys,
        manifiesto: DistributedBackup.ManifestInfo
    ): List<ByteArray> {
        val recogidas = ArrayList<ByteArray>()
        for (franja in 0 until manifiesto.stripeCount) {
            val indices = HashSet<Int>()
            // Orden rotado segun el numero de copia: no siempre se pide a los
            // mismos guardianes primero, k eso cargaria siempre a los mismos.
            val desplazamiento = (claves.copyNumber[0].toInt() and 0xff) % DistributedBackup.N
            val orden = (0 until DistributedBackup.N)
                .map { (it + desplazamiento) % DistributedBackup.N }
            for (indice in orden) {
                if (indices.size >= DistributedBackup.K) break
                val deCache = partesCache[claveCache(claves.copyNumber, manifiesto.epoch, franja, indice)]
                if (deCache != null && parteValida(deCache, claves, manifiesto, franja, indice)) {
                    recogidas += deCache
                    indices += indice
                    continue
                }
                for (guarda in tabla.guardianesDe(claves.copyNumber, manifiesto.epoch, franja, indice)) {
                    val anuncio = tabla.anuncioDe(guarda.numeroFirmante) ?: continue
                    val claveGuardian = anuncio.claveX25519 ?: continue
                    val parte = pedirParte(claves, manifiesto, anuncio, claveGuardian, franja, indice)
                    if (parte != null) {
                        guardarEnCache(parte)
                        recogidas += parte
                        indices += indice
                        break
                    }
                }
            }
        }
        return recogidas
    }

    /** Pide una parte a un guardian concreto. Null si no contesta o manda basura. */
    private fun pedirParte(
        claves: DistributedBackup.CopyKeys,
        manifiesto: DistributedBackup.ManifestInfo,
        anuncio: EntradaTabla,
        claveGuardian: ByteArray,
        franja: Int,
        indice: Int
    ): ByteArray? {
        val claveRespuesta = ClaveCopiasGuardian.generar()
        val etiquetaRespuesta = ByteArray(16).also(random::nextBytes)
        val nonce = ByteArray(16).also(random::nextBytes)
        val peticion = PeticionesCopias.crear(
            claves, manifiesto.epoch, franja, indice,
            anuncio.reles.firstOrNull() ?: "mesh", etiquetaRespuesta, claveRespuesta.publica,
            reloj(), nonce
        )
        val sobre = SobresCopias.sellar(claveGuardian, peticion)
        val etiqueta = BuzonCopias.etiqueta(anuncio.numeroFirmante, reloj())
        val entrega = transporte.entregar(anuncio, etiqueta, sobre)
        val respuestaSobre = entrega.respuesta
        if (respuestaSobre == null) {
            if (entrega.depositado) {
                // Quedo en su buzon: la respuesta se recoge luego del buzon
                // temporal, reclamado con identidad efimera sin enlazar.
                val identidadEfimera = LocalIdentity.restore(
                    ByteArray(LocalIdentity.ID_BYTES).also(random::nextBytes),
                    ByteArray(32).also(random::nextBytes)
                )
                pendientes += Pendiente(
                    anuncio.reles.firstOrNull() ?: "mesh", etiquetaRespuesta, identidadEfimera,
                    claveRespuesta, claves.copyNumber.copyOf(), manifiesto.epoch,
                    franja, indice, nonce
                )
            }
            return null
        }
        return abrirRespuesta(
            claveRespuesta, respuestaSobre, claves.copyNumber,
            manifiesto.epoch, franja, indice, nonce
        )?.takeIf { parteValida(it, claves, manifiesto, franja, indice) }
    }

    /** Abre i comprueba una respuesta: tiene k ser de esta peticion exacta. */
    private fun abrirRespuesta(
        claveRespuesta: ClaveCopiasGuardian,
        sobre: ByteArray,
        numeroCopia: ByteArray,
        epoca: Long,
        franja: Int,
        indice: Int,
        nonce: ByteArray
    ): ByteArray? {
        val plano = SobresCopias.abrir(claveRespuesta, sobre) ?: return null
        val respuesta = PeticionesCopias.parseRespuesta(plano) ?: return null
        val cuadra = respuesta.numeroCopia.contentEquals(numeroCopia) &&
            respuesta.epoca == epoca && respuesta.franja == franja &&
            respuesta.indice == indice && respuesta.nonce.contentEquals(nonce)
        return if (cuadra) respuesta.parte else null
    }

    /** La parte tiene k verificar sola i cuadrar con el hash del manifiesto. */
    private fun parteValida(
        parte: ByteArray,
        claves: DistributedBackup.CopyKeys,
        manifiesto: DistributedBackup.ManifestInfo,
        franja: Int,
        indice: Int
    ): Boolean {
        val info = DistributedBackup.parsePart(parte) ?: return false
        return info.copyNumber.contentEquals(claves.copyNumber) &&
            info.ownerPublicKey.contentEquals(claves.ownerPublicKey) &&
            info.epoch == manifiesto.epoch && info.stripe == franja &&
            info.index == indice && info.stripeCount == manifiesto.stripeCount &&
            info.partHash.copyOf(32).contentEquals(
                manifiesto.partHashes[franja * DistributedBackup.N + indice]
            )
    }

    private fun guardarEnCache(parte: ByteArray): Boolean {
        val info = DistributedBackup.parsePart(parte) ?: return false
        val clave = claveCache(info.copyNumber, info.epoch, info.stripe, info.index)
        if (partesCache.containsKey(clave)) return false
        partesCache[clave] = parte.copyOf()
        return true
    }

    private fun claveCache(numeroCopia: ByteArray, epoca: Long, franja: Int, indice: Int): String =
        "${Wire.hex(numeroCopia)}|$epoca|$franja|$indice"
}
