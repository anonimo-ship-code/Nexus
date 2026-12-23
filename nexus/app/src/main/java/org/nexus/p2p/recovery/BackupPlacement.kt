package org.nexus.p2p.recovery

import java.security.MessageDigest
import java.security.SecureRandom
import org.bouncycastle.crypto.params.X25519PrivateKeyParameters
import org.bouncycastle.crypto.params.X25519PublicKeyParameters
import org.nexus.p2p.security.CryptoFailure
import org.nexus.p2p.security.Hkdf
import org.nexus.p2p.security.IdentityVerifier
import org.nexus.p2p.security.KalynaGcm
import org.nexus.p2p.security.LocalIdentity
import org.nexus.p2p.security.Wire
import org.nexus.p2p.transport.Address
import org.nexus.p2p.transport.RelayClient

/**
 * Fase 7C de la copia distribuida: colocar las partes en guardianes voluntarios
 * usando los reles solo como buzon de paso. El rele no guarda fragmentos de la
 * copia: solo ve un sobre cifrado para la clave X25519 de copias del guardian,
 * depositado en su etiqueta semanal, i el sobre caduca en dias como un mensaje.
 * La parte de verdad vive en el movil del guardian, en su [AlmacenPartes].
 *
 * El dueño elige guardianes desde la tabla: anuncio vigente, con rele donde
 * dejar el sobre, antiguedad primero i rendezvous hashing despues, maximo una
 * parte distinta por persona i franja, i 3 replicas por parte. Cada oferta lleva
 * el token de colocacion firmado por la clave de la copia, asi el guardian
 * comprueba k esa parte es autentica i k va para el, sin poder leerla.
 *
 * El guardian acepta o rechaza segun su interruptor, su cuota i la regla de una
 * parte por franja. Si acepta, guarda la parte i publica su GUARDA en la tabla
 * (se lo devuelve al dueño en la respuesta cifrada i entra en las tablas por
 * gossip en la fase siguiente). El estado de colocacion es honesto: pendiente
 * si ni siquiera ay k indices por franja, parcial si se podria reconstruir pero
 * faltan replicas, completa solo con las 3 replicas de cada parte.
 *
 * Fase 7F: la oferta NXB3P2 lleva tambien el token de reparacion i el
 * compromiso de reto de esa parte, k era el pendiente de la 7E. Asi el
 * guardian k acepta ya puede retar a otros i reparar sin esperar al dueño.
 * Las ofertas NXB3P1 viejas se siguen aceptando, sin esos dos campos.
 * El enganche con Messenger, Ajustes, Bluetooth i el trabajo periodico vive
 * en BackupNode.kt; esto sigue siendo el motor de colocacion.
 */

/** Clave X25519 de copias de un guardian: la publica va en su ANUNCIO de la tabla. */
class ClaveCopiasGuardian private constructor(private val privada: X25519PrivateKeyParameters) {
    val publica: ByteArray = privada.generatePublicKey().encoded

    /** La seed para guardarla envuelta como la de identidad. No enseñarla a nadie. */
    fun exportarSeed(): ByteArray = privada.encoded

    internal fun secreto(clavePublicaRemota: ByteArray): ByteArray? = try {
        val dh = ByteArray(32)
        privada.generateSecret(X25519PublicKeyParameters(clavePublicaRemota, 0), dh, 0)
        // Bouncy Castle rechaza los puntos de orden pequeño; el todo-ceros tambien fuera.
        if (dh.all { it == 0.toByte() }) null else dh
    } catch (_: Exception) {
        null
    }

    companion object {
        fun generar(): ClaveCopiasGuardian =
            ClaveCopiasGuardian(X25519PrivateKeyParameters(SecureRandom()))

        fun restaurar(seed: ByteArray): ClaveCopiasGuardian {
            require(seed.size == 32) { "Invalid X25519 seed." }
            return ClaveCopiasGuardian(X25519PrivateKeyParameters(seed.copyOf(), 0))
        }
    }
}

/**
 * Sobres cifrados para una clave X25519: efimera nueva por sobre, HKDF-SHA512 i
 * Kalyna-512-GCM con AAD atado a la clave destino. El rele i cualkier tercero
 * solo ven bytes opacos; sin la privada del guardian no se abre ni se sabe k
 * copia es, k parte lleva ni kien lo manda.
 */
object SobresCopias {
    private val random = SecureRandom()

    fun sellar(clavePublicaDestino: ByteArray, textoPlano: ByteArray): ByteArray {
        require(clavePublicaDestino.size == 32) { "Invalid X25519 public key." }
        val efimera = X25519PrivateKeyParameters(random)
        val dh = ByteArray(32)
        efimera.generateSecret(X25519PublicKeyParameters(clavePublicaDestino, 0), dh, 0)
        check(!dh.all { it == 0.toByte() }) { "Invalid X25519 public key." }
        try {
            val clave = claveSobre(dh, efimera.generatePublicKey().encoded, clavePublicaDestino)
            try {
                val paquete = KalynaGcm.encrypt(clave, aad(clavePublicaDestino), textoPlano)
                return Wire.concat(
                    Wire.ascii("NXB3S1"), efimera.generatePublicKey().encoded,
                    paquete.nonce, paquete.ciphertextAndTag
                )
            } finally {
                clave.fill(0)
            }
        } finally {
            dh.fill(0)
        }
    }

    /** Abre un sobre con la clave del guardian. Si no es para el o esta tocado: null. */
    fun abrir(clave: ClaveCopiasGuardian, sobre: ByteArray): ByteArray? = try {
        val f = Wire.split(sobre, maxFields = 4, maxFieldBytes = 256 * 1024)
        if (f.size != 4 || Wire.string(f[0]) != "NXB3S1" || f[1].size != 32 ||
            f[2].size != KalynaGcm.NONCE_BYTES
        ) {
            null
        } else {
            val dh = clave.secreto(f[1])
            if (dh == null) {
                null
            } else {
                try {
                    val claveSobre = claveSobre(dh, f[1], clave.publica)
                    try {
                        KalynaGcm.decrypt(claveSobre, aad(clave.publica), KalynaGcm.Packet(f[2], f[3]))
                    } finally {
                        claveSobre.fill(0)
                    }
                } finally {
                    dh.fill(0)
                }
            }
        }
    } catch (_: Exception) {
        null
    }

    private fun claveSobre(dh: ByteArray, efimeraPublica: ByteArray, destinoPublica: ByteArray): ByteArray =
        Hkdf.sha512(
            dh, sha512("NEXUS/backup-envelope-salt/v1", efimeraPublica, destinoPublica),
            Wire.ascii("NEXUS/nxb3/envelope"), KalynaGcm.KEY_BYTES
        )

    // El AAD tiene k ser multiplo de 64 para KalynaGcm: el hash entero ya lo es.
    private fun aad(destinoPublica: ByteArray): ByteArray =
        sha512("NEXUS/nxb3/envelope-aad", destinoPublica)

    internal fun sha512(label: String, vararg partes: ByteArray): ByteArray {
        val digest = MessageDigest.getInstance("SHA-512")
        digest.update(Wire.ascii(label))
        partes.forEach(digest::update)
        return digest.digest()
    }
}

/**
 * Etiqueta del buzon de copias de un guardian en un rele: derivada de su numero
 * de usuario i de la semana, asi rota sola i el rele no puede seguir a un
 * voluntario eternamente con la misma etiqueta.
 */
object BuzonCopias {
    const val SEMANA_MS = 7L * 24 * 3600 * 1000
    const val TTL_SOBRE_SEGUNDOS = 3 * 24 * 3600

    fun semana(ahora: Long): Long = ahora / SEMANA_MS

    fun etiqueta(numeroUsuario: ByteArray, ahora: Long): ByteArray {
        require(numeroUsuario.size == DistributedBackup.NUMBER_BYTES) { "Invalid user number." }
        return SobresCopias.sha512(
            "NEXUS/backup-mailbox/v1", numeroUsuario, Wire.longBytes(semana(ahora))
        ).copyOf(16)
    }
}

/**
 * Como viaja un sobre asta el guardian. [entregar] devuelve la respuesta
 * cifrada si el transporte es sincrono (memoria en tests, Bluetooth mañana) o
 * null si el sobre quedo depositado en un buzon i la respuesta vendra luego.
 */
class ResultadoEntrega(val respuesta: ByteArray?, val depositado: Boolean)

interface TransporteCopias {
    fun entregar(anuncioGuardian: EntradaTabla, etiqueta: ByteArray, sobre: ByteArray): ResultadoEntrega
    fun depositar(rele: String, etiqueta: ByteArray, sobre: ByteArray, ttlSegundos: Int): Boolean
}

/**
 * Transporte real: deposita el sobre en el primer rele anunciado por el
 * guardian k responda. El rele solo hace de buzon de paso con TTL de dias:
 * no guarda la parte de forma permanente ni puede abrir el sobre.
 */
class TransporteReleCopias(private val timeoutMs: Int = 8000) : TransporteCopias {
    override fun entregar(anuncioGuardian: EntradaTabla, etiqueta: ByteArray, sobre: ByteArray): ResultadoEntrega {
        for (rele in anuncioGuardian.reles) {
            if (depositar(rele, etiqueta, sobre, BuzonCopias.TTL_SOBRE_SEGUNDOS)) {
                return ResultadoEntrega(null, true)
            }
        }
        return ResultadoEntrega(null, false)
    }

    override fun depositar(rele: String, etiqueta: ByteArray, sobre: ByteArray, ttlSegundos: Int): Boolean {
        val direccion = Address.parse("relay:$rele") ?: return false
        return RelayClient.put(direccion, etiqueta, ttlSegundos, sobre, timeoutMs)
    }
}

/**
 * Donde guarda un guardian las partes ajenas: cuota de bytes, caducidad por
 * parte i la regla dura de una parte distinta por copia, epoca i franja. La
 * misma parte otra vez es idempotente (renueva caducidad); una segunda parte
 * distinta de la misma franja se rechaza siempre, venga de kien venga.
 * Nunca se borra una parte aceptada para hacer sitio a otra.
 */
class AlmacenPartes(
    cuotaBytes: Long = CUOTA_DEFECTO,
    private val reloj: () -> Long = System::currentTimeMillis
) {
    private class Guardada(val raw: ByteArray, val info: DistributedBackup.PartInfo, var caducaEn: Long)

    private val partes = LinkedHashMap<String, Guardada>()
    private var bytes = 0L

    /** Cuota actual. Bajarla no borra lo aceptado: solo deja de entrar lo nuevo. */
    @Volatile var cuotaBytes: Long = cuotaBytes

    val cantidad: Int get() = synchronized(this) { purgarCaducadas(); partes.size }
    val bytesUsados: Long get() = synchronized(this) { purgarCaducadas(); bytes }

    /**
     * Guarda una parte cruda NXB3 asta [caducaEn]. False si no verifica, si ya
     * ay otra parte distinta de esa franja, si no cabe en la cuota o si la
     * caducidad ya paso.
     */
    @Synchronized
    fun guardar(raw: ByteArray, caducaEn: Long): Boolean {
        val info = DistributedBackup.parsePart(raw) ?: return false
        if (caducaEn <= reloj()) return false
        purgarCaducadas()
        val clave = claveDe(info)
        val existente = partes[clave]
        if (existente != null) {
            if (!existente.raw.contentEquals(raw)) return false
            existente.caducaEn = maxOf(existente.caducaEn, caducaEn)
            return true
        }
        // Una persona, una parte por franja: ni dos indices de la misma franja
        // de la misma copia i epoca, k con k=6 eso seria acercarse a reconstruir.
        val franjaOcupada = partes.values.any {
            it.info.copyNumber.contentEquals(info.copyNumber) &&
                it.info.epoch == info.epoch && it.info.stripe == info.stripe
        }
        if (franjaOcupada) return false
        if (bytes + raw.size > cuotaBytes) return false
        partes[clave] = Guardada(raw.copyOf(), info, caducaEn)
        bytes += raw.size
        return true
    }

    /** La parte guardada de esa referencia, o null si no esta o ya caduco. */
    @Synchronized
    fun parte(numeroCopia: ByteArray, epoca: Long, franja: Int, indice: Int): ByteArray? {
        purgarCaducadas()
        return partes.values.firstOrNull {
            it.info.copyNumber.contentEquals(numeroCopia) && it.info.epoch == epoca &&
                it.info.stripe == franja && it.info.index == indice
        }?.raw?.copyOf()
    }

    /** Referencias guardadas ahora mismo, para enseñar cuota i contar copias. */
    @Synchronized
    fun referencias(): List<DistributedBackup.PartInfo> {
        purgarCaducadas()
        return partes.values.map { it.info }
    }

    /** Borra caducadas. Devuelve cuantas se fueron. */
    @Synchronized
    fun purgarCaducadas(): Int {
        val ahora = reloj()
        val muertas = partes.values.filter { it.caducaEn <= ahora }
        for (muerta in muertas) {
            partes.remove(claveDe(muerta.info))
            bytes -= muerta.raw.size
        }
        return muertas.size
    }

    /** Borra una parte concreta, por ejemplo al llegar su REVOCA. */
    @Synchronized
    fun borrarParte(numeroCopia: ByteArray, epoca: Long, franja: Int, indice: Int): Boolean {
        val guardada = partes.values.firstOrNull {
            it.info.copyNumber.contentEquals(numeroCopia) && it.info.epoch == epoca &&
                it.info.stripe == franja && it.info.index == indice
        } ?: return false
        partes.remove(claveDe(guardada.info))
        bytes -= guardada.raw.size
        return true
    }

    /** Borra todo lo guardado (interruptor apagado en 7F). Devuelve cuantas eran. */
    @Synchronized
    fun borrarTodo(): Int {
        val n = partes.size
        partes.clear()
        bytes = 0
        return n
    }

    /** Serializa para persistir fuera del Vault: las partes ya van cifradas de origen. */
    @Synchronized
    fun serializar(): ByteArray {
        purgarCaducadas()
        val campos = ArrayList<ByteArray>()
        campos += Wire.ascii("NXB3-ALMACEN1")
        for (guardada in partes.values) {
            campos += Wire.longBytes(guardada.caducaEn)
            campos += guardada.raw
        }
        return Wire.concat(campos)
    }

    private fun claveDe(info: DistributedBackup.PartInfo): String =
        "${Wire.hex(info.copyNumber)}|${info.epoch}|${info.stripe}|${info.index}"

    companion object {
        const val CUOTA_DEFECTO = 128L * 1024 * 1024

        /** Recupera un almacen serializado reverificando cada parte i la cuota. */
        fun restaurar(
            datos: ByteArray,
            cuotaBytes: Long = CUOTA_DEFECTO,
            reloj: () -> Long = System::currentTimeMillis
        ): AlmacenPartes {
            val almacen = AlmacenPartes(cuotaBytes, reloj)
            val campos = try {
                Wire.split(datos, maxFields = 65_536, maxFieldBytes = 256 * 1024)
            } catch (_: Exception) {
                return almacen
            }
            if (campos.isEmpty() || Wire.string(campos[0]) != "NXB3-ALMACEN1") return almacen
            var i = 1
            while (i + 1 < campos.size) {
                if (campos[i].size == 8) {
                    almacen.guardar(campos[i + 1], Wire.toLong(campos[i]))
                }
                i += 2
            }
            return almacen
        }
    }
}

/** Motivo de rechazo de una oferta, para k el dueño pruebe con otro guardian. */
enum class RechazoColocacion { DESACTIVADO, SIN_CUOTA, FRANJA_OCUPADA, TOKEN_INVALIDO, PARTE_INVALIDA, CADUCADA }

/**
 * El lado guardian: recibe sobres, verifica token i parte, guarda si su
 * interruptor i su cuota lo permiten, publica su GUARDA en su tabla i responde
 * cifrado al buzon temporal del dueño. Sin consentimiento ([aceptando] false,
 * k es el defecto) no se guarda nada de nadie.
 */
class GuardianCopias(
    private val identidad: LocalIdentity,
    private val claveCopias: ClaveCopiasGuardian,
    val almacen: AlmacenPartes,
    private val tabla: BackupTable,
    private val transporte: TransporteCopias,
    private val reloj: () -> Long = System::currentTimeMillis,
    private val powBits: Int = EntradasTabla.POW_BITS,
    @Volatile var aceptando: Boolean = false,
    atendedorPeticiones: AtendedorPeticiones? = null,
    atendedorRetos: AtendedorRetosYReparacion? = null,
    private val alAceptarParte: (OfertasCopias.Oferta) -> Unit = {},
    private val atendedorGossip: ((ByteArray) -> AtendedorPeticiones.Entrega?)? = null
) {
    val numeroUsuario: ByteArray = DistributedBackup.userNumber(identidad.signingPublicKey)

    // Fase 7D: los sobres k no son ofertas son peticiones invisibles de
    // restauracion, i las atiende este con el mismo almacen i la misma tabla.
    private val atendedor: AtendedorPeticiones =
        atendedorPeticiones ?: AtendedorPeticiones(almacen, tabla, reloj)

    // Fase 7E: retos de almacenamiento i ofertas de reparacion, con el mismo
    // almacen i la misma tabla. Guardar una parte reparada exige el mismo
    // consentimiento k una colocacion normal.
    private val atendedorRetosYReparacion: AtendedorRetosYReparacion =
        atendedorRetos ?: AtendedorRetosYReparacion(
            identidad, almacen, tabla, reloj, powBits, aceptando = { aceptando }
        )

    /**
     * Procesa un sobre suelto i devuelve la respuesta cifrada para la clave
     * efimera del dueño, o null si ni siquiera se pudo abrir o parsear (a un
     * sobre basura no se le responde nada k confirme nada).
     */
    fun procesarSobre(sobre: ByteArray): ByteArray? {
        val plano = SobresCopias.abrir(claveCopias, sobre) ?: return null
        val oferta = OfertasCopias.parse(plano)
            ?: return atendedor.procesarPlano(plano)?.sobre
                ?: atendedorRetosYReparacion.procesarPlano(plano)?.sobre
                ?: atendedorGossip?.invoke(plano)?.sobre
        val respuesta = decidir(oferta)
        return SobresCopias.sellar(oferta.claveRespuesta, respuesta)
    }

    private fun decidir(oferta: OfertasCopias.Oferta): ByteArray {
        fun rechazo(motivo: RechazoColocacion) =
            OfertasCopias.respuesta(false, motivo, oferta, null)

        if (!aceptando) return rechazo(RechazoColocacion.DESACTIVADO)
        if (oferta.caducaEn <= reloj()) return rechazo(RechazoColocacion.CADUCADA)
        val info = DistributedBackup.parsePart(oferta.parte) ?: return rechazo(RechazoColocacion.PARTE_INVALIDA)
        // La parte tiene k ser justo la k dice la oferta i la k autoriza el token.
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
        // El token manda: si no autoriza a este guardian esta parte exacta, fuera.
        // Se comprueba creando el GUARDA i parseandolo como haria cualkier nodo:
        // si el token es ajeno, de otra parte o caducado, la entrada no verifica.
        val caducaGuarda = minOf(reloj() + EntradasTabla.TTL_GUARDA_MS, oferta.tokenCaducaEn)
        if (caducaGuarda <= reloj()) return rechazo(RechazoColocacion.TOKEN_INVALIDO)
        val guarda = EntradasTabla.guarda(
            identidad, oferta.numeroCopia, oferta.claveDueno, oferta.epoca,
            oferta.franja, oferta.indice, oferta.hashParte, oferta.parte.size,
            oferta.token, reloj(), ttlMs = caducaGuarda - reloj(), powBits = powBits
        )
        if (EntradasTabla.parse(guarda, reloj(), powBits) == null) {
            return rechazo(RechazoColocacion.TOKEN_INVALIDO)
        }
        // Cuota i regla de una parte por franja, en ese orden para el motivo.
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
        // Aceptado: el manifiesto i el GUARDA entran en mi tabla, i el GUARDA
        // viaja de vuelta al dueño para k su tabla lo vea ya sin esperar gossip.
        tabla.agregar(oferta.manifiestoEntrada)
        tabla.agregar(guarda)
        // Token de reparacion, compromiso i manifiesto quedan guardados por
        // el nodo para retar i reparar luego sin el dueño en linea.
        try { alAceptarParte(oferta) } catch (_: Exception) { }
        return OfertasCopias.respuesta(true, null, oferta, guarda)
    }

    /**
     * Sondea el buzon semanal propio en los reles dados: reclama la etiqueta
     * (semana actual i anterior, por el cambio de semana), recoge sobres,
     * los procesa, borra lo procesado i deposita cada respuesta en el buzon
     * temporal k dijo la oferta. Devuelve cuantos sobres se procesaron.
     */
    fun sondearBuzon(reles: List<String>): Int {
        var procesados = 0
        for (rele in reles) {
            val direccion = Address.parse("relay:$rele") ?: continue
            for (desfaseSemanas in listOf(0L, -BuzonCopias.SEMANA_MS)) {
                val etiqueta = BuzonCopias.etiqueta(numeroUsuario, reloj() + desfaseSemanas)
                val caducaClaim = reloj() + 8L * 24 * 3600 * 1000
                // 5D3: claim con clave efimera del buzon, no con la identidad.
                val claveClaim = identidad.relayClaimKey(etiqueta)
                if (!RelayClient.claim(direccion, etiqueta, claveClaim.signingPublicKey,
                        caducaClaim, { claveClaim.sign(it) })) {
                    continue
                }
                val pagina = RelayClient.fetch2(
                    direccion, etiqueta, 0, 4 * 1024 * 1024, reloj(), { claveClaim.sign(it) }
                ) ?: continue
                val seqs = ArrayList<Long>()
                for ((seq, sobre) in pagina.blobs) {
                    val plano = SobresCopias.abrir(claveCopias, sobre)
                    val oferta = plano?.let { OfertasCopias.parse(it) }
                    if (oferta != null) {
                        val respuesta = SobresCopias.sellar(oferta.claveRespuesta, decidir(oferta))
                        transporte.depositar(
                            oferta.releRespuesta, oferta.etiquetaRespuesta,
                            respuesta, BuzonCopias.TTL_SOBRE_SEGUNDOS
                        )
                        procesados++
                    } else if (plano != null) {
                        // No es oferta: peticion invisible de la 7D, o reto /
                        // oferta de reparacion de la 7E.
                        val entrega = atendedor.procesarPlano(plano)
                            ?: atendedorRetosYReparacion.procesarPlano(plano)
                            ?: atendedorGossip?.invoke(plano)
                        if (entrega != null) {
                            transporte.depositar(
                                entrega.rele, entrega.etiqueta,
                                entrega.sobre, BuzonCopias.TTL_SOBRE_SEGUNDOS
                            )
                            procesados++
                        }
                    }
                    seqs += seq
                }
                if (seqs.isNotEmpty()) {
                    RelayClient.delete2(direccion, etiqueta, seqs, reloj(), { claveClaim.sign(it) })
                }
            }
        }
        return procesados
    }
}

/** Formato de oferta i respuesta de colocacion, dentro del sobre cifrado. */
object OfertasCopias {
    class Oferta(
        val numeroCopia: ByteArray,
        val claveDueno: ByteArray,
        val epoca: Long,
        val franja: Int,
        val indice: Int,
        val hashParte: ByteArray,
        val token: ByteArray,
        val tokenCaducaEn: Long,
        val parte: ByteArray,
        val manifiesto: ByteArray,
        val manifiestoEntrada: ByteArray,
        val releRespuesta: String,
        val etiquetaRespuesta: ByteArray,
        val claveRespuesta: ByteArray,
        val caducaEn: Long,
        val tokenReparacion: ByteArray = ByteArray(0),
        val compromisoReto: ByteArray = ByteArray(0)
    )

    fun crear(
        claves: DistributedBackup.CopyKeys,
        creada: DistributedBackup.Created,
        franja: Int,
        indice: Int,
        token: ByteArray,
        manifiestoEntrada: ByteArray,
        releRespuesta: String,
        etiquetaRespuesta: ByteArray,
        claveRespuesta: ByteArray,
        caducaEn: Long,
        tokenReparacion: ByteArray = ByteArray(0),
        compromisoReto: ByteArray = ByteArray(0)
    ): ByteArray {
        val parte = creada.parts[franja * DistributedBackup.N + indice]
        val info = DistributedBackup.parsePart(parte)
            ?: throw CryptoFailure("Part does not verify.")
        val conReparacion = tokenReparacion.isNotEmpty() || compromisoReto.isNotEmpty()
        val campos = listOf(
            Wire.ascii(if (conReparacion) "NXB3P2" else "NXB3P1"),
            claves.copyNumber, claves.ownerPublicKey,
            Wire.longBytes(creada.epoch), Wire.intBytes(franja), Wire.intBytes(indice),
            info.partHash, token, parte, creada.manifest, manifiestoEntrada,
            Wire.utf8(releRespuesta), etiquetaRespuesta, claveRespuesta,
            Wire.longBytes(caducaEn)
        ) + if (conReparacion) listOf(tokenReparacion, compromisoReto) else emptyList()
        return Wire.concat(campos + claves.sign(Wire.concat(campos)))
    }

    /** Parse estricto con firma del dueño de la copia. Basura o falsificado: null. */
    fun parse(plano: ByteArray): Oferta? = try {
        val f = Wire.split(plano, maxFields = 18, maxFieldBytes = 256 * 1024)
        val version = if (f.isEmpty()) "" else Wire.string(f[0])
        val camposEsperados = when (version) {
            "NXB3P1" -> 16
            "NXB3P2" -> 18
            else -> -1
        }
        if (f.size != camposEsperados ||
            f[1].size != DistributedBackup.NUMBER_BYTES || f[2].size != 32 ||
            f[3].size != 8 || f[4].size != 4 || f[5].size != 4 || f[6].size != 64 ||
            f[12].size != 16 || f[13].size != 32 || f[14].size != 8 ||
            f.last().size != 64
        ) {
            null
        } else {
            val epoca = Wire.toLong(f[3])
            val franja = Wire.toInt(f[4])
            val indice = Wire.toInt(f[5])
            val tokenCaduca = caducidadToken(f[7])
            val tokenReparacion = if (version == "NXB3P2") f[15] else ByteArray(0)
            val compromiso = if (version == "NXB3P2") f[16] else ByteArray(0)
            // Si vienen token i compromiso tienen k ser de esta parte exacta:
            // un token de otra parte no se guarda ni se usa para reparar.
            val reparacionValida = version == "NXB3P1" || run {
                val tokenInfo = TokensReparacion.parse(tokenReparacion)
                val compromisoInfo = CompromisosReto.parse(compromiso)
                tokenInfo != null && compromisoInfo != null &&
                    tokenInfo.numeroCopia.contentEquals(f[1]) &&
                    tokenInfo.claveDueno.contentEquals(f[2]) &&
                    tokenInfo.epoca == epoca && tokenInfo.franja == franja &&
                    tokenInfo.indice == indice && tokenInfo.hashParte.contentEquals(f[6]) &&
                    compromisoInfo.numeroCopia.contentEquals(f[1]) &&
                    compromisoInfo.claveDueno.contentEquals(f[2]) &&
                    compromisoInfo.epoca == epoca && compromisoInfo.franja == franja &&
                    compromisoInfo.indice == indice &&
                    compromisoInfo.hashParte.contentEquals(f[6])
            }
            val valido = epoca >= 0 && franja in 0 until 64 &&
                indice in 0 until DistributedBackup.N && tokenCaduca != null &&
                reparacionValida &&
                SobresCopias.sha512("NEXUS/copy-number/v1", f[2])
                    .copyOf(DistributedBackup.NUMBER_BYTES).contentEquals(f[1]) &&
                IdentityVerifier.verify(f[2], Wire.concat(f.dropLast(1)), f.last())
            if (!valido) {
                null
            } else {
                Oferta(
                    f[1], f[2], epoca, franja, indice, f[6], f[7], tokenCaduca!!,
                    f[8], f[9], f[10], Wire.string(f[11]), f[12], f[13], Wire.toLong(f[14]),
                    tokenReparacion, compromiso
                )
            }
        }
    } catch (_: Exception) {
        null
    }

    fun respuesta(aceptada: Boolean, motivo: RechazoColocacion?, oferta: Oferta, guarda: ByteArray?): ByteArray =
        Wire.concat(
            Wire.ascii("NXB3R1"), byteArrayOf(if (aceptada) 1 else 0),
            Wire.ascii(motivo?.name ?: ""), oferta.numeroCopia,
            Wire.longBytes(oferta.epoca), Wire.intBytes(oferta.franja),
            Wire.intBytes(oferta.indice), guarda ?: ByteArray(0)
        )

    class Respuesta(
        val aceptada: Boolean,
        val motivo: RechazoColocacion?,
        val numeroCopia: ByteArray,
        val epoca: Long,
        val franja: Int,
        val indice: Int,
        val guarda: ByteArray?
    )

    fun parseRespuesta(plano: ByteArray): Respuesta? = try {
        val f = Wire.split(plano, maxFields = 8, maxFieldBytes = 64 * 1024)
        if (f.size != 8 || Wire.string(f[0]) != "NXB3R1" || f[1].size != 1 ||
            f[3].size != DistributedBackup.NUMBER_BYTES || f[4].size != 8 ||
            f[5].size != 4 || f[6].size != 4
        ) {
            null
        } else {
            Respuesta(
                f[1][0].toInt() == 1,
                RechazoColocacion.values().firstOrNull { it.name == Wire.string(f[2]) },
                f[3], Wire.toLong(f[4]), Wire.toInt(f[5]), Wire.toInt(f[6]),
                f[7].takeIf { it.isNotEmpty() }
            )
        }
    } catch (_: Exception) {
        null
    }

    private fun caducidadToken(token: ByteArray): Long? = try {
        val t = Wire.split(token, maxFields = 10, maxFieldBytes = 64)
        if (t.size == 10 && t[8].size == 8) Wire.toLong(t[8]) else null
    } catch (_: Exception) {
        null
    }
}

/** Estado honesto de colocacion de una copia, segun la tabla del dueño. */
enum class EstadoCopia { PENDIENTE, PARCIAL, COMPLETA }

class EstadoColocacion(
    val estado: EstadoCopia,
    val franjas: Int,
    val colocadas: Int,
    val objetivo: Int,
    val replicasMinimas: Int,
    val indicesMinimosPorFranja: Int
) {
    /** Solo se enseña la frase como copia creada si esto es true (regla de NXB2). */
    val creada: Boolean get() = estado != EstadoCopia.PENDIENTE
}

/**
 * El lado dueño: elige guardianes desde la tabla i les manda ofertas cifradas
 * a su buzon semanal. Una pasada coloca lo k pueda; si un guardian rechaza o
 * no contesta, la siguiente pasada (tras [recogerRespuestas]) prueba con el
 * siguiente de la lista. Nunca se da la copia por creada sin k indices por
 * franja, ni por completa sin las 3 replicas de cada parte.
 */
class ColocadorCopias(
    private val tabla: BackupTable,
    private val transporte: TransporteCopias,
    private val reloj: () -> Long = System::currentTimeMillis,
    private val powBits: Int = EntradasTabla.POW_BITS,
    private val numeroPropio: ByteArray? = null
) {
    private class RespuestaPendiente(
        val rele: String,
        val etiqueta: ByteArray,
        val identidadEfimera: LocalIdentity,
        val claveRespuesta: ClaveCopiasGuardian
    )

    private val pendientes = ArrayList<RespuestaPendiente>()
    private val random = SecureRandom()

    // Token de reparacion i compromiso por parte, creados una vez por pasada
    // i repartidos igual a las 3 replicas: el maximo de usos cuenta entre
    // todas, no tres veces.
    private val reparacionPorParte = HashMap<String, Pair<ByteArray, ByteArray>>()

    /** Etiquetas de respuesta pendientes, para reconocer sobres por Bluetooth. */
    fun etiquetasPendientes(): List<ByteArray> = pendientes.map { it.etiqueta.copyOf() }

    /** Acepta una respuesta k vino por malla en vez de por el buzon temporal. */
    fun aceptarRespuestaSobre(sobre: ByteArray): Boolean {
        for (pendiente in pendientes.toList()) {
            val plano = SobresCopias.abrir(pendiente.claveRespuesta, sobre) ?: continue
            val respuesta = OfertasCopias.parseRespuesta(plano) ?: continue
            pendientes.remove(pendiente)
            return respuesta.aceptada && respuesta.guarda != null &&
                tabla.agregar(respuesta.guarda)
        }
        return false
    }

    /**
     * Una pasada de colocacion. Publica el manifiesto en la tabla propia,
     * reparte ofertas por rondas de replica (primero un indice distinto por
     * franja, luego la segunda replica, luego la tercera) i devuelve el
     * estado honesto resultante segun la tabla.
     */
    fun colocar(claves: DistributedBackup.CopyKeys, creada: DistributedBackup.Created): EstadoColocacion {
        val manifiestoEntrada = EntradasTabla.manifiesto(claves, creada.manifest, reloj(), powBits = powBits)
        tabla.agregar(manifiestoEntrada)
        val info = DistributedBackup.parseManifest(creada.manifest)
            ?: throw CryptoFailure("Manifest does not verify.")
        // Guardianes ya asignados en esta pasada, por franja: nadie repite franja.
        val asignadosPorFranja = HashMap<Int, MutableSet<String>>()
        for (ronda in 0 until REPLICAS) {
            for (franja in 0 until info.stripeCount) {
                for (indice in 0 until DistributedBackup.N) {
                    if (tabla.replicasDe(creada.copyNumber, creada.epoch, franja, indice) > ronda) {
                        continue
                    }
                    val asignados = asignadosPorFranja.getOrPut(franja) { HashSet() }
                    // Los k ya guardan algo de esta franja segun la tabla tampoco valen.
                    for (otro in 0 until DistributedBackup.N) {
                        for (guardian in tabla.guardianesDe(creada.copyNumber, creada.epoch, franja, otro)) {
                            asignados += Wire.hex(guardian.numeroFirmante)
                        }
                    }
                    for (candidato in candidatos(claves, franja, indice)) {
                        val numeroHex = Wire.hex(candidato.numeroFirmante)
                        if (numeroHex in asignados) continue
                        if (numeroPropio != null && candidato.numeroFirmante.contentEquals(numeroPropio)) continue
                        val resultado = ofertar(claves, creada, manifiestoEntrada, candidato, franja, indice)
                        // Tanto si acepta como si el sobre quedo en su buzon, este
                        // guardian ya no recibe otra parte de esta franja en esta pasada.
                        asignados += numeroHex
                        if (resultado != ResultadoOferta.RECHAZADA) break
                    }
                }
            }
        }
        return estado(creada.copyNumber, creada.epoch, info.stripeCount)
    }

    /** Estado segun la tabla, sin mandar nada: para enseñar i para reintentos. */
    fun estado(numeroCopia: ByteArray, epoca: Long, franjas: Int): EstadoColocacion {
        var colocadas = 0
        var replicasMinimas = REPLICAS
        var indicesMinimos = DistributedBackup.N
        for (franja in 0 until franjas) {
            var indices = 0
            for (indice in 0 until DistributedBackup.N) {
                val replicas = tabla.replicasDe(numeroCopia, epoca, franja, indice)
                colocadas += minOf(replicas, REPLICAS)
                replicasMinimas = minOf(replicasMinimas, replicas)
                if (replicas >= 1) indices++
            }
            indicesMinimos = minOf(indicesMinimos, indices)
        }
        val objetivo = franjas * DistributedBackup.N * REPLICAS
        val estado = when {
            colocadas >= objetivo -> EstadoCopia.COMPLETA
            indicesMinimos >= DistributedBackup.K -> EstadoCopia.PARCIAL
            else -> EstadoCopia.PENDIENTE
        }
        return EstadoColocacion(estado, franjas, colocadas, objetivo, replicasMinimas, indicesMinimos)
    }

    /**
     * Recoge respuestas tardias de los buzones temporales en los reles de los
     * guardianes i mete los GUARDA aceptados en la tabla. Devuelve cuantas
     * aceptaciones nuevas entraron.
     */
    fun recogerRespuestas(): Int {
        var aceptadas = 0
        val quedan = ArrayList<RespuestaPendiente>()
        for (pendiente in pendientes) {
            val direccion = Address.parse("relay:${pendiente.rele}")
            if (direccion == null) { quedan += pendiente; continue }
            val claimOk = RelayClient.claim(
                direccion, pendiente.etiqueta, pendiente.identidadEfimera.signingPublicKey,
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
                val plano = SobresCopias.abrir(pendiente.claveRespuesta, sobre) ?: continue
                val respuesta = OfertasCopias.parseRespuesta(plano) ?: continue
                if (respuesta.aceptada && respuesta.guarda != null &&
                    tabla.agregar(respuesta.guarda)
                ) {
                    aceptadas++
                }
            }
            RelayClient.delete2(
                direccion, pendiente.etiqueta, pagina.blobs.map { it.first },
                reloj(), { pendiente.identidadEfimera.sign(it) }
            )
        }
        pendientes.clear()
        pendientes += quedan
        return aceptadas
    }

    /**
     * Candidatos para una parte: voluntarios con anuncio vigente, rele i cuota,
     * ordenados por antiguedad (veteranos primero, recien creados ultimos) i
     * dentro de cada grupo por rendezvous hashing de la parte, asi la carga se
     * reparte i el dueño no elige guardianes a dedo.
     */
    private fun candidatos(
        claves: DistributedBackup.CopyKeys,
        franja: Int,
        indice: Int
    ): List<EntradaTabla> {
        val ahora = reloj()
        return tabla.voluntarios()
            .filter { it.cuotaBytes >= DistributedBackup.PART_BYTES && it.claveX25519 != null }
            .sortedWith(
                compareBy<EntradaTabla> { grupoAntiguedad(it, ahora) }
                    .thenBy {
                        Wire.hex(
                            SobresCopias.sha512(
                                "NEXUS/backup-rendezvous/v1", claves.copyNumber,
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

    private enum class ResultadoOferta { ACEPTADA, DEPOSITADA, RECHAZADA }

    /** Manda una oferta i procesa la respuesta si el transporte la trae ya. */
    private fun ofertar(
        claves: DistributedBackup.CopyKeys,
        creada: DistributedBackup.Created,
        manifiestoEntrada: ByteArray,
        candidato: EntradaTabla,
        franja: Int,
        indice: Int
    ): ResultadoOferta {
        val parte = creada.parts[franja * DistributedBackup.N + indice]
        val info = DistributedBackup.parsePart(parte) ?: return ResultadoOferta.RECHAZADA
        // Token con margen: el GUARDA del guardian caduca como mucho a los 30
        // dias, i el token tiene k cubrirlo aunque tarde dias en recoger el sobre.
        val token = EntradasTabla.tokenColocacion(
            claves, candidato.numeroFirmante, creada.epoch, franja, indice, info.partHash,
            reloj() + EntradasTabla.TTL_GUARDA_MS + MARGEN_TOKEN_MS
        )
        val claveRespuesta = ClaveCopiasGuardian.generar()
        val etiquetaRespuesta = ByteArray(16).also(random::nextBytes)
        val releRespuesta = candidato.reles.firstOrNull() ?: "mesh"
        // Pendiente de la 7E cerrado: cada guardian recibe, dentro de la
        // oferta firmada, el token para reparar esta parte i el compromiso
        // para retar a las otras replicas. Sin esto la reparacion dependia
        // de k alguien le pasara esos datos por otro lado.
        val (tokenReparacion, compromiso) = reparacionPorParte.getOrPut("$franja|$indice") {
            TokensReparacion.crear(
                claves, creada.epoch, franja, indice, info.partHash,
                maxUsos = 8,
                caducaEn = reloj() + 90L * 24 * 3600 * 1000
            ) to CompromisosReto.crear(claves, parte)
        }
        val oferta = OfertasCopias.crear(
            claves, creada, franja, indice, token, manifiestoEntrada,
            releRespuesta, etiquetaRespuesta, claveRespuesta.publica,
            reloj() + BuzonCopias.TTL_SOBRE_SEGUNDOS * 1000L,
            tokenReparacion, compromiso
        )
        val sobre = SobresCopias.sellar(candidato.claveX25519!!, oferta)
        val etiqueta = BuzonCopias.etiqueta(candidato.numeroFirmante, reloj())
        val entrega = transporte.entregar(candidato, etiqueta, sobre)
        val respuestaSobre = entrega.respuesta
        if (respuestaSobre == null) {
            if (!entrega.depositado) return ResultadoOferta.RECHAZADA
            // Quedo en el buzon del guardian: la respuesta se recoge luego en
            // el buzon temporal, reclamado con una identidad efimera k no
            // enlaza con el dueño.
            val identidadEfimera = LocalIdentity.restore(
                ByteArray(LocalIdentity.ID_BYTES).also(random::nextBytes),
                ByteArray(32).also(random::nextBytes)
            )
            pendientes += RespuestaPendiente(releRespuesta, etiquetaRespuesta, identidadEfimera, claveRespuesta)
            // Sin respuesta todabia no cuenta como colocada: el estado lo dice
            // la tabla, no las intenciones. Pero tampoco se oferta la misma
            // replica a otro guardian en esta pasada, k luego aceptan los dos.
            return ResultadoOferta.DEPOSITADA
        }
        val plano = SobresCopias.abrir(claveRespuesta, respuestaSobre) ?: return ResultadoOferta.RECHAZADA
        val respuesta = OfertasCopias.parseRespuesta(plano) ?: return ResultadoOferta.RECHAZADA
        if (!respuesta.aceptada || respuesta.guarda == null) return ResultadoOferta.RECHAZADA
        return if (tabla.agregar(respuesta.guarda)) ResultadoOferta.ACEPTADA else ResultadoOferta.RECHAZADA
    }

    companion object {
        const val REPLICAS = 3
        private const val MARGEN_TOKEN_MS = 7L * 24 * 3600 * 1000
    }
}
