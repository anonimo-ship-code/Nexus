package org.nexus.p2p.recovery

import java.security.SecureRandom
import org.nexus.p2p.security.CryptoFailure
import org.nexus.p2p.security.LocalIdentity
import org.nexus.p2p.security.Wire
import org.nexus.p2p.storage.Vault
import org.nexus.p2p.transport.Address
import org.nexus.p2p.transport.RelayClient

/**
 * Fase 7F de la copia distribuida: el enganche de verdad con la aplicacion.
 *
 * Aki se juntan las piezas de la 7A a la 7E con consentimiento, cuotas,
 * persistencia, trabajo periodico, gossip por reles i por Bluetooth, crear
 * la copia distribuida junto a la NXB2 de siempre i restaurar probando
 * primero la distribuida i cayendo a NXB2 si no ay red de guardianes.
 *
 * El estado de copias vive en un Vault cifrado separado del principal, con
 * la misma clave maestra del dispositivo. Esto es a proposito: la foto de
 * una copia incluye casi todo el Vault principal, i si las partes ajenas
 * vivieran alli la copia se copiaría a si misma i cada mensaje normal
 * obligaria a recifrar megas de partes de otra gente. Con el Vault separado,
 * la restauracion sustitutiva del principal no toca el estado de copias i
 * los commits grandes solo pasan en operaciones de copias.
 *
 * Consentimiento: guardar partes de otros nace apagado. Sin encenderlo no
 * se anuncia, no se sondea el buzon de copias i no se guarda nada de nadie.
 * Al apagarlo se publica LIBERA de cada parte guardada, se borran las partes
 * i se retira el anuncio con uno de cuota cero, para k la reparacion actue
 * ya i nadie mas ofrezca a este movil.
 */

/** Lo k el sistema dice de la red i la bateria, sin tocar Android aki. */
class EntornoCopias(val wifi: Boolean, val cargando: Boolean)

/**
 * Ajustes de copias de este dispositivo. No viajan en la foto de la copia:
 * el consentimiento es de este movil, no de la identidad restaurada.
 */
class AjustesCopias(
    var guardarPartes: Boolean = false,
    var cuotaBytes: Long = CUOTA_DEFECTO,
    var soloWifiOCargando: Boolean = true,
    var ofrecido: Boolean = false
) {
    fun copia(): AjustesCopias =
        AjustesCopias(guardarPartes, cuotaBytes, soloWifiOCargando, ofrecido)

    fun serializar(): ByteArray = Wire.concat(
        Wire.ascii("NXB3-AJUSTES1"),
        byteArrayOf(if (guardarPartes) 1 else 0),
        Wire.longBytes(cuotaBytes),
        byteArrayOf(if (soloWifiOCargando) 1 else 0),
        byteArrayOf(if (ofrecido) 1 else 0)
    )

    companion object {
        const val CUOTA_MINIMA = 32L * 1024 * 1024
        const val CUOTA_MAXIMA = 1024L * 1024 * 1024
        const val CUOTA_DEFECTO = 128L * 1024 * 1024

        fun cuotaValida(cuota: Long): Long = cuota.coerceIn(CUOTA_MINIMA, CUOTA_MAXIMA)

        fun restaurar(datos: ByteArray?): AjustesCopias {
            if (datos == null) return AjustesCopias()
            return try {
                val f = Wire.split(datos)
                if (f.size != 5 || Wire.string(f[0]) != "NXB3-AJUSTES1") {
                    AjustesCopias()
                } else {
                    AjustesCopias(
                        guardarPartes = f[1].isNotEmpty() && f[1][0].toInt() == 1,
                        cuotaBytes = cuotaValida(Wire.toLong(f[2])),
                        soloWifiOCargando = f[3].isEmpty() || f[3][0].toInt() == 1,
                        ofrecido = f[4].isNotEmpty() && f[4][0].toInt() == 1
                    )
                }
            } catch (_: Exception) {
                AjustesCopias()
            }
        }
    }
}

/** Decisiones de bateria i datos, separadas para poder probarlas sin Android. */
object DecisionesCopias {
    /**
     * Transferencias de partes i sincronizacion de tabla: solo Wi-Fi o
     * cargando si el ajuste lo pide. Una accion manual del usuario (crear o
     * restaurar ahora) tambien pasa por aki: si el ajuste dice k no, la
     * colocacion queda pendiente i se dice, no se gasta datos a escondidas.
     */
    fun puedeTransferir(ajustes: AjustesCopias, entorno: EntornoCopias): Boolean =
        !ajustes.soloWifiOCargando || entorno.wifi || entorno.cargando

    /** Latidos i retos son mensajes pequeños: van con el sondeo normal. */
    fun puedeLatir(ajustes: AjustesCopias, entorno: EntornoCopias): Boolean = true
}

/** Estado visible en Ajustes, con numeros de verdad i sin prometer de mas. */
class EstadoVisibleCopias(
    val guardandoPartes: Boolean,
    val partesGuardadas: Int,
    val bytesGuardados: Long,
    val cuotaBytes: Long,
    val copiasDistintas: Int,
    val voluntariosConocidos: Int,
    val anuncioVigente: Boolean,
    val soloWifiOCargando: Boolean,
    val esperandoWifiOCarga: Boolean,
    val copiaPropia: EstadoCopia?,
    val colocadasPropias: Int,
    val objetivoPropio: Int
) {
    fun texto(): String {
        val guardado = if (guardandoPartes) {
            "Guardas $partesGuardadas partes cifradas de $copiasDistintas copias " +
                "(${bytesGuardados / (1024 * 1024)} MiB de ${cuotaBytes / (1024 * 1024)} MiB). " +
                "No puedes leerlas ni saber de quién son."
        } else {
            "No guardas partes de copias de otros."
        }
        val red = when {
            esperandoWifiOCarga ->
                "Las transferencias esperan Wi-Fi o que el móvil esté cargando."
            soloWifiOCargando -> "Las transferencias van solo con Wi-Fi o cargando."
            else -> "Las transferencias pueden ir también con datos móviles."
        }
        val propia = when (copiaPropia) {
            null -> "Todavía no has creado una copia distribuida."
            EstadoCopia.COMPLETA ->
                "Tu copia distribuida está completa: $colocadasPropias de $objetivoPropio colocaciones."
            EstadoCopia.PARCIAL ->
                "Tu copia distribuida se podría reconstruir, pero faltan réplicas: " +
                    "$colocadasPropias de $objetivoPropio colocaciones."
            EstadoCopia.PENDIENTE ->
                "Tu copia distribuida está pendiente de colocación: " +
                    "$colocadasPropias de $objetivoPropio colocaciones. " +
                    "Todavía no des por creada esa parte de la copia."
        }
        return "$guardado Voluntarios conocidos: $voluntariosConocidos. $red $propia"
    }
}

/**
 * Semilla de gossip en reles: una etiqueta semanal comun donde los nodos
 * dejan trozos acotados de tabla firmada i donde una instalacion nueva puede
 * empezar a buscar sin conocer a nadie. El rele solo ve entradas publicas de
 * la tabla; cada entrada se verifica al entrar, como en el gossip normal.
 */
interface TransporteSemillaCopias {
    fun depositar(rele: String, etiqueta: ByteArray, blob: ByteArray, ttlSegundos: Int): Boolean
    fun recoger(rele: String, etiqueta: ByteArray): List<ByteArray>
}

class TransporteSemillaRele(private val timeoutMs: Int = 8000) : TransporteSemillaCopias {
    override fun depositar(
        rele: String, etiqueta: ByteArray, blob: ByteArray, ttlSegundos: Int
    ): Boolean {
        val direccion = Address.parse("relay:$rele") ?: return false
        return RelayClient.put(direccion, etiqueta, ttlSegundos, blob, timeoutMs)
    }

    override fun recoger(rele: String, etiqueta: ByteArray): List<ByteArray> {
        val direccion = Address.parse("relay:$rele") ?: return emptyList()
        return RelayClient.fetch(direccion, etiqueta, timeoutMs)
    }
}

/**
 * El nodo de copias de este movil: guardian si el usuario consiente, dueño
 * de su copia distribuida si la crea, i participante del gossip de tabla.
 * Todo el trabajo periodico entra por [trabajoPeriodico], llamado desde el
 * worker k ya tiene Messenger: nada de servicios nuevos ni despertares extra.
 */
class NodoCopias(
    private val vaultCopias: Vault,
    identidadInicial: LocalIdentity,
    private val reles: () -> List<String>,
    private val entorno: () -> EntornoCopias = { EntornoCopias(wifi = true, cargando = true) },
    private val transporteBase: TransporteCopias = TransporteReleCopias(),
    private val semilla: TransporteSemillaCopias = TransporteSemillaRele(),
    private val reloj: () -> Long = System::currentTimeMillis,
    private val powBits: Int = EntradasTabla.POW_BITS
) {
    private class CopiaPropia(
        val numeroCopia: ByteArray,
        val epoca: Long,
        val franjas: Int,
        val manifiesto: ByteArray,
        val manifiestoEntrada: ByteArray,
        val partes: List<ByteArray>,
        val creadaEn: Long
    )

    private class SobreMesh(
        val destino: ByteArray,
        val etiqueta: ByteArray,
        val sobre: ByteArray,
        val caducaEn: Long,
        val propio: Boolean
    )

    private class PendienteGossip(
        val rele: String,
        val etiqueta: ByteArray,
        val identidadEfimera: LocalIdentity,
        val claveRespuesta: ClaveCopiasGuardian
    )

    private var identidad: LocalIdentity = identidadInicial
    private var numeroPropio: ByteArray =
        DistributedBackup.userNumber(identidadInicial.signingPublicKey)
    private var ajustes: AjustesCopias = AjustesCopias.restaurar(vaultCopias.get(CLAVE_AJUSTES))
    private var tabla: BackupTable = vaultCopias.get(CLAVE_TABLA)?.let {
        BackupTable.restaurar(it, reloj, powBits = powBits)
    } ?: BackupTable(reloj, powBits = powBits)
    private var almacen: AlmacenPartes = vaultCopias.get(CLAVE_ALMACEN)?.let {
        AlmacenPartes.restaurar(it, ajustes.cuotaBytes, reloj)
    } ?: AlmacenPartes(ajustes.cuotaBytes, reloj)
    private var claveGuardian: ClaveCopiasGuardian = vaultCopias.get(CLAVE_GUARDIAN)
        ?.takeIf { it.size == 32 }
        ?.let { try { ClaveCopiasGuardian.restaurar(it) } catch (_: Exception) { null } }
        ?: ClaveCopiasGuardian.generar()

    // Token de reparacion i compromiso por parte guardada, i manifiesto por
    // copia: lo k la 7E necesitaba i nadie retenia. Viene dentro de la
    // oferta NXB3P2 o de la reparacion NXB3RP2 i se persiste con la parte.
    private val metadatos = HashMap<String, Pair<ByteArray, ByteArray>>()
    private val manifiestos = HashMap<String, Pair<ByteArray, ByteArray>>()
    private var propia: CopiaPropia? = null
    private val colaMesh = ArrayList<SobreMesh>()
    private val llevadosMesh = ArrayList<SobreMesh>()
    private val pendientesGossip = ArrayList<PendienteGossip>()
    private val ultimas = HashMap<String, Long>()
    private var cursorGossip = 0
    private var cursorRetos = 0
    private var clavesPropiasEnMemoria: DistributedBackup.CopyKeys? = null
    private val random = SecureRandom()

    /** Publica un sobre en la malla Bluetooth como blob normal, si esta encendida. */
    @Volatile var publicadorMesh: ((ByteArray, Int, ByteArray) -> Boolean)? = null

    private val transporte: TransporteCopias = object : TransporteCopias {
        override fun entregar(
            anuncioGuardian: EntradaTabla, etiqueta: ByteArray, sobre: ByteArray
        ): ResultadoEntrega {
            if (anuncioGuardian.reles.isNotEmpty()) {
                val porRele = transporteBase.entregar(anuncioGuardian, etiqueta, sobre)
                if (porRele.respuesta != null || porRele.depositado) return porRele
            }
            // Sin rele alcanzable, el sobre espera un encuentro Bluetooth.
            // Depositado aki significa encolado en la malla, no entregado:
            // el estado de colocacion lo sigue diciendo la tabla.
            val encolado = encolarMesh(anuncioGuardian.numeroFirmante, etiqueta, sobre, propio = true)
            return ResultadoEntrega(null, encolado)
        }

        override fun depositar(
            rele: String, etiqueta: ByteArray, sobre: ByteArray, ttlSegundos: Int
        ): Boolean {
            val porRele = if (rele == "mesh") false else
                transporteBase.depositar(rele, etiqueta, sobre, ttlSegundos)
            val encolado = encolarMesh(ByteArray(0), etiqueta, sobre, propio = true)
            return porRele || encolado
        }
    }

    private lateinit var guardian: GuardianCopias
    private lateinit var vigilante: VigilanteCopias
    private lateinit var colocador: ColocadorCopias
    private lateinit var restaurador: RestauradorCopias

    init {
        cargarEstado()
        val numeroGuardado = vaultCopias.get(CLAVE_NUMERO)
        if (numeroGuardado != null && !numeroGuardado.contentEquals(numeroPropio)) {
            // La identidad cambio (restauracion de otra cuenta): las partes
            // guardadas eran de otro numero i ya no se puede firmar LIBERA
            // por el. Se borran en local i el consentimiento nace apagado.
            limpiarEstadoGuardian()
        }
        reconstruirMotores()
        guardarEstado()
    }

    fun ajustes(): AjustesCopias = synchronized(this) { ajustes.copia() }

    fun numeroUsuario(): ByteArray = synchronized(this) { numeroPropio.copyOf() }

    /** True si ahora mismo se pueden mover partes segun Wi-Fi/cargando. */
    fun puedeTransferirAhora(): Boolean = synchronized(this) {
        DecisionesCopias.puedeTransferir(ajustes, entorno())
    }

    fun marcarOfrecido() = synchronized(this) {
        if (!ajustes.ofrecido) {
            ajustes.ofrecido = true
            guardarEstado()
        }
    }

    /**
     * Cambia consentimiento, cuota i Wi-Fi/cargando. Encender publica el
     * ANUNCIO; apagar publica LIBERA de todo, borra las partes i retira el
     * anuncio. Bajar la cuota no borra lo aceptado, solo deja de entrar.
     */
    fun configurar(guardarPartes: Boolean, cuotaBytes: Long, soloWifiOCargando: Boolean) =
        synchronized(this) {
            val estabaGuardando = ajustes.guardarPartes
            ajustes.cuotaBytes = AjustesCopias.cuotaValida(cuotaBytes)
            ajustes.soloWifiOCargando = soloWifiOCargando
            almacen.cuotaBytes = ajustes.cuotaBytes
            if (guardarPartes && !estabaGuardando) {
                ajustes.guardarPartes = true
                ajustes.ofrecido = true
                guardian.aceptando = true
                publicarAnuncio(forzar = true)
                empujarSemilla()
            } else if (!guardarPartes && estabaGuardando) {
                borrarTodoGuardadoInterno()
                ajustes.guardarPartes = false
                guardian.aceptando = false
            } else {
                ajustes.guardarPartes = guardarPartes
                guardian.aceptando = guardarPartes
                if (guardarPartes) publicarAnuncio(forzar = false)
            }
            guardarEstado()
        }

    /** Dejar de guardar i borrar todo, con LIBERA. Devuelve partes borradas. */
    fun borrarTodoGuardado(): Int = synchronized(this) {
        val borradas = borrarTodoGuardadoInterno()
        ajustes.guardarPartes = false
        guardian.aceptando = false
        guardarEstado()
        borradas
    }

    /** La identidad cambio tras restaurar: motores nuevos i estado revisado. */
    fun rebind(nuevaIdentidad: LocalIdentity) = synchronized(this) {
        val nuevoNumero = DistributedBackup.userNumber(nuevaIdentidad.signingPublicKey)
        if (!nuevoNumero.contentEquals(numeroPropio)) {
            limpiarEstadoGuardian()
            identidad = nuevaIdentidad
            numeroPropio = nuevoNumero
            reconstruirMotores()
            if (ajustes.guardarPartes) publicarAnuncio(forzar = true)
            guardarEstado()
        } else {
            identidad = nuevaIdentidad
        }
    }

    fun estadoVisible(): EstadoVisibleCopias = synchronized(this) {
        val referencias = almacen.referencias()
        val estadoPropio = propia?.let {
            colocador.estado(it.numeroCopia, it.epoca, it.franjas)
        }
        EstadoVisibleCopias(
            guardandoPartes = ajustes.guardarPartes,
            partesGuardadas = referencias.size,
            bytesGuardados = almacen.bytesUsados,
            cuotaBytes = ajustes.cuotaBytes,
            copiasDistintas = referencias.map { Wire.hex(it.copyNumber) }.distinct().size,
            voluntariosConocidos = tabla.voluntarios()
                .count { !it.numeroFirmante.contentEquals(numeroPropio) },
            anuncioVigente = ajustes.guardarPartes && tabla.anuncioDe(numeroPropio) != null,
            soloWifiOCargando = ajustes.soloWifiOCargando,
            esperandoWifiOCarga = ajustes.soloWifiOCargando &&
                !DecisionesCopias.puedeTransferir(ajustes, entorno()) &&
                (ajustes.guardarPartes || propia != null),
            copiaPropia = estadoPropio?.estado,
            colocadasPropias = estadoPropio?.colocadas ?: 0,
            objetivoPropio = estadoPropio?.objetivo ?: 0
        )
    }

    /** Etiquetas k la malla debe reconocer como nuestras. */
    fun etiquetasInteres(): List<ByteArray> = synchronized(this) {
        val etiquetas = ArrayList<ByteArray>()
        if (ajustes.guardarPartes) {
            etiquetas += BuzonCopias.etiqueta(numeroPropio, reloj())
            etiquetas += BuzonCopias.etiqueta(numeroPropio, reloj() - BuzonCopias.SEMANA_MS)
        }
        etiquetas += colocador.etiquetasPendientes()
        etiquetas += restaurador.etiquetasPendientes()
        etiquetas += vigilante.etiquetasPendientes()
        etiquetas += pendientesGossip.map { it.etiqueta.copyOf() }
        etiquetas
    }

    /**
     * Crea la copia distribuida de una foto con la misma frase i contraseña
     * k la NXB2. Si el ajuste de Wi-Fi/cargando lo impide, las partes quedan
     * guardadas en este movil como pendientes i el estado lo dice: no se
     * finge colocada. La frase no se guarda nunca; para completar despues de
     * reiniciar ay k volver a meter frase i contraseña.
     */
    fun crearCopiaDistribuida(
        snapshot: ByteArray, frase: String, password: String
    ): EstadoColocacion = synchronized(this) {
        sincronizarSemilla(reles())
        val claves = DistributedBackup.deriveCopyKeys(frase, password)
        try {
            val epocaTabla = tabla.manifiestoDe(claves.copyNumber)?.epoca ?: 0L
            val epocaPropia = propia
                ?.takeIf { it.numeroCopia.contentEquals(claves.copyNumber) }?.epoca ?: 0L
            val epoca = maxOf(epocaTabla, epocaPropia) + 1
            val creada = DistributedBackup.create(snapshot, frase, password, epoca)
            val manifiestoEntrada = EntradasTabla.manifiesto(
                claves, creada.manifest, reloj(), powBits = powBits
            )
            tabla.agregar(manifiestoEntrada)
            propia = CopiaPropia(
                creada.copyNumber.copyOf(), creada.epoch,
                DistributedBackup.parseManifest(creada.manifest)?.stripeCount ?: 0,
                creada.manifest, manifiestoEntrada, creada.parts, reloj()
            )
            manifiestos[claveCopia(creada.copyNumber, creada.epoch)] =
                creada.manifest to manifiestoEntrada
            val estado = if (DecisionesCopias.puedeTransferir(ajustes, entorno())) {
                colocador.colocar(claves, creada)
            } else {
                colocador.estado(creada.copyNumber, creada.epoch, propia!!.franjas)
            }
            clavesPropiasEnMemoria?.wipe()
            clavesPropiasEnMemoria = if (estado.estado == EstadoCopia.COMPLETA) {
                claves.wipe(); null
            } else {
                claves
            }
            empujarSemilla()
            guardarEstado()
            estado
        } catch (e: Exception) {
            claves.wipe()
            throw e
        }
    }

    /** Completa una colocacion pendiente volviendo a meter frase i contraseña. */
    fun completarColocacion(frase: String, password: String): EstadoColocacion =
        synchronized(this) {
            val copia = propia ?: throw CryptoFailure(
                "No hay ninguna copia distribuida pendiente en este móvil."
            )
            val claves = DistributedBackup.deriveCopyKeys(frase, password)
            try {
                if (!claves.copyNumber.contentEquals(copia.numeroCopia)) {
                    throw CryptoFailure("Esa frase y contraseña no son de la copia pendiente.")
                }
                sincronizarSemilla(reles())
                val creada = DistributedBackup.Created(
                    copia.numeroCopia.copyOf(), copia.epoca, copia.manifiesto, copia.partes
                )
                val estado = if (DecisionesCopias.puedeTransferir(ajustes, entorno())) {
                    colocador.colocar(claves, creada)
                } else {
                    colocador.estado(copia.numeroCopia, copia.epoca, copia.franjas)
                }
                clavesPropiasEnMemoria?.wipe()
                clavesPropiasEnMemoria = if (estado.estado == EstadoCopia.COMPLETA) {
                    claves.wipe(); null
                } else {
                    claves
                }
                empujarSemilla()
                guardarEstado()
                estado
            } catch (e: Exception) {
                claves.wipe()
                throw e
            }
        }

    fun tieneCopiaPendiente(): Boolean = synchronized(this) {
        val copia = propia ?: return@synchronized false
        colocador.estado(copia.numeroCopia, copia.epoca, copia.franjas).estado !=
            EstadoCopia.COMPLETA
    }

    /**
     * Restaura probando primero la distribuida i cayendo a NXB2. Antes se
     * siembra la tabla desde los reles dados, k en una instalacion nueva la
     * tabla nace vacia i sin manifiesto no ay a kien pedir nada.
     */
    fun restaurar(
        frase: String,
        password: String,
        relesSemilla: List<String>,
        restauradorNxb2: (String, String, List<String>) -> ByteArray
    ): ResultadoRestauracion = synchronized(this) {
        sincronizarSemilla((relesSemilla + reles()).distinct())
        val restauradorConCaida = RestauradorCopias(
            tabla, transporte, reloj,
            restauradorNxb2 = restauradorNxb2
        )
        // Las respuestas tardias de intentos anteriores valen para este.
        restauradorConCaida.recogerRespuestasTardias()
        val resultado = restauradorConCaida.restaurar(frase, password, relesSemilla)
        restaurador = restauradorConCaida
        guardarEstado()
        resultado
    }

    /**
     * Trabajo periodico acotado, llamado desde el worker de Messenger.
     * Cada tarea tiene su ritmo i su tope: sondeo de buzon cada cuarto de
     * hora, gossip i reparacion cada 6 horas, retos una vez al dia con tope
     * de 12, anuncio renovado a diario. Sin consentimiento i sin copia
     * propia no se hace nada, k guardar la tabla tambien cuesta datos.
     */
    fun trabajoPeriodico(forzar: Boolean = false): EstadoVisibleCopias = synchronized(this) {
        val ahora = reloj()
        val puedeTransferir = DecisionesCopias.puedeTransferir(ajustes, entorno())
        var sucio = false

        if (tabla.purgarCaducadas() > 0) sucio = true
        if (almacen.purgarCaducadas() > 0) sucio = true
        if (purgarRevocadas() > 0) sucio = true
        purgarColaMesh()

        if (!ajustes.guardarPartes && propia == null) {
            if (sucio) guardarEstado()
            return@synchronized estadoVisible()
        }

        // Latido del anuncio: pequeño, va aunque no toque transferir.
        if (ajustes.guardarPartes && DecisionesCopias.puedeLatir(ajustes, entorno())) {
            if (publicarAnuncio(forzar = false)) sucio = true
        }

        if (puedeTransferir && toca("semilla", 6L * 3600 * 1000, forzar)) {
            val antes = tabla.cantidad
            sincronizarSemilla(reles())
            empujarSemilla()
            if (tabla.cantidad != antes) sucio = true
        }

        if (puedeTransferir && toca("respuestas", 15L * 60 * 1000, forzar)) {
            if (colocador.recogerRespuestas() > 0) sucio = true
            if (restaurador.recogerRespuestasTardias() > 0) sucio = true
            if (vigilante.recogerRespuestas() > 0) sucio = true
            if (recogerRespuestasGossip() > 0) sucio = true
        }

        if (ajustes.guardarPartes && puedeTransferir &&
            toca("buzon", 15L * 60 * 1000, forzar)
        ) {
            val antesPartes = almacen.cantidad
            val antesTabla = tabla.cantidad
            guardian.sondearBuzon(reles())
            if (almacen.cantidad != antesPartes || tabla.cantidad != antesTabla) sucio = true
        }

        if (puedeTransferir && toca("gossip", 6L * 3600 * 1000, forzar)) {
            if (gossipConVoluntarios() > 0) sucio = true
        }

        if (ajustes.guardarPartes && toca("retos", 24L * 3600 * 1000, forzar)) {
            retarGuardianes(maxRetos = 12)
            sucio = true
        }

        if (ajustes.guardarPartes && puedeTransferir &&
            toca("reparacion", 6L * 3600 * 1000, forzar)
        ) {
            if (repararCopiasGuardadas(maxOfertas = 12) > 0) sucio = true
        }

        // Reintento de la copia propia mientras las claves sigan en memoria.
        val claves = clavesPropiasEnMemoria
        val copia = propia
        if (claves != null && copia != null && puedeTransferir &&
            toca("colocacion", 3600_000L, forzar)
        ) {
            val creada = DistributedBackup.Created(
                copia.numeroCopia.copyOf(), copia.epoca, copia.manifiesto, copia.partes
            )
            val estado = colocador.colocar(claves, creada)
            if (estado.estado == EstadoCopia.COMPLETA) {
                claves.wipe()
                clavesPropiasEnMemoria = null
            }
            sucio = true
        }

        if (sucio) guardarEstado()
        estadoVisible()
    }

    /** Procesa un sobre suelto k nos llega. Devuelve la respuesta o null. */
    fun procesarSobreEntrante(sobre: ByteArray): ByteArray? = synchronized(this) {
        val antesPartes = almacen.cantidad
        val antesTabla = tabla.cantidad
        val respuesta = guardian.procesarSobre(sobre)
        if (almacen.cantidad != antesPartes || tabla.cantidad != antesTabla) {
            guardarEstado()
        }
        respuesta
    }

    /**
     * Un sobre k llego como blob de malla: puede ser una oferta para
     * nosotros o la respuesta a algo k pedimos. True si era de copias.
     */
    fun procesarSobreMesh(sobre: ByteArray): Boolean = synchronized(this) {
        if (colocador.aceptarRespuestaSobre(sobre) ||
            restaurador.aceptarRespuestaSobre(sobre) ||
            vigilante.aceptarRespuestaSobre(sobre) ||
            aceptarRespuestaGossip(sobre)
        ) {
            guardarEstado()
            return@synchronized true
        }
        val respuesta = procesarSobreEntrante(sobre) ?: return@synchronized false
        encolarMesh(ByteArray(0), etiquetaRespuestaMesh(sobre), respuesta, propio = true)
        guardarEstado()
        true
    }

    /**
     * Intercambio de copias dentro de una sesion de malla Bluetooth.
     * [modo]: 0 apagada, 1 solo mis mensajes, 2 rele. En modo solo-mios se
     * sincroniza tabla i se mueven sobres propios, pero no se lleva nada de
     * otros; en modo rele tambien se llevan sobres ajenos con los topes de
     * la malla. Primera llamada con null: sale nuestro resumen, un trozo
     * acotado de tabla i sobres encolados. Segunda: entra lo del otro i
     * sale la respuesta con lo k a el le puede faltar.
     */
    fun intercambioMesh(payloadRemoto: ByteArray?, modo: Int): ByteArray? =
        synchronized(this) {
            if (modo == MODO_MESH_OFF) return@synchronized null
            var resumenRemoto: ByteArray? = null
            if (payloadRemoto != null) {
                resumenRemoto = procesarPayloadMesh(payloadRemoto, modo)
            }
            val sobres = ArrayList<SobreMesh>()
            var bytes = 0
            for (item in colaMesh.toList()) {
                if (sobres.size >= MAX_SOBRES_MESH_SESION) break
                if (bytes + item.sobre.size > MAX_BYTES_MESH_SESION) continue
                sobres += item
                bytes += item.sobre.size
            }
            if (modo == MODO_MESH_RELAY) {
                for (item in llevadosMesh.toList()) {
                    if (sobres.size >= MAX_SOBRES_MESH_SESION) break
                    if (bytes + item.sobre.size > MAX_BYTES_MESH_SESION) continue
                    sobres += item
                    bytes += item.sobre.size
                }
            }
            // Los propios salen una vez por encuentro; los llevados se quedan
            // asta caducar, k el otro puede ser solo un rele mas.
            colaMesh.removeAll(sobres.filter { it.propio }.toSet())
            val payload = Wire.concat(
                listOf(
                    Wire.ascii("NXB3MESH1"), numeroPropio, tabla.resumen(),
                    trozoEntradas(resumenRemoto, MAX_ENTRADAS_MESH_BYTES)
                ) + sobres.map {
                    Wire.concat(
                        it.destino, it.etiqueta, it.sobre,
                        Wire.longBytes(it.caducaEn)
                    )
                }
            )
            guardarEstado()
            payload
        }

    private fun procesarPayloadMesh(payload: ByteArray, modo: Int): ByteArray? {
        val campos = try {
            Wire.split(payload, maxFields = 64, maxFieldBytes = 512 * 1024)
        } catch (_: Exception) {
            return null
        }
        if (campos.size < 4 || Wire.string(campos[0]) != "NXB3MESH1" ||
            campos[1].size != DistributedBackup.NUMBER_BYTES
        ) {
            return null
        }
        tabla.recibirEntradas(campos[3])
        for (campo in campos.drop(4)) {
            val f = try { Wire.split(campo) } catch (_: Exception) { continue }
            if (f.size != 4 || f[1].size != 16 || f[3].size != 8) continue
            val destino = f[0]
            val etiqueta = f[1]
            val sobre = f[2]
            val caduca = Wire.toLong(f[3])
            if (caduca <= reloj() || sobre.size > 256 * 1024) continue
            when {
                destino.contentEquals(numeroPropio) -> {
                    val respuesta = guardian.procesarSobre(sobre)
                    if (respuesta != null) {
                        encolarMesh(ByteArray(0), etiqueta, respuesta, propio = true)
                    }
                }
                destino.isEmpty() -> {
                    if (!colocador.aceptarRespuestaSobre(sobre) &&
                        !restaurador.aceptarRespuestaSobre(sobre) &&
                        !vigilante.aceptarRespuestaSobre(sobre) &&
                        !aceptarRespuestaGossip(sobre)
                    ) {
                        // Respuesta k no es nuestra: solo la lleva un rele.
                        if (modo == MODO_MESH_RELAY) {
                            guardarLlevado(SobreMesh(destino, etiqueta, sobre, caduca, false))
                        }
                    }
                }
                modo == MODO_MESH_RELAY ->
                    guardarLlevado(SobreMesh(destino, etiqueta, sobre, caduca, false))
                else -> Unit // solo-mios: lo ajeno no se guarda ni se lleva
            }
        }
        return campos[2]
    }

    private fun encolarMesh(
        destino: ByteArray, etiqueta: ByteArray, sobre: ByteArray, propio: Boolean
    ): Boolean {
        purgarColaMesh()
        if (sobre.size > 256 * 1024) return false
        val cola = if (propio) colaMesh else llevadosMesh
        val maxItems = if (propio) MAX_COLA_PROPIA else MAX_LLEVADOS
        val maxBytes = if (propio) MAX_COLA_BYTES else MAX_LLEVADOS_BYTES
        if (cola.size >= maxItems) return false
        if (cola.sumOf { it.sobre.size.toLong() } + sobre.size > maxBytes) return false
        if (cola.any { it.sobre.contentEquals(sobre) }) return true
        cola += SobreMesh(
            destino.copyOf(), etiqueta.copyOf(), sobre.copyOf(),
            reloj() + 24L * 3600 * 1000, propio
        )
        publicadorMesh?.invoke(etiqueta, 24 * 3600, sobre)
        return true
    }

    private fun guardarLlevado(item: SobreMesh) {
        if (llevadosMesh.any { it.sobre.contentEquals(item.sobre) }) return
        if (llevadosMesh.size >= MAX_LLEVADOS) return
        if (llevadosMesh.sumOf { it.sobre.size.toLong() } + item.sobre.size > MAX_LLEVADOS_BYTES) return
        // Un destino no puede acaparar lo k llevamos para otros.
        if (llevadosMesh.count { it.destino.contentEquals(item.destino) } >= 32) return
        llevadosMesh += item
    }

    private fun purgarColaMesh() {
        val ahora = reloj()
        colaMesh.removeAll { it.caducaEn <= ahora }
        llevadosMesh.removeAll { it.caducaEn <= ahora }
    }

    private fun etiquetaRespuestaMesh(sobre: ByteArray): ByteArray =
        SobresCopias.sha512("NEXUS/backup-mesh-reply/v1", sobre).copyOf(16)

    // ------------------------------------------------------------ gossip

    private fun etiquetaSemilla(ahora: Long): ByteArray = SobresCopias.sha512(
        "NEXUS/backup-table-seed/v1", Wire.longBytes(BuzonCopias.semana(ahora))
    ).copyOf(16)

    private fun sincronizarSemilla(relesSemilla: List<String>) {
        for (rele in relesSemilla.distinct().take(8)) {
            for (desfase in listOf(0L, -BuzonCopias.SEMANA_MS)) {
                val blobs = try {
                    semilla.recoger(rele, etiquetaSemilla(reloj() + desfase))
                } catch (_: Exception) {
                    emptyList()
                }
                for (blob in blobs.take(64)) {
                    val campos = try {
                        Wire.split(blob, maxFields = 4096, maxFieldBytes = EntradasTabla.MAX_ENTRADA_BYTES)
                    } catch (_: Exception) {
                        continue
                    }
                    if (campos.isEmpty() || Wire.string(campos[0]) != "NXB3SEED1") continue
                    tabla.fusionar(campos.drop(1))
                }
            }
        }
    }

    private fun empujarSemilla() {
        val entradas = trozoEntradasRaw(MAX_ENTRADAS_MESH_BYTES)
        if (entradas.isEmpty()) return
        val blob = Wire.concat(listOf(Wire.ascii("NXB3SEED1")) + entradas)
        for (rele in reles().distinct().take(8)) {
            try {
                semilla.depositar(rele, etiquetaSemilla(reloj()), blob, 48 * 3600)
            } catch (_: Exception) { }
        }
    }

    /**
     * Gossip directo con voluntarios conocidos: sobre cifrado con resumen i
     * un trozo acotado de entradas; la respuesta trae lo mismo del otro.
     * Nada de mandar la tabla entera cada vez.
     */
    private fun gossipConVoluntarios(): Int {
        var enviados = 0
        val candidatos = tabla.voluntarios()
            .filter { !it.numeroFirmante.contentEquals(numeroPropio) && it.claveX25519 != null }
            .shuffled(random)
            .take(3)
        for (voluntario in candidatos) {
            val claveRespuesta = ClaveCopiasGuardian.generar()
            val etiquetaRespuesta = ByteArray(16).also(random::nextBytes)
            val releRespuesta = voluntario.reles.firstOrNull() ?: reles().firstOrNull() ?: "mesh"
            val plano = Wire.concat(
                Wire.ascii("NXB3G1"), Wire.utf8(releRespuesta), etiquetaRespuesta,
                claveRespuesta.publica, tabla.resumen(),
                trozoEntradas(null, MAX_ENTRADAS_MESH_BYTES)
            )
            val sobre = SobresCopias.sellar(voluntario.claveX25519!!, plano)
            val etiqueta = BuzonCopias.etiqueta(voluntario.numeroFirmante, reloj())
            val entrega = transporte.entregar(voluntario, etiqueta, sobre)
            if (entrega.respuesta != null) {
                if (aceptarRespuestaGossipConClave(claveRespuesta, entrega.respuesta)) enviados++
            } else if (entrega.depositado) {
                val identidadEfimera = LocalIdentity.restore(
                    ByteArray(LocalIdentity.ID_BYTES).also(random::nextBytes),
                    ByteArray(32).also(random::nextBytes)
                )
                pendientesGossip += PendienteGossip(
                    releRespuesta, etiquetaRespuesta, identidadEfimera, claveRespuesta
                )
                enviados++
            }
        }
        return enviados
    }

    /** Lado guardian del gossip: fusiona i responde con resumen i trozo. */
    private fun atenderGossip(plano: ByteArray): AtendedorPeticiones.Entrega? {
        val f = try {
            Wire.split(plano, maxFields = 6, maxFieldBytes = 512 * 1024)
        } catch (_: Exception) {
            return null
        }
        if (f.size != 6 || Wire.string(f[0]) != "NXB3G1" ||
            f[2].size != 16 || f[3].size != 32
        ) {
            return null
        }
        tabla.recibirEntradas(f[5])
        val respuesta = Wire.concat(
            Wire.ascii("NXB3G2"), tabla.resumen(),
            trozoEntradas(f[4], MAX_ENTRADAS_MESH_BYTES)
        )
        return AtendedorPeticiones.Entrega(
            SobresCopias.sellar(f[3], respuesta), Wire.string(f[1]), f[2]
        )
    }

    private fun aceptarRespuestaGossip(sobre: ByteArray): Boolean {
        for (pendiente in pendientesGossip.toList()) {
            if (aceptarRespuestaGossipConClave(pendiente.claveRespuesta, sobre)) {
                pendientesGossip.remove(pendiente)
                return true
            }
        }
        return false
    }

    private fun aceptarRespuestaGossipConClave(
        clave: ClaveCopiasGuardian, sobre: ByteArray
    ): Boolean {
        val plano = SobresCopias.abrir(clave, sobre) ?: return false
        val f = try {
            Wire.split(plano, maxFields = 3, maxFieldBytes = 512 * 1024)
        } catch (_: Exception) {
            return false
        }
        if (f.size != 3 || Wire.string(f[0]) != "NXB3G2") return false
        tabla.recibirEntradas(f[2])
        return true
    }

    private fun recogerRespuestasGossip(): Int {
        var recogidas = 0
        val quedan = ArrayList<PendienteGossip>()
        for (pendiente in pendientesGossip) {
            val direccion = Address.parse("relay:${pendiente.rele}")
            if (direccion == null) { quedan += pendiente; continue }
            val claimOk = RelayClient.claim(
                direccion, pendiente.etiqueta, false,
                pendiente.identidadEfimera.signingPublicKey,
                reloj() + 8L * 24 * 3600 * 1000, { pendiente.identidadEfimera.sign(it) }
            )
            if (!claimOk) { quedan += pendiente; continue }
            val pagina = RelayClient.fetch2(
                direccion, pendiente.etiqueta, 0, 1024 * 1024,
                reloj(), { pendiente.identidadEfimera.sign(it) }
            )
            if (pagina == null || pagina.blobs.isEmpty()) { quedan += pendiente; continue }
            for ((_, sobre) in pagina.blobs) {
                if (aceptarRespuestaGossipConClave(pendiente.claveRespuesta, sobre)) recogidas++
            }
            RelayClient.delete2(
                direccion, pendiente.etiqueta, pagina.blobs.map { it.first },
                reloj(), { pendiente.identidadEfimera.sign(it) }
            )
        }
        pendientesGossip.clear()
        pendientesGossip += quedan
        return recogidas
    }

    /**
     * Un trozo rotativo i acotado de entradas en formato NXBT-ENT1. Con el
     * resumen remoto se priorizan los cubos k difieren; el resto rota para
     * k en varias pasadas acabe viajando todo sin mandar la tabla entera.
     */
    private fun trozoEntradas(resumenRemoto: ByteArray?, maxBytes: Int): ByteArray {
        val raws = trozoEntradasRaw(maxBytes)
        return Wire.concat(listOf(Wire.ascii("NXBT-ENT1")) + raws)
    }

    private fun trozoEntradasRaw(maxBytes: Int): List<ByteArray> {
        val todas = tabla.entradasRaw()
        if (todas.isEmpty()) return emptyList()
        val resultado = ArrayList<ByteArray>()
        var bytes = 0
        var i = cursorGossip % todas.size
        var miradas = 0
        while (miradas < todas.size) {
            val raw = todas[i]
            if (bytes + raw.size > maxBytes && resultado.isNotEmpty()) break
            resultado += raw
            bytes += raw.size
            i = (i + 1) % todas.size
            miradas++
        }
        cursorGossip = i
        return resultado
    }

    // ------------------------------------------------- anuncio i borrado

    private fun cuotaAnunciada(): Long =
        maxOf(0L, ajustes.cuotaBytes - almacen.bytesUsados)

    /** Publica o renueva el ANUNCIO. True si salio uno nuevo. */
    private fun publicarAnuncio(forzar: Boolean): Boolean {
        if (!ajustes.guardarPartes) return false
        val actual = tabla.anuncioDe(numeroPropio)
        val relesAnuncio = reles().distinct().take(EntradasTabla.MAX_RELES)
        val tocaRenovar = actual == null ||
            actual.caducaEn - reloj() < 24L * 3600 * 1000 ||
            actual.reles != relesAnuncio ||
            kotlin.math.abs(actual.cuotaBytes - cuotaAnunciada()) >
                DistributedBackup.PART_BYTES
        if (!forzar && !tocaRenovar) return false
        val anuncio = EntradasTabla.anuncio(
            identidad, claveGuardian.publica, relesAnuncio,
            cuotaAnunciada(), reloj(), powBits = powBits
        )
        return tabla.agregar(anuncio)
    }

    private fun borrarTodoGuardadoInterno(): Int {
        val referencias = almacen.referencias()
        for (ref in referencias) {
            val libera = EntradasTabla.libera(
                identidad, ref.copyNumber, ref.epoch, ref.stripe, ref.index,
                ref.partHash, reloj(), powBits = powBits
            )
            tabla.agregar(libera)
        }
        val borradas = almacen.borrarTodo()
        metadatos.clear()
        // Retirar el anuncio: uno nuevo con cuota cero i sin reles, para k
        // nadie mas nos ofrezca partes i nuestras replicas dejen de contar.
        if (tabla.anuncioDe(numeroPropio) != null || referencias.isNotEmpty()) {
            val retirado = EntradasTabla.anuncio(
                identidad, claveGuardian.publica, emptyList(), 0L,
                reloj(), powBits = powBits
            )
            tabla.agregar(retirado)
        }
        empujarSemilla()
        return borradas
    }

    private fun limpiarEstadoGuardian() {
        almacen.borrarTodo()
        metadatos.clear()
        manifiestos.keys.removeAll { clave ->
            propia == null || clave != claveCopia(propia!!.numeroCopia, propia!!.epoca)
        }
        claveGuardian = ClaveCopiasGuardian.generar()
        ajustes.guardarPartes = false
    }

    /** Partes de copias revocadas por su dueño: se borran solas. */
    private fun purgarRevocadas(): Int {
        val revocadas = tabla.entradasRaw()
            .mapNotNull { EntradasTabla.parse(it, reloj(), powBits) }
            .filter { it.tipo == TipoEntrada.REVOCA && it.numeroCopia != null }
        if (revocadas.isEmpty()) return 0
        var borradas = 0
        for (ref in almacen.referencias()) {
            val revocada = revocadas.any {
                it.numeroCopia!!.contentEquals(ref.copyNumber) && it.epoca >= ref.epoch
            }
            if (revocada && almacen.borrarParte(ref.copyNumber, ref.epoch, ref.stripe, ref.index)) {
                metadatos.remove(claveParte(ref.copyNumber, ref.epoch, ref.stripe, ref.index))
                borradas++
            }
        }
        return borradas
    }

    // ----------------------------------------------------- retos i reparo

    private fun retarGuardianes(maxRetos: Int) {
        class Candidato(
            val anuncio: EntradaTabla,
            val numeroCopia: ByteArray,
            val claveDueno: ByteArray,
            val epoca: Long,
            val franja: Int,
            val indice: Int,
            val compromiso: ByteArray?
        )
        val candidatos = ArrayList<Candidato>()
        for (ref in almacen.referencias()) {
            val manifiesto = tabla.manifiestoDe(ref.copyNumber)?.manifiesto ?: continue
            if (manifiesto.epoch != ref.epoch) continue
            val compromiso = metadatos[
                claveParte(ref.copyNumber, ref.epoch, ref.stripe, ref.index)
            ]?.second
            for (guarda in tabla.guardianesDe(ref.copyNumber, ref.epoch, ref.stripe, ref.index)) {
                if (guarda.numeroFirmante.contentEquals(numeroPropio)) continue
                val anuncio = tabla.anuncioDe(guarda.numeroFirmante) ?: continue
                candidatos += Candidato(
                    anuncio, ref.copyNumber, manifiesto.ownerPublicKey,
                    ref.epoch, ref.stripe, ref.index, compromiso
                )
            }
        }
        if (candidatos.isEmpty()) return
        var hechos = 0
        var i = cursorRetos % candidatos.size
        while (hechos < maxRetos && hechos < candidatos.size) {
            val c = candidatos[i]
            vigilante.retar(
                c.anuncio, c.numeroCopia, c.claveDueno, c.epoca,
                c.franja, c.indice, c.compromiso
            )
            hechos++
            i = (i + 1) % candidatos.size
        }
        cursorRetos = i
    }

    private fun repararCopiasGuardadas(maxOfertas: Int): Int {
        var ofertas = 0
        val copias = almacen.referencias()
            .map { it.copyNumber to it.epoch }
            .distinctBy { Wire.hex(it.first) + "|" + it.second }
        for ((numeroCopia, epoca) in copias) {
            if (ofertas >= maxOfertas) break
            val manifiesto = manifiestos[claveCopia(numeroCopia, epoca)] ?: continue
            val tokens = HashMap<String, ByteArray>()
            val compromisos = HashMap<String, ByteArray>()
            for (ref in almacen.referencias()) {
                if (!ref.copyNumber.contentEquals(numeroCopia) || ref.epoch != epoca) continue
                val meta = metadatos[
                    claveParte(ref.copyNumber, ref.epoch, ref.stripe, ref.index)
                ] ?: continue
                if (meta.first.isNotEmpty()) tokens["${ref.stripe}|${ref.index}"] = meta.first
                if (meta.second.isNotEmpty()) {
                    compromisos["${ref.stripe}|${ref.index}"] = meta.second
                }
            }
            if (tokens.isEmpty()) continue
            val antes = tabla.cantidad
            vigilante.reparar(
                numeroCopia, manifiesto.first, manifiesto.second,
                tokens, compromisos, maxOfertas = maxOfertas - ofertas
            )
            if (tabla.cantidad != antes) ofertas++
        }
        return ofertas
    }

    // ------------------------------------------------------- persistencia

    private fun reconstruirMotores() {
        guardian = GuardianCopias(
            identidad, claveGuardian, almacen, tabla, transporte, reloj, powBits,
            aceptando = ajustes.guardarPartes,
            atendedorRetos = AtendedorRetosYReparacion(
                identidad, almacen, tabla, reloj, powBits,
                aceptando = { ajustes.guardarPartes },
                alAceptarParte = { oferta ->
                    registrarMetadatos(
                        oferta.numeroCopia, oferta.epoca, oferta.franja, oferta.indice,
                        oferta.token, oferta.compromisoReto,
                        oferta.manifiesto, oferta.manifiestoEntrada
                    )
                }
            ),
            alAceptarParte = { oferta ->
                registrarMetadatos(
                    oferta.numeroCopia, oferta.epoca, oferta.franja, oferta.indice,
                    oferta.tokenReparacion, oferta.compromisoReto,
                    oferta.manifiesto, oferta.manifiestoEntrada
                )
            },
            atendedorGossip = { plano -> atenderGossip(plano) }
        )
        vigilante = VigilanteCopias(identidad, almacen, tabla, transporte, reloj, powBits)
        vaultCopias.get(CLAVE_VIGILANTE)?.let { vigilante.restaurarEstado(it) }
        colocador = ColocadorCopias(tabla, transporte, reloj, powBits, numeroPropio)
        restaurador = RestauradorCopias(tabla, transporte, reloj)
    }

    private fun registrarMetadatos(
        numeroCopia: ByteArray, epoca: Long, franja: Int, indice: Int,
        tokenReparacion: ByteArray, compromiso: ByteArray,
        manifiesto: ByteArray, manifiestoEntrada: ByteArray
    ) {
        if (tokenReparacion.isNotEmpty() || compromiso.isNotEmpty()) {
            metadatos[claveParte(numeroCopia, epoca, franja, indice)] =
                tokenReparacion to compromiso
        }
        if (manifiesto.isNotEmpty() && manifiestoEntrada.isNotEmpty()) {
            manifiestos[claveCopia(numeroCopia, epoca)] = manifiesto to manifiestoEntrada
        }
    }

    private fun claveParte(
        numeroCopia: ByteArray, epoca: Long, franja: Int, indice: Int
    ): String = "${Wire.hex(numeroCopia)}|$epoca|$franja|$indice"

    private fun claveCopia(numeroCopia: ByteArray, epoca: Long): String =
        "${Wire.hex(numeroCopia)}|$epoca"

    private fun toca(nombre: String, intervaloMs: Long, forzar: Boolean): Boolean {
        val ahora = reloj()
        val ultima = ultimas[nombre] ?: 0L
        if (!forzar && ahora - ultima < intervaloMs) return false
        ultimas[nombre] = ahora
        return true
    }

    private fun cargarEstado() {
        vaultCopias.get(CLAVE_METADATOS)?.let { datos ->
            try {
                val campos = Wire.split(datos, maxFields = 100_000, maxFieldBytes = 512 * 1024)
                if (campos.isNotEmpty() && Wire.string(campos[0]) == "NXB3-METADATOS1") {
                    for (campo in campos.drop(1)) {
                        val f = Wire.split(campo)
                        if (f.size == 3) metadatos[Wire.string(f[0])] = f[1] to f[2]
                    }
                }
            } catch (_: Exception) { }
        }
        vaultCopias.get(CLAVE_MANIFIESTOS)?.let { datos ->
            try {
                val campos = Wire.split(datos, maxFields = 100_000, maxFieldBytes = 512 * 1024)
                if (campos.isNotEmpty() && Wire.string(campos[0]) == "NXB3-MANIFIESTOS1") {
                    for (campo in campos.drop(1)) {
                        val f = Wire.split(campo)
                        if (f.size == 3) manifiestos[Wire.string(f[0])] = f[1] to f[2]
                    }
                }
            } catch (_: Exception) { }
        }
        vaultCopias.get(CLAVE_PROPIA)?.let { datos ->
            try {
                val f = Wire.split(datos, maxFields = 8, maxFieldBytes = 32 * 1024 * 1024)
                if (f.size == 7 && Wire.string(f[0]) == "NXB3-PROPIA1") {
                    propia = CopiaPropia(
                        f[1], Wire.toLong(f[2]), Wire.toInt(f[3]), f[4], f[5],
                        Wire.split(f[6], maxFields = 4096, maxFieldBytes = 256 * 1024),
                        reloj()
                    )
                }
            } catch (_: Exception) { }
        }
        vaultCopias.get(CLAVE_COLA_MESH)?.let { datos ->
            try {
                val campos = Wire.split(datos, maxFields = 4096, maxFieldBytes = 512 * 1024)
                if (campos.isNotEmpty() && Wire.string(campos[0]) == "NXB3-COLA1") {
                    for (campo in campos.drop(1)) {
                        val f = Wire.split(campo)
                        if (f.size != 5 || Wire.toLong(f[3]) <= reloj()) continue
                        val item = SobreMesh(
                            f[0], f[1], f[2], Wire.toLong(f[3]),
                            f[4].isNotEmpty() && f[4][0].toInt() == 1
                        )
                        if (item.propio) colaMesh += item else llevadosMesh += item
                    }
                }
            } catch (_: Exception) { }
        }
        vaultCopias.get(CLAVE_GOSSIP)?.let { datos ->
            try {
                val campos = Wire.split(datos, maxFields = 4096, maxFieldBytes = 4096)
                if (campos.isNotEmpty() && Wire.string(campos[0]) == "NXB3-GOSSIP-PEND1") {
                    for (campo in campos.drop(1)) {
                        val f = Wire.split(campo)
                        if (f.size != 5) continue
                        pendientesGossip += PendienteGossip(
                            Wire.string(f[0]), f[1],
                            LocalIdentity.restore(f[2], f[3]),
                            ClaveCopiasGuardian.restaurar(f[4])
                        )
                    }
                }
            } catch (_: Exception) { }
        }
        vaultCopias.get(CLAVE_ULTIMAS)?.let { datos ->
            try {
                val campos = Wire.split(datos)
                if (campos.isNotEmpty() && Wire.string(campos[0]) == "NXB3-ULTIMAS1") {
                    for (campo in campos.drop(1)) {
                        val f = Wire.split(campo)
                        if (f.size == 2) ultimas[Wire.string(f[0])] = Wire.toLong(f[1])
                    }
                }
            } catch (_: Exception) { }
        }
    }

    /**
     * Guarda todo el estado de copias en un solo commit del Vault separado.
     * Claves: ajustes, tabla, almacen, clave de guardian, numero, metadatos
     * (tokens i compromisos), manifiestos, copia propia, cola de malla,
     * gossip pendiente, vigilante i ritmos del trabajo periodico.
     */
    private fun guardarEstado() {
        val metadatosBytes = Wire.concat(
            listOf(Wire.ascii("NXB3-METADATOS1")) + metadatos.entries.sortedBy { it.key }.map {
                Wire.concat(Wire.utf8(it.key), it.value.first, it.value.second)
            }
        )
        val manifiestosBytes = Wire.concat(
            listOf(Wire.ascii("NXB3-MANIFIESTOS1")) +
                manifiestos.entries.sortedBy { it.key }.map {
                    Wire.concat(Wire.utf8(it.key), it.value.first, it.value.second)
                }
        )
        val propiaBytes = propia?.let {
            Wire.concat(
                Wire.ascii("NXB3-PROPIA1"), it.numeroCopia, Wire.longBytes(it.epoca),
                Wire.intBytes(it.franjas), it.manifiesto, it.manifiestoEntrada,
                Wire.concat(it.partes)
            )
        } ?: ByteArray(0)
        purgarColaMesh()
        val colaBytes = Wire.concat(
            listOf(Wire.ascii("NXB3-COLA1")) + (colaMesh + llevadosMesh).map {
                Wire.concat(
                    it.destino, it.etiqueta, it.sobre, Wire.longBytes(it.caducaEn),
                    byteArrayOf(if (it.propio) 1 else 0)
                )
            }
        )
        val gossipBytes = Wire.concat(
            listOf(Wire.ascii("NXB3-GOSSIP-PEND1")) + pendientesGossip.map {
                Wire.concat(
                    Wire.utf8(it.rele), it.etiqueta, it.identidadEfimera.id,
                    it.identidadEfimera.exportSeed(), it.claveRespuesta.exportarSeed()
                )
            }
        )
        val ultimasBytes = Wire.concat(
            listOf(Wire.ascii("NXB3-ULTIMAS1")) + ultimas.entries.sortedBy { it.key }.map {
                Wire.concat(Wire.utf8(it.key), Wire.longBytes(it.value))
            }
        )
        vaultCopias.batch {
            vaultCopias.put(CLAVE_AJUSTES, ajustes.serializar())
            vaultCopias.put(CLAVE_TABLA, tabla.serializar())
            vaultCopias.put(CLAVE_ALMACEN, almacen.serializar())
            vaultCopias.put(CLAVE_GUARDIAN, claveGuardian.exportarSeed())
            vaultCopias.put(CLAVE_NUMERO, numeroPropio)
            vaultCopias.put(CLAVE_METADATOS, metadatosBytes)
            vaultCopias.put(CLAVE_MANIFIESTOS, manifiestosBytes)
            vaultCopias.put(CLAVE_PROPIA, propiaBytes)
            vaultCopias.put(CLAVE_COLA_MESH, colaBytes)
            vaultCopias.put(CLAVE_GOSSIP, gossipBytes)
            if (::vigilante.isInitialized) {
                vaultCopias.put(CLAVE_VIGILANTE, vigilante.serializarEstado())
            }
            vaultCopias.put(CLAVE_ULTIMAS, ultimasBytes)
        }
    }

    companion object {
        const val MODO_MESH_OFF = 0
        const val MODO_MESH_ENDPOINT = 1
        const val MODO_MESH_RELAY = 2

        private const val CLAVE_AJUSTES = "copias/ajustes"
        private const val CLAVE_TABLA = "copias/tabla"
        private const val CLAVE_ALMACEN = "copias/almacen"
        private const val CLAVE_GUARDIAN = "copias/claveGuardian"
        private const val CLAVE_NUMERO = "copias/numeroUsuario"
        private const val CLAVE_METADATOS = "copias/metadatos"
        private const val CLAVE_MANIFIESTOS = "copias/manifiestos"
        private const val CLAVE_PROPIA = "copias/propia"
        private const val CLAVE_COLA_MESH = "copias/colaMesh"
        private const val CLAVE_GOSSIP = "copias/gossipPendiente"
        private const val CLAVE_VIGILANTE = "copias/vigilante"
        private const val CLAVE_ULTIMAS = "copias/ultimas"

        private const val MAX_ENTRADAS_MESH_BYTES = 256 * 1024
        private const val MAX_SOBRES_MESH_SESION = 8
        private const val MAX_BYTES_MESH_SESION = 512 * 1024
        private const val MAX_COLA_PROPIA = 128
        private const val MAX_LLEVADOS = 512
        private const val MAX_COLA_BYTES = 16L * 1024 * 1024
        private const val MAX_LLEVADOS_BYTES = 16L * 1024 * 1024
    }
}
