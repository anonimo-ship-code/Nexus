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
 *
 * Fase 7G, escala i endurecimiento, sin cambiar el protocolo: limites por
 * rele (host:puerto) en sondeo, gossip i retos, antigüedad del dueño de la
 * copia al aceptar partes nuevas, i salud de la red calculada en local sin
 * telemetria. Un nodo 7F i uno 7G se entienden igual k antes: no ay campos
 * nuevos en los sobres ni en la tabla, i el rechazo por antigüedad reusa el
 * motivo SIN_CUOTA k el dueño 7F ya sabe leer.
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

/**
 * Topes 7G por rele, en clave actividad|host:puerto. La IP de verdad no se
 * mira: resolver el nombre costaria trafico i no daria nada, el origen
 * observable desde aki es el rele anunciado. Cada actividad tiene su cubo
 * para k una rafaga de gossip no deje sin sondeo al buzon ni al reves.
 *
 * Los topes dejan pasar el ritmo normal de la 7F con margen, i solo cortan
 * bucles o abusos: sondeo de buzon cada 15 minutos son 4 a la hora, tope 8;
 * semilla i gossip van cada 6 horas (3 voluntarios por pasada), tope 12 a
 * la hora por rele contando tambien crear, completar i restaurar a mano;
 * recoger respuestas de gossip va con el sondeo de 15 minutos, tope 24 a la
 * hora; retos ay como mucho 12 al dia en total, tope 12 al dia por rele.
 * Colocar i restaurar a peticion del usuario no se limitan aki, k eso es
 * accion suya i ya tiene sus propios topes en colocador i restaurador. La
 * recogida de respuestas tardias de colocador, restaurador i vigilante
 * tampoco lleva limite por rele todavia: el rele de cada buzon temporal
 * vive dentro de esas clases, fuera de este archivo, i su ritmo ya es el
 * sondeo de 15 minutos de la 7F.
 */
object LimitesCopias7G {
    const val HORA_MS = 3600_000L
    const val DIA_MS = 24L * 3600 * 1000
    const val SONDEO_MAX_HORA = 8
    const val GOSSIP_MAX_HORA = 12
    const val GOSSIP_RESPUESTAS_MAX_HORA = 24
    const val RETOS_MAX_DIA = 12

    /** Clave del limitador: actividad i rele host:puerto normalizado. */
    fun clave(actividad: String, rele: String): String =
        actividad + "|" + rele.trim().lowercase()
}

/**
 * Puerta de antigüedad al aceptar partes: de un dueño de copia recien visto
 * se aceptan pocas partes nuevas de golpe, i el grifo se abre con los dias
 * k lleva su manifiesto en nuestra tabla. No es un tope de lo k se puede
 * guardar en total de esa copia, es el ritmo de entrada: tantas partes
 * nuevas por ventana de un dia como diga la antigüedad. Asi crear
 * identidades a saco para llenar moviles ajenos o quedarse con una copia
 * sale mas caro, sin cerrar la puerta a quien acaba de llegar: su copia se
 * coloca entre mas guardianes, o en este mismo guardian en dias siguientes.
 * Renovar una parte k ya guardamos siempre pasa, k eso no es parte nueva
 * ni ocupa sitio nuevo.
 */
object PuertaAntiguedad {
    /** Ventana del grifo de entrada: un dia. */
    const val VENTANA_MS = 24L * 3600 * 1000

    fun puedeAceptar(
        primeraVezVisto: Long?,
        ahora: Long,
        aceptadasRecientesDeEsaCopia: Int,
        yaGuardadaEstaParte: Boolean
    ): Boolean {
        if (yaGuardadaEstaParte) return true
        // Sin manifiesto en la tabla todavia, el dueño cuenta como recien
        // visto: es justo el caso k se quiere frenar.
        val maximo = AntiguedadGuardian.maxPartesNuevas(primeraVezVisto ?: ahora, ahora)
        return aceptadasRecientesDeEsaCopia < maximo
    }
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
    val objetivoPropio: Int,
    // Fase 7G: salud de la red calculada en este movil, sin telemetria.
    val salud: SaludRed = SaludRed(0, 0, 0, 0, 0, 0L, 0L)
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

    /**
     * Salud de la red en español normal, para Ajustes. Los voluntarios de
     * la salud son los anuncios vigentes en la tabla, contandonos a nosotros
     * si guardamos partes, por eso puede diferir en uno del numero de
     * [texto], k cuenta solo a los demas.
     */
    fun textoSalud(ahora: Long): String {
        val cuando = if (salud.ultimaSincronizacion <= 0L) {
            "todavía nunca"
        } else {
            haceCuanto(ahora - salud.ultimaSincronizacion)
        }
        return "Anuncios de voluntarios en la tabla: ${salud.voluntarios}. " +
            "Réplicas mínimas de tu copia: ${salud.replicasMiCopia}. " +
            "Partes de tu copia por debajo del mínimo de réplicas: " +
            "${salud.partesBajoMinimo}. " +
            "Partes que guardas: ${salud.partesGuardadas} (${tamano(salud.bytesGuardados)}). " +
            "Última sincronización: $cuando."
    }

    private fun tamano(bytes: Long): String = when {
        bytes < 1024 -> "$bytes B"
        bytes < 1024 * 1024 -> "${bytes / 1024} KiB"
        else -> "${bytes / (1024 * 1024)} MiB"
    }

    private fun haceCuanto(desdeMs: Long): String {
        val minutos = desdeMs / 60_000
        return when {
            desdeMs < 60_000 -> "ahora mismo"
            minutos < 60 -> if (minutos == 1L) "hace 1 minuto" else "hace $minutos minutos"
            minutos < 24 * 60 -> {
                val horas = minutos / 60
                if (horas == 1L) "hace 1 hora" else "hace $horas horas"
            }
            else -> {
                val dias = minutos / (24 * 60)
                if (dias == 1L) "hace 1 día" else "hace $dias días"
            }
        }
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

    // Fase 7G: limitadores por rele, uno por ritmo. Viven en memoria: al
    // reiniciar la app nacen vacios, k un reinicio no es una rafaga i
    // persistirlos solo daria un estado mas k migrar.
    private val limitadorSondeo = LimitadorPorOrigen(
        LimitesCopias7G.SONDEO_MAX_HORA, LimitesCopias7G.HORA_MS
    )
    private val limitadorGossip = LimitadorPorOrigen(
        LimitesCopias7G.GOSSIP_MAX_HORA, LimitesCopias7G.HORA_MS
    )
    private val limitadorGossipRespuestas = LimitadorPorOrigen(
        LimitesCopias7G.GOSSIP_RESPUESTAS_MAX_HORA, LimitesCopias7G.HORA_MS
    )
    private val limitadorRetos = LimitadorPorOrigen(
        LimitesCopias7G.RETOS_MAX_DIA, LimitesCopias7G.DIA_MS
    )

    // Ultima vez k se sincronizo la tabla con la semilla, con un voluntario
    // o por Bluetooth. Se persiste dentro de las ultimas de la 7F, ver
    // cargarEstado: los datos 7F cargan con 0, todavia nunca.
    private var ultimaSincronizacion = 0L

    // Cuando se acepto cada parte nueva, por numero de copia en hex, para
    // el grifo de antigüedad. Se persiste en su clave del Vault separado:
    // una 7F la ignora i una 7G sin ella empieza con el grifo abierto, k
    // es lo mismo k pasa al instalar de cero.
    private val aceptadasRecientes = HashMap<String, ArrayList<Long>>()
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
    // Fase 7G: los atendedores se quedan en el nodo, no solo dentro del
    // guardian, para poder sondear el buzon aki con limite por rele i con
    // la puerta de antigüedad antes de aceptar. Son las mismas instancias
    // k usa el guardian, asi las cuotas de nonces i retos se comparten.
    private lateinit var atendedorPeticiones: AtendedorPeticiones
    private lateinit var atendedorRetos: AtendedorRetosYReparacion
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
            objetivoPropio = estadoPropio?.objetivo ?: 0,
            salud = saludInterna()
        )
    }

    /**
     * Salud de la red segun nuestra tabla, calculada aki i ahora. No se
     * manda a ningun sitio: es para enseñarla en Ajustes i para k el usuario
     * vea si su copia tiene replicas de verdad.
     */
    fun salud(): SaludRed = synchronized(this) { saludInterna() }

    private fun saludInterna(): SaludRed = MetricasSalud.calcular(
        tabla,
        propia?.numeroCopia?.copyOf(),
        almacen.referencias().size,
        almacen.bytesUsados,
        ultimaSincronizacion,
        reloj()
    )

    private fun marcarSincronizacion() {
        ultimaSincronizacion = reloj()
    }

    /** Peso de antigüedad de un numero segun la tabla; recien visto, el minimo. */
    private fun pesoAntiguedad(numero: ByteArray): Int =
        AntiguedadGuardian.peso(tabla.primeraVezVisto(numero) ?: reloj(), reloj())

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
        val ultimaAlEmpezar = ultimaSincronizacion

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
            // Fase 7G: el sondeo se hace aki, no dentro del guardian, para
            // limitar por rele i pasar la puerta de antigüedad. El ritmo
            // es el mismo de la 7F, cada cuarto de hora.
            sondearBuzonPropio(reles())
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

        if (ultimaSincronizacion != ultimaAlEmpezar) sucio = true
        if (sucio) guardarEstado()
        estadoVisible()
    }

    /** Procesa un sobre suelto k nos llega. Devuelve la respuesta o null. */
    fun procesarSobreEntrante(sobre: ByteArray): ByteArray? = synchronized(this) {
        val antesPartes = almacen.cantidad
        val antesTabla = tabla.cantidad
        val antesUltima = ultimaSincronizacion
        val respuesta = atenderSobreEntrante(sobre)?.sobre
        if (almacen.cantidad != antesPartes || tabla.cantidad != antesTabla ||
            ultimaSincronizacion != antesUltima
        ) {
            guardarEstado()
        }
        respuesta
    }

    /** Respuesta a un sobre entrante i a donde ay k depositarla. */
    private class RespuestaEntrante(
        val sobre: ByteArray,
        val rele: String?,
        val etiqueta: ByteArray?
    )

    /**
     * Atiende un sobre dirigido a nosotros, venga del buzon de un rele o de
     * Bluetooth. Es el mismo reparto k hacia el guardian en la 7F (oferta,
     * peticion invisible, reto o reparacion, gossip), con la puerta de
     * antigüedad 7G antes de aceptar partes nuevas, tambien las k llegan
     * por reparacion. Sin consentimiento no se pone la puerta: responde el
     * camino de siempre con su DESACTIVADO, k es mas claro para el dueño.
     */
    private fun atenderSobreEntrante(sobre: ByteArray): RespuestaEntrante? {
        val plano = SobresCopias.abrir(claveGuardian, sobre) ?: return null
        val oferta = OfertasCopias.parse(plano)
        if (oferta != null) {
            if (ajustes.guardarPartes && !cabePorAntiguedad(
                    oferta.numeroCopia, oferta.claveDueno,
                    oferta.epoca, oferta.franja, oferta.indice
                )
            ) {
                // Motivo SIN_CUOTA de siempre, para k un dueño 7F lo lea
                // igual: prueba con otro guardian, o con este cuando el
                // manifiesto lleve mas dias en su tabla.
                val rechazo = OfertasCopias.respuesta(
                    false, RechazoColocacion.SIN_CUOTA, oferta, null
                )
                return RespuestaEntrante(
                    SobresCopias.sellar(oferta.claveRespuesta, rechazo),
                    oferta.releRespuesta, oferta.etiquetaRespuesta
                )
            }
            val yaEstaba = almacen.parte(
                oferta.numeroCopia, oferta.epoca, oferta.franja, oferta.indice
            ) != null
            val respuesta = guardian.procesarSobre(sobre) ?: return null
            if (!yaEstaba && almacen.parte(
                    oferta.numeroCopia, oferta.epoca, oferta.franja, oferta.indice
                ) != null
            ) {
                registrarAceptada(oferta.numeroCopia)
            }
            return RespuestaEntrante(respuesta, oferta.releRespuesta, oferta.etiquetaRespuesta)
        }
        val ofertaReparacion = OfertasReparacion.parse(plano)
        if (ofertaReparacion != null && ajustes.guardarPartes && !cabePorAntiguedad(
                ofertaReparacion.numeroCopia, ofertaReparacion.claveDueno,
                ofertaReparacion.epoca, ofertaReparacion.franja, ofertaReparacion.indice
            )
        ) {
            val rechazo = Wire.concat(
                Wire.ascii("NXB3RR1"), byteArrayOf(0),
                Wire.ascii(RechazoColocacion.SIN_CUOTA.name),
                ofertaReparacion.numeroCopia, Wire.longBytes(ofertaReparacion.epoca),
                Wire.intBytes(ofertaReparacion.franja),
                Wire.intBytes(ofertaReparacion.indice), ByteArray(0)
            )
            return RespuestaEntrante(
                SobresCopias.sellar(ofertaReparacion.claveRespuesta, rechazo),
                ofertaReparacion.releRespuesta, ofertaReparacion.etiquetaRespuesta
            )
        }
        val yaEstabaReparada = ofertaReparacion != null && almacen.parte(
            ofertaReparacion.numeroCopia, ofertaReparacion.epoca,
            ofertaReparacion.franja, ofertaReparacion.indice
        ) != null
        val entrega = atendedorPeticiones.procesarPlano(plano)
            ?: atendedorRetos.procesarPlano(plano)
            ?: atenderGossip(plano)
            ?: return null
        if (ofertaReparacion != null && !yaEstabaReparada && almacen.parte(
                ofertaReparacion.numeroCopia, ofertaReparacion.epoca,
                ofertaReparacion.franja, ofertaReparacion.indice
            ) != null
        ) {
            registrarAceptada(ofertaReparacion.numeroCopia)
        }
        return RespuestaEntrante(entrega.sobre, entrega.rele, entrega.etiqueta)
    }

    /**
     * Cabe una parte nueva de esta copia segun la antigüedad de su dueño.
     * El dueño en la tabla es el firmante del manifiesto, cuyo numero sale
     * de la clave de la copia: no es el numero de copia ni el numero de
     * usuario de su identidad, asi k esto no enlaza copia con persona. Si
     * el manifiesto aun no esta en nuestra tabla, cuenta como recien visto.
     * Limite asumido: la eleccion de guardianes del colocador i del
     * vigilante vive en BackupPlacement i BackupRepair, fuera de este
     * archivo, i sigue por rendezvous sin peso de antigüedad; aki la
     * antigüedad manda al aceptar, i de paso ordena gossip i retos.
     */
    private fun cabePorAntiguedad(
        numeroCopia: ByteArray, claveDueno: ByteArray,
        epoca: Long, franja: Int, indice: Int
    ): Boolean {
        val yaEsta = almacen.parte(numeroCopia, epoca, franja, indice) != null
        val primera = tabla.primeraVezVisto(DistributedBackup.userNumber(claveDueno))
        return PuertaAntiguedad.puedeAceptar(
            primera, reloj(), aceptadasEnVentana(numeroCopia), yaEsta
        )
    }

    /** Partes nuevas de esta copia aceptadas en la ventana del grifo. */
    private fun aceptadasEnVentana(numeroCopia: ByteArray): Int {
        val clave = Wire.hex(numeroCopia)
        val marcas = aceptadasRecientes[clave] ?: return 0
        val corte = reloj() - PuertaAntiguedad.VENTANA_MS
        marcas.removeAll { it <= corte }
        if (marcas.isEmpty()) aceptadasRecientes.remove(clave)
        return marcas.size
    }

    private fun registrarAceptada(numeroCopia: ByteArray) {
        val clave = Wire.hex(numeroCopia)
        aceptadasEnVentana(numeroCopia)
        aceptadasRecientes.getOrPut(clave) { ArrayList() } += reloj()
        // Tope de copias con grifo abierto a la vez, para k un aluvion de
        // copias distintas no infle el estado guardado sin limite.
        if (aceptadasRecientes.size > MAX_COPIAS_CON_GRIFO) {
            val masVieja = aceptadasRecientes.entries
                .minByOrNull { it.value.maxOrNull() ?: 0L }?.key
            if (masVieja != null && masVieja != clave) {
                aceptadasRecientes.remove(masVieja)
            }
        }
    }

    /**
     * Sondeo del buzon propio en los reles dados, con limite por rele. Es el
     * mismo sondeo k hacia el guardian en la 7F (reclamar etiqueta de esta
     * semana i la anterior, recoger, responder en el buzon temporal k diga
     * cada sobre i borrar lo procesado), echo aki para poder limitar i
     * poner la puerta de antigüedad. Si un rele llega a su tope, esta
     * pasada se salta ese rele i se prueba en la siguiente, sin perder los
     * sobres: siguen en el buzon asta k caduquen.
     */
    private fun sondearBuzonPropio(relesSondeo: List<String>): Int {
        var procesados = 0
        for (rele in relesSondeo.distinct()) {
            val direccion = Address.parse("relay:$rele") ?: continue
            if (!limitadorSondeo.permitir(
                    LimitesCopias7G.clave("sondeo", rele), reloj()
                )
            ) {
                continue
            }
            for (desfaseSemanas in listOf(0L, -BuzonCopias.SEMANA_MS)) {
                val etiqueta = BuzonCopias.etiqueta(numeroPropio, reloj() + desfaseSemanas)
                val caducaClaim = reloj() + 8L * 24 * 3600 * 1000
                // 5D3: claim con clave efimera del buzon, no con la identidad.
                val claveClaim = identidad.relayClaimKey(etiqueta)
                if (!RelayClient.claim(
                        direccion, etiqueta, claveClaim.signingPublicKey,
                        caducaClaim, { claveClaim.sign(it) }
                    )
                ) {
                    continue
                }
                val pagina = RelayClient.fetch2(
                    direccion, etiqueta, 0, 4 * 1024 * 1024, reloj(),
                    { claveClaim.sign(it) }
                ) ?: continue
                val seqs = ArrayList<Long>()
                for ((seq, sobre) in pagina.blobs) {
                    val respuesta = atenderSobreEntrante(sobre)
                    if (respuesta != null) {
                        transporte.depositar(
                            respuesta.rele ?: "mesh",
                            respuesta.etiqueta ?: etiquetaRespuestaMesh(sobre),
                            respuesta.sobre, BuzonCopias.TTL_SOBRE_SEGUNDOS
                        )
                        procesados++
                    }
                    seqs += seq
                }
                if (seqs.isNotEmpty()) {
                    RelayClient.delete2(
                        direccion, etiqueta, seqs, reloj(), { claveClaim.sign(it) }
                    )
                }
            }
        }
        return procesados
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
                if (resumenRemoto != null) marcarSincronizacion()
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
                    // Con la puerta de antigüedad, igual k por rele.
                    val respuesta = atenderSobreEntrante(sobre)?.sobre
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
        var contacto = false
        for (rele in relesSemilla.distinct().take(8)) {
            if (Address.parse("relay:$rele") == null) continue
            // Un permiso por rele i pasada, cubriendo las dos semanas. Si
            // el tope corta, se sigue con los demas reles i con la tabla k
            // ya ay: restaurar cae a NXB2 si la distribuida no llega.
            if (!limitadorGossip.permitir(
                    LimitesCopias7G.clave("semilla", rele), reloj()
                )
            ) {
                continue
            }
            for (desfase in listOf(0L, -BuzonCopias.SEMANA_MS)) {
                val blobs = try {
                    val recogidos = semilla.recoger(rele, etiquetaSemilla(reloj() + desfase))
                    contacto = true
                    recogidos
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
        if (contacto) marcarSincronizacion()
    }

    private fun empujarSemilla() {
        val entradas = trozoEntradasRaw(MAX_ENTRADAS_MESH_BYTES)
        if (entradas.isEmpty()) return
        val blob = Wire.concat(listOf(Wire.ascii("NXB3SEED1")) + entradas)
        for (rele in reles().distinct().take(8)) {
            if (!limitadorGossip.permitir(
                    LimitesCopias7G.clave("semilla-empujar", rele), reloj()
                )
            ) {
                continue
            }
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
        // Antigüedad primero: se hace gossip antes con quien lleva mas dias
        // anunciado, k su tabla suele estar mas al dia i su identidad a
        // costado mas tiempo de crear. Entre pesos iguales manda el azar,
        // para no hablar siempre con los mismos tres.
        val candidatos = tabla.voluntarios()
            .filter { !it.numeroFirmante.contentEquals(numeroPropio) && it.claveX25519 != null }
            .shuffled(random)
            .sortedByDescending { pesoAntiguedad(it.numeroFirmante) }
            .take(3)
        for (voluntario in candidatos) {
            // Limite por el rele donde tiene el buzon. Sin rele va por
            // Bluetooth cuando se crucen, i eso ya lo acota el ritmo de
            // 6 horas i la cercania fisica.
            val releDestino = voluntario.reles.firstOrNull()
            if (releDestino != null && !limitadorGossip.permitir(
                    LimitesCopias7G.clave("gossip", releDestino), reloj()
                )
            ) {
                continue
            }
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
        marcarSincronizacion()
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
        marcarSincronizacion()
        return true
    }

    private fun recogerRespuestasGossip(): Int {
        var recogidas = 0
        val quedan = ArrayList<PendienteGossip>()
        for (pendiente in pendientesGossip) {
            val direccion = Address.parse("relay:${pendiente.rele}")
            if (direccion == null) { quedan += pendiente; continue }
            if (!limitadorGossipRespuestas.permitir(
                    LimitesCopias7G.clave("gossip-respuestas", pendiente.rele), reloj()
                )
            ) {
                quedan += pendiente
                continue
            }
            val claimOk = RelayClient.claim(
                direccion, pendiente.etiqueta, pendiente.identidadEfimera.signingPublicKey,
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
     *
     * Fase 7G: el troceado por prefijo de numero de copia no se aplica a
     * filtrar este trozo todavia. La tabla no expone el numero de copia de
     * cada entrada sin reparsear i reverificar miles de entradas en cada
     * gossip, i filtrar por lo relevante para nosotros dejaria sin viajar
     * entradas k necesita el otro. Mientras la tabla quepa de sobra en su
     * tope, rotar todo es mas sano; la salud de Ajustes dira cuando la red
     * crezca lo bastante para trocear de verdad.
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
        aceptadasRecientes.clear()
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
        // Antigüedad al reves k en gossip: se reta antes al guardian mas
        // nuevo, k es del k menos sabemos si seguira mañana. El cursor
        // sigue rotando para k en dias sucesivos acaben retados todos.
        candidatos.sortBy { pesoAntiguedad(it.anuncio.numeroFirmante) }
        var hechos = 0
        var mirados = 0
        var i = cursorRetos % candidatos.size
        while (hechos < maxRetos && mirados < candidatos.size) {
            val c = candidatos[i]
            i = (i + 1) % candidatos.size
            mirados++
            // Limite por el rele del guardian: como mucho los 12 retos del
            // dia a un mismo rele, igual k el tope total de la 7F. Sin rele
            // el reto espera encuentro Bluetooth i no cuenta aki.
            val releDestino = c.anuncio.reles.firstOrNull()
            if (releDestino != null && !limitadorRetos.permitir(
                    LimitesCopias7G.clave("retos", releDestino), reloj()
                )
            ) {
                continue
            }
            vigilante.retar(
                c.anuncio, c.numeroCopia, c.claveDueno, c.epoca,
                c.franja, c.indice, c.compromiso
            )
            hechos++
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
        atendedorPeticiones = AtendedorPeticiones(almacen, tabla, reloj)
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
        )
        guardian = GuardianCopias(
            identidad, claveGuardian, almacen, tabla, transporte, reloj, powBits,
            aceptando = ajustes.guardarPartes,
            atendedorPeticiones = atendedorPeticiones,
            atendedorRetos = atendedorRetos,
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
        // Fase 7G: la ultima sincronizacion viaja como una entrada mas de
        // las ultimas, sin formato nuevo. Datos de la 7F no la traen i
        // cargan con 0, todavia nunca; datos de la 7G leidos por una 7F se
        // quedan en su mapa de ultimas sin usar i sin romper nada.
        ultimaSincronizacion = ultimas[CLAVE_ULTIMA_SINCRONIZACION] ?: 0L
        vaultCopias.get(CLAVE_ACEPTADAS)?.let { datos ->
            try {
                val campos = Wire.split(datos, maxFields = 8192, maxFieldBytes = 4096)
                if (campos.isNotEmpty() && Wire.string(campos[0]) == "NXB3-ACEPTADAS1") {
                    val corte = reloj() - PuertaAntiguedad.VENTANA_MS
                    for (campo in campos.drop(1)) {
                        val f = Wire.split(campo, maxFields = 128, maxFieldBytes = 128)
                        if (f.size < 2) continue
                        val marcas = f.drop(1)
                            .filter { it.size == 8 }
                            .map { Wire.toLong(it) }
                            .filter { it > corte }
                        if (marcas.isNotEmpty()) {
                            aceptadasRecientes[Wire.string(f[0])] = ArrayList(marcas)
                        }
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
     *
     * Fase 7G, almacen de partes por archivos: queda fuera a proposito.
     * Este nodo solo recibe el Vault separado ya abierto; el directorio i
     * la clave maestra los pone NexusApplication i el Vault lo pasa
     * Messenger, i ninguno de los dos se toca en esta fase. Sacar las
     * partes a archivos sueltos exigiria tocar esos dos, decidir cifrado
     * por archivo i migrar lo ya guardado sin perder partes si el movil se
     * apaga a mitad de la migracion. Con la cuota de asta 1 GiB el Vault
     * separado reescribe mucho en cada commit, eso es verdad, pero es un
     * problema de velocidad, no de correccion, i no compensa el riesgo de
     * perder partes ajenas en una migracion a medias. Cuando se haga, sera
     * con su fase propia i con migracion probada.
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
        val corteAceptadas = reloj() - PuertaAntiguedad.VENTANA_MS
        val aceptadasBytes = Wire.concat(
            listOf(Wire.ascii("NXB3-ACEPTADAS1")) +
                aceptadasRecientes.entries.sortedBy { it.key }.mapNotNull { entrada ->
                    val marcas = entrada.value.filter { it > corteAceptadas }
                    if (marcas.isEmpty()) {
                        null
                    } else {
                        Wire.concat(
                            listOf(Wire.utf8(entrada.key)) +
                                marcas.map { Wire.longBytes(it) }
                        )
                    }
                }
        )
        val ultimasGuardar = HashMap(ultimas)
        if (ultimaSincronizacion > 0L) {
            ultimasGuardar[CLAVE_ULTIMA_SINCRONIZACION] = ultimaSincronizacion
        } else {
            ultimasGuardar.remove(CLAVE_ULTIMA_SINCRONIZACION)
        }
        val ultimasBytes = Wire.concat(
            listOf(Wire.ascii("NXB3-ULTIMAS1")) +
                ultimasGuardar.entries.sortedBy { it.key }.map {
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
            vaultCopias.put(CLAVE_ACEPTADAS, aceptadasBytes)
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
        // Nombre dentro de las ultimas, no una clave del Vault.
        private const val CLAVE_ULTIMA_SINCRONIZACION = "sincronizacion"
        private const val CLAVE_ACEPTADAS = "copias/aceptadas"
        private const val MAX_COPIAS_CON_GRIFO = 4096

        private const val MAX_ENTRADAS_MESH_BYTES = 256 * 1024
        private const val MAX_SOBRES_MESH_SESION = 8
        private const val MAX_BYTES_MESH_SESION = 512 * 1024
        private const val MAX_COLA_PROPIA = 128
        private const val MAX_LLEVADOS = 512
        private const val MAX_COLA_BYTES = 16L * 1024 * 1024
        private const val MAX_LLEVADOS_BYTES = 16L * 1024 * 1024
    }
}
