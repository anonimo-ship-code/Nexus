package org.nexus.p2p.recovery

import java.util.ArrayDeque
import java.util.LinkedHashMap

/**
 * Fase 7G de la copia distribuida: escala i endurecimiento, solo el nucleo.
 * Cuando la tabla completa se acerque a su tope, cada nodo guarda solo un
 * trozo de la tabla en vez de la tabla entera, i de paso se ponen limites a
 * quien inunda i se premia la antiguedad al elegir guardianes. Aqui no ay
 * red ni interfaz: son piezas puras i deterministas k la integracion
 * engancha donde toque, sin reloj interno i sin telemetria de ningun tipo.
 *
 * Piezas:
 * - [TroceadoTabla]: k trozo de la tabla le toca a cada nodo segun el
 *   prefijo de los numeros de copia.
 * - [SincronizacionParcial]: filtrar entradas remotas i quedarse solo con
 *   las relevantes, sin romper la convergencia en lo relevante.
 * - [LimitadorPorOrigen]: tope de operaciones por rele o IP en una ventana.
 * - [AntiguedadGuardian]: peso i tope de partes nuevas segun lo viejo k sea
 *   un numero de usuario visto en la tabla.
 * - [MetricasSalud]: foto local de como esta la red i mi copia, calculada
 *   con lo k ya ay en mi tabla. Nada sale del movil.
 *
 * Ojo con lo k esto no arregla, para no vender humo: la antiguedad es la
 * primera vez k YO vi anunciar a ese numero, no una verdad global, asi k un
 * Sybil paciente puede envejecer identidades i acabar pareciendo veterano.
 * Esto encarece el ataque de crear 36 identidades hoy i quedarse una copia,
 * no lo elimina. I el limitador es local: cada nodo limita lo k le llega a
 * el por cada rele o IP k ve, no ay ningun contador global de la red.
 */

/**
 * Troceado de la tabla por prefijo de numero de copia. Con bits=0 no ay
 * troceado i todo es relevante: es el comportamiento de la 7F, tabla
 * completa. Al crecer la tabla, cada nodo se queda con las copias cuyo
 * prefijo coincide con el prefijo de su propio numero de usuario, mas
 * siempre sus copias propias i las copias de las k guarda partes, k esas le
 * importan sea cual sea su prefijo. Determinista: mismos numeros i mismos
 * bits, mismo resultado en todos los nodos, sin sorteo ni reloj.
 *
 * Los ANUNCIO no se trocean (eso lo aplica [SincronizacionParcial]): un
 * anuncio no abla de ninguna copia, abla de un voluntario, i sin el anuncio
 * vigente de un guardian sus GUARDA no cuentan como replica ni se le puede
 * elegir para guardar nada. Los anuncios son pequeños, uno por voluntario i
 * caducan en 48 h; lo k pesa en la tabla son los GUARDA i manifiestos de
 * cada copia, i eso si se trocea. Si algun dia los anuncios solos ya no
 * caben, abra k pensar otra cosa, pero trocearlos por numero de usuario
 * dejaria a cada dueño viendo solo una fraccion de los voluntarios para
 * elegir guardianes, i eso rompe la colocacion tal como esta diseñada.
 */
object TroceadoTabla {
    /** Entradas k se quieren como mucho por trozo antes de trocear mas. */
    const val ENTRADAS_POR_TROZO = 16_384

    /** Tope de bits: 4096 trozos ya es mas k de sobra para esta red. */
    const val MAX_BITS = 12

    /**
     * Los primeros [bits] bits del numero, el primero es el mas significativo
     * del primer byte. Con bits=0 devuelve 0 para todo el mundo: un solo
     * trozo, k es la tabla completa.
     */
    fun prefijoDe(numero: ByteArray, bits: Int): Int {
        require(bits in 0..30) { "Invalid shard bits." }
        require(numero.isNotEmpty() && bits <= numero.size * 8) { "Number too short." }
        var prefijo = 0
        for (i in 0 until bits) {
            val bit = (numero[i / 8].toInt() shr (7 - i % 8)) and 1
            prefijo = (prefijo shl 1) or bit
        }
        return prefijo
    }

    /**
     * Cuantos bits de troceado tocan para una tabla de [totalEntradas]
     * entradas: 0 mientras la tabla quepa entera sin doler, i luego un bit
     * mas cada vez k el tamaño se dobla, asta [MAX_BITS]. Es monotono: si la
     * tabla crece, los bits nunca bajan por esta formula. Quien integre
     * deveria aplicar un poco de histeresis i no bajar los bits en cuanto la
     * tabla encoja un poco, por k bajarlos obliga a volver a pedir entradas
     * k se descartaron; no es incorrecto, la siguiente sincronizacion las
     * repone, pero es trafico a lo tonto si se va i se viene.
     */
    fun bitsPara(totalEntradas: Int): Int {
        require(totalEntradas >= 0) { "Invalid entry count." }
        var bits = 0
        var capacidad = ENTRADAS_POR_TROZO.toLong()
        while (capacidad < totalEntradas && bits < MAX_BITS) {
            capacidad *= 2
            bits++
        }
        return bits
    }

    /**
     * Si una copia le importa a este nodo: siempre si es de las suyas
     * ([numerosPropios]: su copia i las copias de las k guarda partes),
     * siempre con bits=0, i si no, solo si el prefijo de la copia coincide
     * con el prefijo de mi numero de usuario.
     */
    fun esRelevante(
        numeroCopia: ByteArray,
        miNumeroUsuario: ByteArray,
        numerosPropios: Collection<ByteArray>,
        bits: Int
    ): Boolean {
        require(bits in 0..30) { "Invalid shard bits." }
        if (bits == 0) return true
        if (numerosPropios.any { it.contentEquals(numeroCopia) }) return true
        return prefijoDe(numeroCopia, bits) == prefijoDe(miNumeroUsuario, bits)
    }
}

/**
 * Sincronizacion parcial: de las entradas k me ofrece otro nodo, me quedo
 * solo con las relevantes segun el troceado. Lo relevante converge igual k
 * en la 7F por k el filtro es determinista i la fusion de [BackupTable] es
 * por union: si dos nodos reciben el mismo conjunto de entradas relevantes,
 * se quedan con el mismo trozo, de igual el orden. Lo irrelevante se
 * descarta sin guardarlo, i si mañana pasa a ser relevante (por k acepto
 * guardar una parte de esa copia i entra en mis numeros propios, o por k
 * bajan los bits), la siguiente sincronizacion lo trae: descartar no es
 * borrar de la red, es solo no guardarlo yo.
 *
 * Convivencia con un nodo 7F sin trocear: las entradas son los mismos bytes
 * de siempre, no ay formato nuevo. El 7F tiene bits=0, asi k acepta todo lo
 * k yo le mande, i de mi solo puede aprender mi trozo, mis copias propias i
 * los anuncios, k es todo lo k yo guardo; su tabla completa la completa
 * sincronizando con otros nodos, como ya acia. Yo, al recibir de el, filtro
 * con mis bits i me quedo mi parte. En lo relevante para mi, los dos
 * convergemos a lo mismo; en lo demas el 7F guarda mas k yo, i no pasa na.
 * El unico desperdicio es k el resumen de Merkle de la 7B compara conjuntos
 * enteros, asi k un 7F puede volver a ofrecerme entradas irrelevantes k ya
 * descarte: se vuelven a filtrar i ya, cuesta trafico pero no correccion.
 * Si el otro anuncia sus bits, [entradasParaEnviar] evita mandarle lo k va
 * a descartar.
 *
 * Filtrar parsea i verifica cada entrada con [EntradasTabla.parse], asi k
 * lo invalido, caducado o falsificado se descarta aqui i no llega ni a la
 * fusion. Cuesta verificar dos veces (aqui i al fusionar), pero es la forma
 * segura de saber de k copia abla cada entrada sin fiarse de cabeceras sin
 * firmar. [ahora] i [powBits] tienen k ser los mismos k usa la tabla local,
 * si no el filtro i la tabla pueden discrepar sobre k esta caducado.
 */
object SincronizacionParcial {

    /** Si una entrada suelta es relevante para mi segun el troceado. */
    fun esEntradaRelevante(
        raw: ByteArray,
        miNumeroUsuario: ByteArray,
        numerosPropios: Collection<ByteArray>,
        bits: Int,
        ahora: Long,
        powBits: Int = EntradasTabla.POW_BITS
    ): Boolean {
        val entrada = EntradasTabla.parse(raw, ahora, powBits) ?: return false
        // Sin numero de copia es un ANUNCIO: no se trocea, ver TroceadoTabla.
        val numeroCopia = entrada.numeroCopia ?: return true
        return TroceadoTabla.esRelevante(numeroCopia, miNumeroUsuario, numerosPropios, bits)
    }

    /** Solo las entradas relevantes de la lista, en el mismo orden. */
    fun filtrarRelevantes(
        entradas: List<ByteArray>,
        miNumeroUsuario: ByteArray,
        numerosPropios: Collection<ByteArray>,
        bits: Int,
        ahora: Long,
        powBits: Int = EntradasTabla.POW_BITS
    ): List<ByteArray> = entradas.filter {
        esEntradaRelevante(it, miNumeroUsuario, numerosPropios, bits, ahora, powBits)
    }

    /**
     * Recibe entradas remotas en mi tabla quedandome solo lo relevante.
     * Devuelve cuantas entradas nuevas entraron, como la fusion de la 7B:
     * repetir la misma sincronizacion devuelve 0.
     */
    fun recibirEnTabla(
        tabla: BackupTable,
        entradasRemotas: List<ByteArray>,
        miNumeroUsuario: ByteArray,
        numerosPropios: Collection<ByteArray>,
        bits: Int,
        ahora: Long,
        powBits: Int = EntradasTabla.POW_BITS
    ): Int = tabla.fusionar(
        filtrarRelevantes(entradasRemotas, miNumeroUsuario, numerosPropios, bits, ahora, powBits)
    )

    /**
     * Lo k le mando a otro nodo segun su trozo: con sus bits a 0 (un 7F) va
     * todo lo k guardo; con bits, solo su trozo, sus copias propias i los
     * anuncios.
     */
    fun entradasParaEnviar(
        tabla: BackupTable,
        numeroUsuarioRemoto: ByteArray,
        numerosPropiosRemoto: Collection<ByteArray>,
        bits: Int,
        ahora: Long,
        powBits: Int = EntradasTabla.POW_BITS
    ): List<ByteArray> = filtrarRelevantes(
        tabla.entradasRaw(), numeroUsuarioRemoto, numerosPropiosRemoto, bits, ahora, powBits
    )
}

/**
 * Limitador por origen: como mucho [maxPorVentana] operaciones por clave
 * (un rele, una IP, lo k el llamante vea) en cada ventana deslizante de
 * [ventanaMs]. Ventana deslizante de verdad, con las marcas de tiempo de
 * cada uso: no ay el truco de gastar el doble a caballo entre dos ventanas
 * fijas. Determinista i sin reloj interno: el tiempo lo pasa quien llama.
 *
 * Memoria acotada por los dos lados: cada clave guarda como mucho
 * [maxPorVentana] marcas, i como mucho ay [maxClaves] claves. Al llegar una
 * clave nueva con el cupo lleno, primero se purgan las claves cuya ventana
 * ya paso entera, i si aun asi no cabe, se echa la clave menos usada
 * ultimamente. Echar una clave le resetea su contador, asi k un atacante
 * k rote claves puede lavarse el limite, pero a cambio no puede dejar sin
 * servicio a los origenes legitimos llenando el limitador de claves basura
 * para siempre: el daño queda acotado a competir por el cupo, i el limite
 * por clave sigue valiendo para quien no rota. La clave la elige el
 * llamante i tiene k ser estable por origen; una clave vacia agrupa a todo
 * el k no se sepa de donde viene, k tambien es una forma valida de limitar.
 */
class LimitadorPorOrigen(
    private val maxPorVentana: Int,
    private val ventanaMs: Long,
    private val maxClaves: Int = MAX_CLAVES
) {
    init {
        require(maxPorVentana in 1..100_000) { "Invalid rate limit." }
        require(ventanaMs > 0) { "Invalid rate window." }
        require(maxClaves >= 1) { "Invalid key cap." }
    }

    // Orden de acceso: la primera clave es la menos usada ultimamente.
    private val usos = LinkedHashMap<String, ArrayDeque<Long>>(16, 0.75f, true)

    /** Claves guardadas ahora mismo. Nunca pasa de maxClaves. */
    val clavesGuardadas: Int get() = synchronized(this) { usos.size }

    /**
     * Si a esta clave le queda cupo en la ventana k acaba en [ahora], gasta
     * un uso i devuelve true. Si ya gasto el maximo, false i no gasta na.
     */
    @Synchronized
    fun permitir(clave: String, ahora: Long): Boolean {
        var marcas = usos[clave]
        if (marcas == null) {
            hacerSitio(ahora)
            marcas = ArrayDeque()
            usos[clave] = marcas
        }
        limpiar(marcas, ahora)
        if (marcas.size >= maxPorVentana) return false
        marcas.addLast(ahora)
        return true
    }

    /** Usos k le quedan a la clave sin gastar ninguno. No crea la clave. */
    @Synchronized
    fun restantes(clave: String, ahora: Long): Int {
        val marcas = usos[clave] ?: return maxPorVentana
        limpiar(marcas, ahora)
        if (marcas.isEmpty()) {
            usos.remove(clave)
            return maxPorVentana
        }
        return maxPorVentana - marcas.size
    }

    // Fuera las marcas k ya salieron de la ventana. Una marca justo en el
    // borde (ahora - ventanaMs) ya no cuenta: la ventana es (ahora-ventana, ahora].
    private fun limpiar(marcas: ArrayDeque<Long>, ahora: Long) {
        val corte = ahora - ventanaMs
        while (true) {
            val primera = marcas.peekFirst() ?: return
            if (primera > corte) return
            marcas.pollFirst()
        }
    }

    private fun hacerSitio(ahora: Long) {
        if (usos.size < maxClaves) return
        // Primero las claves muertas, k no ay k echar a nadie vivo si sobran.
        val iterador = usos.entries.iterator()
        while (iterador.hasNext()) {
            val entrada = iterador.next()
            limpiar(entrada.value, ahora)
            if (entrada.value.isEmpty()) iterador.remove()
        }
        while (usos.size >= maxClaves) {
            usos.remove(usos.keys.first())
        }
    }

    companion object {
        /** Tope de claves por defecto: de sobra para reles i IPs de una sesion. */
        const val MAX_CLAVES = 4_096
    }
}

/**
 * Antiguedad de un guardian para la eleccion: cuanto mas tiempo lleve un
 * numero de usuario anunciandose en mi tabla, mas peso tiene i mas partes
 * nuevas se le pueden ofrecer de golpe. Una identidad recien creada puede
 * guardar, pero entra ultima i con el grifo casi cerrado, asi k crear hoy
 * un monton de identidades no sirve para quedarse una copia entera mañana.
 * Determinista i sin reloj interno: [primeraVezVisto] sale de
 * [BackupTable.primeraVezVisto] i [ahora] lo pasa quien llama. Si nunca se
 * vio al numero, quien llama pasa ahora como primera vez, como ya acen la
 * colocacion i la reparacion, i sale identidad nueva.
 *
 * Los dos valores crecen con los dias completos de antiguedad i tienen
 * tope: ser veterano ayuda, pero no da ventaja infinita ni convierte a
 * nadie en guardian de todo.
 */
object AntiguedadGuardian {
    const val DIA_MS = 24L * 3600 * 1000

    /** Peso maximo: a los 10 dias ya no se gana mas peso por esperar. */
    const val PESO_MAXIMO = 100

    /** Tope de partes nuevas de golpe, por veterano k se sea. */
    const val MAX_PARTES_NUEVAS = 12

    /**
     * Peso en la eleccion, de 0 a [PESO_MAXIMO]: 10 puntos por dia completo
     * de antiguedad. Menos de 24 h pesa 0, a los 7 dias pesa 70 (el grupo
     * veterano k ya usaban la colocacion i la reparacion) i a los 10 dias
     * llega al tope. Para ordenar candidatos: peso descendente i luego el
     * rendezvous hashing de siempre para repartir la carga.
     */
    fun peso(primeraVezVisto: Long, ahora: Long): Int {
        val dias = diasDeAntiguedad(primeraVezVisto, ahora)
        return if (dias >= PESO_MAXIMO / 10) PESO_MAXIMO else (dias * 10).toInt()
    }

    /**
     * Cuantas partes nuevas se le pueden ofrecer de golpe en una ronda de
     * colocacion o reparacion. No es el total k puede guardar, es el grifo
     * de entrada: identidad nueva (<24 h) solo 1, i una mas por dia asta el
     * tope. Asi un Sybil recien creado no se lleva muchas franjas de la
     * misma copia de una sentada, i un veterano no se satura de ofertas.
     */
    fun maxPartesNuevas(primeraVezVisto: Long, ahora: Long): Int {
        val dias = diasDeAntiguedad(primeraVezVisto, ahora)
        return if (dias >= MAX_PARTES_NUEVAS - 1) MAX_PARTES_NUEVAS else (1 + dias).toInt()
    }

    // Dias completos, nunca negativos: un reloj torcido k ponga la primera
    // vez en el futuro cuenta como identidad nueva, no como veterana.
    private fun diasDeAntiguedad(primeraVezVisto: Long, ahora: Long): Long {
        val edad = ahora - primeraVezVisto
        return if (edad <= 0) 0 else edad / DIA_MS
    }
}

/**
 * Foto de salud calculada en local: voluntarios i copias k conoce mi tabla,
 * como va mi copia, cuanto guardo yo de los demas i cuando sincronice por
 * ultima vez. Es para enseñarla en la interfaz i para k la reparacion sepa
 * si ay prisa, no para mandarla a ningun sitio: sin telemetria central, sin
 * servidor k junte datos de nadie. Con la tabla troceada, voluntarios i
 * copias conocidas son las de mi trozo mas los anuncios, k es lo k yo veo;
 * no es el censo de la red entera i no ay k presentarlo como si lo fuera.
 *
 * [replicasMiCopia] es el minimo de replicas vivas entre todas las partes
 * de la epoca vigente de mi copia, o sea la parte mas floja, k es la k
 * manda: una media bonita con una parte a 0 no sirve de na. [partesBajoMinimo]
 * cuenta cuantas partes de mi copia estan por debajo del minimo de 3. Sin
 * copia propia o sin datos de ella en la tabla, los dos van a 0.
 * [ultimaSincronizacion] es cuando sincronice por ultima vez, o 0 si nunca.
 */
data class SaludRed(
    val voluntarios: Int,
    val copiasConocidas: Int,
    val replicasMiCopia: Int,
    val partesBajoMinimo: Int,
    val partesGuardadas: Int,
    val bytesGuardados: Long,
    val ultimaSincronizacion: Long
)

/** Calculo local i puro de [SaludRed] con las consultas k ya tiene la tabla. */
object MetricasSalud {
    /** Replicas minimas por parte k pide el diseño. */
    const val MINIMO_REPLICAS = 3

    /**
     * Calcula la salud desde mi tabla. [partesGuardadas] i [bytesGuardados]
     * son lo k guardo yo para otros, k eso lo sabe el almacen de partes i no
     * la tabla, asi k lo pasa quien llama. La tabla consulta con su propio
     * reloj; [ahora] solo sirve para no enseñar una sincronizacion en el
     * futuro si el reloj se movio. No toca la tabla ni manda na fuera.
     */
    fun calcular(
        tabla: BackupTable,
        miNumeroCopia: ByteArray?,
        partesGuardadas: Int,
        bytesGuardados: Long,
        ultimaSincronizacion: Long,
        ahora: Long
    ): SaludRed {
        var replicas = 0
        var bajoMinimo = 0
        if (miNumeroCopia != null) {
            // Con el minimo a infinito, partesBajoMinimo devuelve todas las
            // partes de la epoca vigente con sus replicas: de ai salen el
            // minimo i cuantas estan por debajo de 3, en una sola pasada.
            val partes = tabla.partesBajoMinimo(miNumeroCopia, Int.MAX_VALUE)
            if (partes.isNotEmpty()) {
                replicas = partes.minOf { it.replicas }
                bajoMinimo = partes.count { it.replicas < MINIMO_REPLICAS }
            }
        }
        val sincronizacion = when {
            ultimaSincronizacion <= 0 -> 0L
            ultimaSincronizacion > ahora -> maxOf(0L, ahora)
            else -> ultimaSincronizacion
        }
        return SaludRed(
            voluntarios = tabla.voluntarios().size,
            copiasConocidas = tabla.copiasConocidas().size,
            replicasMiCopia = replicas,
            partesBajoMinimo = bajoMinimo,
            partesGuardadas = partesGuardadas.coerceAtLeast(0),
            bytesGuardados = bytesGuardados.coerceAtLeast(0),
            ultimaSincronizacion = sincronizacion
        )
    }
}
