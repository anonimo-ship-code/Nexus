package org.nexus.p2p.recovery

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import org.nexus.p2p.security.CryptoFailure
import org.nexus.p2p.security.LocalIdentity
import org.nexus.p2p.security.Wire

class BackupRestoreTest {
    private val pow = 8
    private val fast = 1 shl 10
    private val phrase = "ABCD-EFGH-JKMN-PQRS-TVWX-YZ23"
    private var ahora = 1_800_000_000_000L
    private val snapshot = ByteArray(5000) { (it * 7).toByte() }

    /** Transporte en memoria con guardianes caidos i guardianes k mandan basura. */
    private class TransporteMemoria : TransporteCopias {
        val guardianes = HashMap<String, GuardianCopias>()
        val caidos = HashSet<String>()
        val basura = HashSet<String>()
        var entregas = 0

        override fun entregar(
            anuncioGuardian: EntradaTabla,
            etiqueta: ByteArray,
            sobre: ByteArray
        ): ResultadoEntrega {
            entregas++
            val numero = Wire.hex(anuncioGuardian.numeroFirmante)
            if (numero in caidos) return ResultadoEntrega(null, false)
            val guardian = guardianes[numero] ?: return ResultadoEntrega(null, false)
            if (numero in basura) return ResultadoEntrega(ByteArray(200) { 0x5a }, true)
            return ResultadoEntrega(guardian.procesarSobre(sobre), true)
        }

        override fun depositar(
            rele: String,
            etiqueta: ByteArray,
            sobre: ByteArray,
            ttlSegundos: Int
        ): Boolean = false
    }

    private class Voluntario(
        val identidad: LocalIdentity,
        val clave: ClaveCopiasGuardian,
        val almacen: AlmacenPartes,
        val tabla: BackupTable,
        val guardian: GuardianCopias
    )

    private fun tabla() = BackupTable(reloj = { ahora }, powBits = pow)

    private fun voluntarios(
        cantidad: Int,
        transporte: TransporteMemoria,
        tablaDueno: BackupTable,
        maxPorCopiaDia: Int = AtendedorPeticiones.MAX_POR_COPIA_DIA
    ): List<Voluntario> {
        val lista = ArrayList<Voluntario>()
        repeat(cantidad) {
            val identidad = LocalIdentity.generate()
            val clave = ClaveCopiasGuardian.generar()
            val almacen = AlmacenPartes(reloj = { ahora })
            val tablaGuardian = tabla()
            val guardian = GuardianCopias(
                identidad, clave, almacen, tablaGuardian, transporte,
                reloj = { ahora }, powBits = pow, aceptando = true,
                atendedorPeticiones = AtendedorPeticiones(
                    almacen, tablaGuardian, reloj = { ahora },
                    maxPorCopiaDia = maxPorCopiaDia
                )
            )
            transporte.guardianes[Wire.hex(guardian.numeroUsuario)] = guardian
            tablaDueno.agregar(
                EntradasTabla.anuncio(
                    identidad, clave.publica, listOf("rele.ejemplo:7777"),
                    AlmacenPartes.CUOTA_DEFECTO, ahora, powBits = pow
                )
            )
            lista += Voluntario(identidad, clave, almacen, tablaGuardian, guardian)
        }
        return lista
    }

    private fun copiaCreada(): DistributedBackup.Created =
        DistributedBackup.create(snapshot, phrase, "clave", epoch = 1, scryptN = fast)

    /** Coloca la copia con la 7C i devuelve la tabla del dueño ya poblada. */
    private fun colocar(
        transporte: TransporteMemoria,
        cantidad: Int,
        maxPorCopiaDia: Int = AtendedorPeticiones.MAX_POR_COPIA_DIA
    ): Pair<List<Voluntario>, BackupTable> {
        val tablaDueno = tabla()
        val voluntarios = voluntarios(cantidad, transporte, tablaDueno, maxPorCopiaDia)
        val claves = DistributedBackup.deriveCopyKeys(phrase, "clave", fast)
        val estado = ColocadorCopias(tablaDueno, transporte, reloj = { ahora }, powBits = pow)
            .colocar(claves, copiaCreada())
        claves.wipe()
        assertTrue(estado.colocadas > 0)
        return voluntarios to tablaDueno
    }

    /** Tabla de un nodo nuevo: solo lo k le llega por gossip, sin estado del dueño. */
    private fun tablaNueva(tablaDueno: BackupTable): BackupTable {
        val nueva = tabla()
        nueva.fusionar(tablaDueno.entradasRaw())
        return nueva
    }

    @Test
    fun idaYVueltaCompletaEnNodoNuevoSoloConFraseYContrasena() {
        val transporte = TransporteMemoria()
        val (_, tablaDueno) = colocar(transporte, 36)
        // Nodo nuevo: tabla sincronizada por gossip i nada mas. Ni identidad
        // previa ni contactos: solo frase i contraseña.
        val restaurador = RestauradorCopias(
            tablaNueva(tablaDueno), transporte, reloj = { ahora }, scryptN = fast
        )
        val resultado = restaurador.restaurar(phrase, "clave")
        assertEquals(FuenteRestauracion.DISTRIBUIDA, resultado.fuente)
        assertArrayEquals(snapshot, resultado.snapshot)
        assertEquals(1, resultado.franjas)
        assertTrue(resultado.partesRecogidas >= DistributedBackup.K)
    }

    @Test
    fun secretosErroneosOFirmaAjenaNoObtienenPartes() {
        val transporte = TransporteMemoria()
        val (voluntarios, tablaDueno) = colocar(transporte, 36)
        val restaurador = RestauradorCopias(
            tablaNueva(tablaDueno), transporte, reloj = { ahora }, scryptN = fast
        )
        // Contraseña mal: otro numero de copia, no ay manifiesto, error honesto.
        try {
            restaurador.restaurar(phrase, "otra-clave")
            fail("deberia fallar con la contraseña mal")
        } catch (e: CryptoFailure) {
            assertTrue(e.message!!.contains("manifiesto"))
        }
        // Peticion firmada con claves de otra copia: el guardian calla.
        val guardian = voluntarios.first { it.almacen.cantidad > 0 }
        val referencia = guardian.almacen.referencias().first()
        val clavesAjenas = DistributedBackup.deriveCopyKeys(phrase, "otra-clave", fast)
        val claveRespuesta = ClaveCopiasGuardian.generar()
        val peticionAjena = PeticionesCopias.crear(
            clavesAjenas, referencia.epoch, referencia.stripe, referencia.index,
            "rele.ejemplo:7777", ByteArray(16), claveRespuesta.publica, ahora
        )
        // Aunque el extraño sepa numero, epoca, franja e indice de la tabla,
        // su firma no es la del dueño de esa copia.
        assertNull(
            guardian.guardian.procesarSobre(
                SobresCopias.sellar(guardian.clave.publica, peticionAjena)
            )
        )
        // I una peticion buena con la firma tocada tampoco vale.
        val claves = DistributedBackup.deriveCopyKeys(phrase, "clave", fast)
        val peticionBuena = PeticionesCopias.crear(
            claves, referencia.epoch, referencia.stripe, referencia.index,
            "rele.ejemplo:7777", ByteArray(16), claveRespuesta.publica, ahora
        )
        val tocada = peticionBuena.copyOf()
        tocada[tocada.size - 1] = (tocada[tocada.size - 1].toInt() xor 1).toByte()
        assertNull(
            guardian.guardian.procesarSobre(
                SobresCopias.sellar(guardian.clave.publica, tocada)
            )
        )
        claves.wipe()
        clavesAjenas.wipe()
    }

    @Test
    fun replayYCaducadaSeRechazan() {
        val transporte = TransporteMemoria()
        val (voluntarios, _) = colocar(transporte, 36)
        val guardian = voluntarios.first { it.almacen.cantidad > 0 }
        val referencia = guardian.almacen.referencias().first()
        val claves = DistributedBackup.deriveCopyKeys(phrase, "clave", fast)
        val claveRespuesta = ClaveCopiasGuardian.generar()

        fun sobrePeticion(emitidaEn: Long): ByteArray {
            val peticion = PeticionesCopias.crear(
                claves, referencia.epoch, referencia.stripe, referencia.index,
                "rele.ejemplo:7777", ByteArray(16), claveRespuesta.publica, emitidaEn
            )
            return SobresCopias.sellar(guardian.clave.publica, peticion)
        }

        val sobre = sobrePeticion(ahora)
        val primera = guardian.guardian.procesarSobre(sobre)
        assertNotNull(primera)
        // La respuesta abre i trae justo la parte guardada.
        val plano = SobresCopias.abrir(claveRespuesta, primera!!)
        assertNotNull(plano)
        val respuesta = PeticionesCopias.parseRespuesta(plano!!)
        assertNotNull(respuesta)
        assertArrayEquals(
            guardian.almacen.parte(
                referencia.copyNumber, referencia.epoch,
                referencia.stripe, referencia.index
            ),
            respuesta!!.parte
        )
        // El mismo sobre otra vez: replay, silencio.
        assertNull(guardian.guardian.procesarSobre(sobre))
        // Peticion caducada (emitida hace mas de una hora): silencio tambien.
        assertNull(guardian.guardian.procesarSobre(sobrePeticion(ahora - 2 * 3600_000L)))
        claves.wipe()
    }

    @Test
    fun guardianCaidoOBasuraSeSustituyePorReplica() {
        val transporte = TransporteMemoria()
        val (voluntarios, tablaDueno) = colocar(transporte, 36)
        // 12 caidos i 6 k responden basura: como mucho se pierden 6 indices
        // enteros, quedan al menos los 6 k hacen falta.
        voluntarios.take(12).forEach {
            transporte.caidos += Wire.hex(it.guardian.numeroUsuario)
        }
        voluntarios.drop(12).take(6).forEach {
            transporte.basura += Wire.hex(it.guardian.numeroUsuario)
        }
        val restaurador = RestauradorCopias(
            tablaNueva(tablaDueno), transporte, reloj = { ahora }, scryptN = fast
        )
        val resultado = restaurador.restaurar(phrase, "clave")
        assertEquals(FuenteRestauracion.DISTRIBUIDA, resultado.fuente)
        assertArrayEquals(snapshot, resultado.snapshot)
    }

    @Test
    fun partesInsuficientesErrorHonestoYCaidaANxb2() {
        val transporte = TransporteMemoria()
        // 5 voluntarios: ni k indices, la distribuida no puede salir.
        val (_, tablaDueno) = colocar(transporte, 5)
        val restaurador = RestauradorCopias(
            tablaNueva(tablaDueno), transporte, reloj = { ahora }, scryptN = fast,
            restauradorNxb2 = { _, _, _ -> snapshot }
        )
        try {
            restaurador.restaurar(phrase, "clave")
            fail("deberia fallar sin partes suficientes")
        } catch (e: CryptoFailure) {
            assertTrue(e.message!!.contains("indices"))
        }
        // Con reles NXB2 indicados, cae a la copia de reles i lo dice.
        val resultado = restaurador.restaurar(
            phrase, "clave", relesNxb2 = listOf("rele.ejemplo:7777")
        )
        assertEquals(FuenteRestauracion.NXB2, resultado.fuente)
        assertArrayEquals(snapshot, resultado.snapshot)
        // I si la NXB2 tambien falla, el error cuenta las dos cosas.
        val restauradorSinSuerte = RestauradorCopias(
            tablaNueva(tablaDueno), transporte, reloj = { ahora }, scryptN = fast,
            restauradorNxb2 = { _, _, _ -> throw CryptoFailure("sin fragmentos") }
        )
        try {
            restauradorSinSuerte.restaurar(
                phrase, "clave", relesNxb2 = listOf("rele.ejemplo:7777")
            )
            fail("deberia fallar si las dos copias fallan")
        } catch (e: CryptoFailure) {
            assertTrue(e.message!!.contains("distribuida incompleta"))
            assertTrue(e.message!!.contains("sin fragmentos"))
        }
    }

    @Test
    fun cuotaPorCopiaDiaCortaElAbuso() {
        val transporte = TransporteMemoria()
        val (voluntarios, _) = colocar(transporte, 36, maxPorCopiaDia = 2)
        val guardian = voluntarios.first { it.almacen.cantidad > 0 }
        val referencia = guardian.almacen.referencias().first()
        val claves = DistributedBackup.deriveCopyKeys(phrase, "clave", fast)
        val claveRespuesta = ClaveCopiasGuardian.generar()

        fun pedir(): ByteArray? {
            val peticion = PeticionesCopias.crear(
                claves, referencia.epoch, referencia.stripe, referencia.index,
                "rele.ejemplo:7777", ByteArray(16), claveRespuesta.publica, ahora
            )
            return guardian.guardian.procesarSobre(
                SobresCopias.sellar(guardian.clave.publica, peticion)
            )
        }

        assertNotNull(pedir())
        assertNotNull(pedir())
        // La tercera del dia ya no: cuota agotada, silencio.
        assertNull(pedir())
        claves.wipe()
    }
}
