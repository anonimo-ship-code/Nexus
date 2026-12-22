package org.nexus.p2p.recovery

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.nexus.p2p.security.LocalIdentity
import org.nexus.p2p.security.Wire

class BackupRepairTest {
    private val pow = 8
    private val fast = 1 shl 10
    private val phrase = "ABCD-EFGH-JKMN-PQRS-TVWX-YZ23"
    private var ahora = 1_800_000_000_000L
    private val snapshot = ByteArray(5000) { (it * 7).toByte() }

    private class TransporteMemoria : TransporteCopias {
        val guardianes = HashMap<String, GuardianCopias>()

        override fun entregar(
            anuncioGuardian: EntradaTabla,
            etiqueta: ByteArray,
            sobre: ByteArray
        ): ResultadoEntrega {
            val guardian = guardianes[Wire.hex(anuncioGuardian.numeroFirmante)]
                ?: return ResultadoEntrega(null, false)
            val respuesta = guardian.procesarSobre(sobre)
            return ResultadoEntrega(respuesta, respuesta != null)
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

    private fun voluntario(
        transporte: TransporteMemoria,
        tablaDueno: BackupTable,
        maxRetosPorCopiaDia: Int = AtendedorRetosYReparacion.MAX_RETOS_POR_COPIA_DIA
    ): Voluntario {
        val identidad = LocalIdentity.generate()
        val clave = ClaveCopiasGuardian.generar()
        val almacen = AlmacenPartes(reloj = { ahora })
        val tablaGuardian = tabla()
        val guardian = GuardianCopias(
            identidad, clave, almacen, tablaGuardian, transporte,
            reloj = { ahora }, powBits = pow, aceptando = true,
            atendedorRetos = AtendedorRetosYReparacion(
                identidad, almacen, tablaGuardian,
                reloj = { ahora }, powBits = pow, aceptando = { true },
                maxRetosPorCopiaDia = maxRetosPorCopiaDia
            )
        )
        transporte.guardianes[Wire.hex(guardian.numeroUsuario)] = guardian
        tablaDueno.agregar(
            EntradasTabla.anuncio(
                identidad, clave.publica, listOf("rele.ejemplo:7777"),
                AlmacenPartes.CUOTA_DEFECTO, ahora, powBits = pow
            )
        )
        return Voluntario(identidad, clave, almacen, tablaGuardian, guardian)
    }

    private class Escenario(
        val voluntarios: List<Voluntario>,
        val tablaDueno: BackupTable,
        val creada: DistributedBackup.Created,
        val claves: DistributedBackup.CopyKeys
    )

    private fun colocar(
        transporte: TransporteMemoria,
        cantidad: Int = 36,
        maxRetosPorCopiaDia: Int = AtendedorRetosYReparacion.MAX_RETOS_POR_COPIA_DIA
    ): Escenario {
        val tablaDueno = tabla()
        val voluntarios = (0 until cantidad).map {
            voluntario(transporte, tablaDueno, maxRetosPorCopiaDia)
        }
        val creada = DistributedBackup.create(snapshot, phrase, "clave", epoch = 1, scryptN = fast)
        val claves = DistributedBackup.deriveCopyKeys(phrase, "clave", fast)
        val estado = ColocadorCopias(tablaDueno, transporte, reloj = { ahora }, powBits = pow)
            .colocar(claves, creada)
        assertEquals(EstadoCopia.COMPLETA, estado.estado)
        // Gossip: cada guardian acaba con la tabla entera, como en la red.
        voluntarios.forEach { it.tabla.fusionar(tablaDueno.entradasRaw()) }
        return Escenario(voluntarios, tablaDueno, creada, claves)
    }

    /** El vigilante es una replica viva; su tabla se sincroniza por gossip. */
    private fun vigilanteDe(
        escenario: Escenario,
        transporte: TransporteMemoria,
        fuente: Voluntario
    ): VigilanteCopias {
        fuente.tabla.fusionar(escenario.tablaDueno.entradasRaw())
        return VigilanteCopias(
            fuente.identidad, fuente.almacen, fuente.tabla, transporte,
            reloj = { ahora }, powBits = pow
        )
    }

    private fun replicasDe(
        escenario: Escenario,
        voluntarios: List<Voluntario>,
        indice: Int
    ): List<Voluntario> {
        val numeros = escenario.tablaDueno.guardianesDe(
            escenario.creada.copyNumber, escenario.creada.epoch, 0, indice
        ).map { Wire.hex(it.numeroFirmante) }.toSet()
        return voluntarios.filter { Wire.hex(it.guardian.numeroUsuario) in numeros }
    }

    private fun tokenPara(
        escenario: Escenario,
        indice: Int,
        maxUsos: Int = 8
    ): ByteArray {
        val parte = escenario.creada.parts[indice]
        val info = DistributedBackup.parsePart(parte)!!
        return TokensReparacion.crear(
            escenario.claves, escenario.creada.epoch, 0, indice, info.partHash,
            maxUsos, ahora + 37L * 24 * 3600 * 1000
        )
    }

    private fun manifiestoEntrada(escenario: Escenario): ByteArray =
        EntradasTabla.manifiesto(
            escenario.claves, escenario.creada.manifest, ahora, powBits = pow
        )

    @Test
    fun retoCorrectoIncorrectoReplayYExtrano() {
        val transporte = TransporteMemoria()
        val escenario = colocar(transporte)
        val fuente = escenario.voluntarios.first { it.almacen.cantidad > 0 }
        val referencia = fuente.almacen.referencias().first()
        val vigilante = vigilanteDe(escenario, transporte, fuente)
        val otraReplica = replicasDe(escenario, escenario.voluntarios, referencia.index)
            .first { it !== fuente }
        val anuncio = escenario.tablaDueno.anuncioDe(otraReplica.guardian.numeroUsuario)!!
        val compromiso = CompromisosReto.crear(
            escenario.claves, escenario.creada.parts[referencia.index]
        )

        // Reto bueno con compromiso del dueño: responde el trozo exacto.
        assertEquals(
            ResultadoReto.OK,
            vigilante.retar(
                anuncio, escenario.creada.copyNumber, escenario.claves.ownerPublicKey,
                escenario.creada.epoch, 0, referencia.index, compromiso, trozo = 7
            )
        )
        // Respuesta con el trozo tocado: no verifica contra el compromiso.
        val planoReto = RetosCopias.crear(
            TipoRetador.GUARDIAN, fuente.identidad.signingPublicKey,
            { fuente.identidad.sign(it) },
            escenario.creada.copyNumber, escenario.claves.ownerPublicKey,
            escenario.creada.epoch, 0, referencia.index,
            otraReplica.guardian.numeroUsuario, 7,
            "rele.ejemplo:7777", ByteArray(16),
            ClaveCopiasGuardian.generar().publica, ahora
        )
        val reto = RetosCopias.parse(planoReto)!!
        val datos = CompromisosReto.datosDeParte(escenario.creada.parts[referencia.index])!!
        val trozoMalo = datos.copyOfRange(7 * 1024, 8 * 1024)
        trozoMalo[0] = (trozoMalo[0].toInt() xor 1).toByte()
        val respuestaMala = RetosCopias.respuesta(otraReplica.identidad, reto, trozoMalo)
        val hashEsperado = CompromisosReto.parse(compromiso)!!.hashesTrozo[7]
        assertFalse(RetosCopias.verificarRespuesta(reto, respuestaMala, hashEsperado))

        // El mismo sobre de reto otra vez: replay, silencio.
        val claveRespuesta = ClaveCopiasGuardian.generar()
        val plano = RetosCopias.crear(
            TipoRetador.DUENO, escenario.claves.ownerPublicKey,
            { escenario.claves.sign(it) },
            escenario.creada.copyNumber, escenario.claves.ownerPublicKey,
            escenario.creada.epoch, 0, referencia.index,
            otraReplica.guardian.numeroUsuario, 3,
            "rele.ejemplo:7777", ByteArray(16), claveRespuesta.publica, ahora
        )
        val sobre = SobresCopias.sellar(otraReplica.clave.publica, plano)
        assertNotNull(otraReplica.guardian.procesarSobre(sobre))
        assertNull(otraReplica.guardian.procesarSobre(sobre))

        // Un extraño k no guarda nada de esta copia no puede retar.
        val extrano = LocalIdentity.generate()
        val planoExtrano = RetosCopias.crear(
            TipoRetador.GUARDIAN, extrano.signingPublicKey, { extrano.sign(it) },
            escenario.creada.copyNumber, escenario.claves.ownerPublicKey,
            escenario.creada.epoch, 0, referencia.index,
            otraReplica.guardian.numeroUsuario, 3,
            "rele.ejemplo:7777", ByteArray(16), claveRespuesta.publica, ahora
        )
        assertNull(
            otraReplica.guardian.procesarSobre(
                SobresCopias.sellar(otraReplica.clave.publica, planoExtrano)
            )
        )
        escenario.claves.wipe()
    }

    @Test
    fun guardianQueBorroLaParteSeDetectaYSeReparaA3() {
        val transporte = TransporteMemoria()
        val escenario = colocar(transporte)
        val fuente = escenario.voluntarios.first { it.almacen.cantidad > 0 }
        val indice = fuente.almacen.referencias().first().index
        val vigilante = vigilanteDe(escenario, transporte, fuente)
        val victima = replicasDe(escenario, escenario.voluntarios, indice)
            .first { it !== fuente }
        val compromiso = CompromisosReto.crear(
            escenario.claves, escenario.creada.parts[indice]
        )
        val anuncioVictima = escenario.tablaDueno.anuncioDe(victima.guardian.numeroUsuario)!!

        // La victima borra su parte pero su GUARDA sigue en la tabla.
        victima.almacen.borrarTodo()
        assertEquals(
            3,
            vigilante.replicasVivas(escenario.creada.copyNumber, escenario.creada.epoch, 0, indice)
        )
        // Dos retos fallidos seguidos i queda marcada muerta en este nodo.
        repeat(2) {
            assertEquals(
                ResultadoReto.SIN_RESPUESTA,
                vigilante.retar(
                    anuncioVictima, escenario.creada.copyNumber,
                    escenario.claves.ownerPublicKey, escenario.creada.epoch,
                    0, indice, compromiso, trozo = it
                )
            )
        }
        assertTrue(
            vigilante.estaMuerto(
                escenario.creada.copyNumber, escenario.creada.epoch, 0, indice,
                victima.guardian.numeroUsuario
            )
        )
        assertEquals(
            2,
            vigilante.replicasVivas(escenario.creada.copyNumber, escenario.creada.epoch, 0, indice)
        )

        // Un voluntario nuevo, con la tabla sincronizada por gossip, repara.
        val nuevo = voluntario(transporte, escenario.tablaDueno)
        fuente.tabla.fusionar(escenario.tablaDueno.entradasRaw())
        nuevo.tabla.fusionar(escenario.tablaDueno.entradasRaw())
        val estado = vigilante.reparar(
            escenario.creada.copyNumber, escenario.creada.manifest,
            manifiestoEntrada(escenario), mapOf("0|$indice" to tokenPara(escenario, indice))
        )
        assertTrue(estado.completa)
        assertEquals(1, estado.reparadas)
        assertEquals(
            3,
            vigilante.replicasVivas(escenario.creada.copyNumber, escenario.creada.epoch, 0, indice)
        )
        assertEquals(1, nuevo.almacen.cantidad)
        assertEquals(indice, nuevo.almacen.referencias().first().index)
        // El reparador solo tenia su indice: ni junto indices ni aprendio na.
        assertEquals(
            listOf(indice),
            fuente.almacen.referencias().map { it.index }.distinct()
        )
        escenario.claves.wipe()
    }

    @Test
    fun liberaBajaReplicasYLaReparacionActuaSinReto() {
        val transporte = TransporteMemoria()
        val escenario = colocar(transporte)
        val fuente = escenario.voluntarios.first { it.almacen.cantidad > 0 }
        val indice = fuente.almacen.referencias().first().index
        val vigilante = vigilanteDe(escenario, transporte, fuente)
        val victima = replicasDe(escenario, escenario.voluntarios, indice)
            .first { it !== fuente }
        val info = DistributedBackup.parsePart(escenario.creada.parts[indice])!!
        // La victima publica LIBERA: la tabla deja de contarla al momento.
        fuente.tabla.agregar(
            EntradasTabla.libera(
                victima.identidad, escenario.creada.copyNumber, escenario.creada.epoch,
                0, indice, info.partHash, ahora, powBits = pow
            )
        )
        assertEquals(
            2,
            vigilante.replicasVivas(escenario.creada.copyNumber, escenario.creada.epoch, 0, indice)
        )
        val nuevo = voluntario(transporte, escenario.tablaDueno)
        fuente.tabla.fusionar(escenario.tablaDueno.entradasRaw())
        nuevo.tabla.fusionar(fuente.tabla.entradasRaw())
        val estado = vigilante.reparar(
            escenario.creada.copyNumber, escenario.creada.manifest,
            manifiestoEntrada(escenario), mapOf("0|$indice" to tokenPara(escenario, indice))
        )
        assertTrue(estado.completa)
        assertEquals(1, nuevo.almacen.cantidad)
        escenario.claves.wipe()
    }

    @Test
    fun sinVoluntariosEstadoHonestoYTokenDeOtraParteRechazado() {
        val transporte = TransporteMemoria()
        val escenario = colocar(transporte)
        val fuente = escenario.voluntarios.first { it.almacen.cantidad > 0 }
        val indice = fuente.almacen.referencias().first().index
        val vigilante = vigilanteDe(escenario, transporte, fuente)
        val victima = replicasDe(escenario, escenario.voluntarios, indice)
            .first { it !== fuente }
        victima.almacen.borrarTodo()
        val compromiso = CompromisosReto.crear(
            escenario.claves, escenario.creada.parts[indice]
        )
        val anuncioVictima = escenario.tablaDueno.anuncioDe(victima.guardian.numeroUsuario)!!
        repeat(2) {
            vigilante.retar(
                anuncioVictima, escenario.creada.copyNumber,
                escenario.claves.ownerPublicKey, escenario.creada.epoch,
                0, indice, compromiso, trozo = it
            )
        }
        // Sin voluntarios nuevos no ay reparacion k valga: pendiente i ya.
        val estado = vigilante.reparar(
            escenario.creada.copyNumber, escenario.creada.manifest,
            manifiestoEntrada(escenario), mapOf("0|$indice" to tokenPara(escenario, indice))
        )
        assertFalse(estado.completa)
        assertEquals(1, estado.pendientes)
        assertEquals(
            2,
            vigilante.replicasVivas(escenario.creada.copyNumber, escenario.creada.epoch, 0, indice)
        )

        // Con un token de OTRA parte tampoco se cuela: el guardian nuevo
        // rechaza i no guarda nada, k el token solo vale para su parte.
        val nuevo = voluntario(transporte, escenario.tablaDueno)
        fuente.tabla.fusionar(escenario.tablaDueno.entradasRaw())
        nuevo.tabla.fusionar(escenario.tablaDueno.entradasRaw())
        val otroIndice = (indice + 1) % DistributedBackup.N
        val oferta = OfertasReparacion.crear(
            fuente.identidad, escenario.creada.parts[indice], escenario.creada.manifest,
            manifiestoEntrada(escenario), tokenPara(escenario, otroIndice),
            2, victima.guardian.numeroUsuario,
            "rele.ejemplo:7777", ByteArray(16),
            ClaveCopiasGuardian.generar().publica,
            ahora + BuzonCopias.TTL_SOBRE_SEGUNDOS * 1000L
        )
        val respuesta = nuevo.guardian.procesarSobre(
            SobresCopias.sellar(nuevo.clave.publica, oferta)
        )
        assertNotNull(respuesta)
        assertEquals(0, nuevo.almacen.cantidad)
        escenario.claves.wipe()
    }

    @Test
    fun maximoDeUsosDelTokenSeAgota() {
        val transporte = TransporteMemoria()
        val escenario = colocar(transporte)
        val fuente = escenario.voluntarios.first { it.almacen.cantidad > 0 }
        val indice = fuente.almacen.referencias().first().index
        val vigilante = vigilanteDe(escenario, transporte, fuente)
        val victimas = replicasDe(escenario, escenario.voluntarios, indice)
            .filter { it !== fuente }
        assertEquals(2, victimas.size)
        val compromiso = CompromisosReto.crear(
            escenario.claves, escenario.creada.parts[indice]
        )
        for (victima in victimas) {
            victima.almacen.borrarTodo()
            val anuncio = escenario.tablaDueno.anuncioDe(victima.guardian.numeroUsuario)!!
            repeat(2) {
                vigilante.retar(
                    anuncio, escenario.creada.copyNumber,
                    escenario.claves.ownerPublicKey, escenario.creada.epoch,
                    0, indice, compromiso, trozo = it
                )
            }
        }
        assertEquals(
            1,
            vigilante.replicasVivas(escenario.creada.copyNumber, escenario.creada.epoch, 0, indice)
        )
        // Dos voluntarios nuevos pero token de un solo uso: entra una
        // replica i la segunda se rechaza, estado pendiente honesto.
        val nuevos = listOf(
            voluntario(transporte, escenario.tablaDueno),
            voluntario(transporte, escenario.tablaDueno)
        )
        fuente.tabla.fusionar(escenario.tablaDueno.entradasRaw())
        nuevos.forEach { it.tabla.fusionar(escenario.tablaDueno.entradasRaw()) }
        val estado = vigilante.reparar(
            escenario.creada.copyNumber, escenario.creada.manifest,
            manifiestoEntrada(escenario),
            mapOf("0|$indice" to tokenPara(escenario, indice, maxUsos = 1))
        )
        assertFalse(estado.completa)
        assertEquals(1, estado.pendientes)
        assertEquals(
            2,
            vigilante.replicasVivas(escenario.creada.copyNumber, escenario.creada.epoch, 0, indice)
        )
        assertEquals(1, nuevos.sumOf { it.almacen.cantidad })
        escenario.claves.wipe()
    }

    @Test
    fun cuotaDeRetosPorCopiaDiaCortaElAbuso() {
        val transporte = TransporteMemoria()
        val escenario = colocar(transporte, maxRetosPorCopiaDia = 2)
        val fuente = escenario.voluntarios.first { it.almacen.cantidad > 0 }
        val indice = fuente.almacen.referencias().first().index
        val vigilante = vigilanteDe(escenario, transporte, fuente)
        val otraReplica = replicasDe(escenario, escenario.voluntarios, indice)
            .first { it !== fuente }
        val anuncio = escenario.tablaDueno.anuncioDe(otraReplica.guardian.numeroUsuario)!!
        val compromiso = CompromisosReto.crear(
            escenario.claves, escenario.creada.parts[indice]
        )
        fun retar(trozo: Int) = vigilante.retar(
            anuncio, escenario.creada.copyNumber, escenario.claves.ownerPublicKey,
            escenario.creada.epoch, 0, indice, compromiso, trozo = trozo
        )
        assertEquals(ResultadoReto.OK, retar(1))
        assertEquals(ResultadoReto.OK, retar(2))
        // El tercero del dia ya no: cuota agotada, silencio.
        assertEquals(ResultadoReto.SIN_RESPUESTA, retar(3))
        escenario.claves.wipe()
    }
}
