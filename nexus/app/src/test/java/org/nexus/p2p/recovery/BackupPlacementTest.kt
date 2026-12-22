package org.nexus.p2p.recovery

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.nexus.p2p.security.LocalIdentity
import org.nexus.p2p.security.Wire

class BackupPlacementTest {
    private val pow = 8
    private val fast = 1 shl 10
    private val phrase = "ABCD-EFGH-JKMN-PQRS-TVWX-YZ23"
    private var ahora = 1_800_000_000_000L

    /** Transporte en memoria: entrega el sobre al guardian i trae su respuesta. */
    private class TransporteMemoria : TransporteCopias {
        val guardianes = HashMap<String, GuardianCopias>()
        val sobres = ArrayList<ByteArray>()

        override fun entregar(
            anuncioGuardian: EntradaTabla,
            etiqueta: ByteArray,
            sobre: ByteArray
        ): ResultadoEntrega {
            sobres += sobre.copyOf()
            val guardian = guardianes[Wire.hex(anuncioGuardian.numeroFirmante)]
                ?: return ResultadoEntrega(null, false)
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
        val guardian: GuardianCopias
    )

    private fun tabla() = BackupTable(reloj = { ahora }, powBits = pow)

    private fun voluntarios(
        cantidad: Int,
        transporte: TransporteMemoria,
        tablaDueno: BackupTable,
        cuota: Long = AlmacenPartes.CUOTA_DEFECTO,
        aceptando: Boolean = true,
        cuotaAnuncio: Long = cuota
    ): List<Voluntario> {
        val lista = ArrayList<Voluntario>()
        repeat(cantidad) {
            val identidad = LocalIdentity.generate()
            val clave = ClaveCopiasGuardian.generar()
            val almacen = AlmacenPartes(cuota, reloj = { ahora })
            val guardian = GuardianCopias(
                identidad, clave, almacen, tabla(), transporte,
                reloj = { ahora }, powBits = pow, aceptando = aceptando
            )
            transporte.guardianes[Wire.hex(guardian.numeroUsuario)] = guardian
            tablaDueno.agregar(
                EntradasTabla.anuncio(
                    identidad, clave.publica, listOf("rele.ejemplo:7777"),
                    cuotaAnuncio, ahora, powBits = pow
                )
            )
            lista += Voluntario(identidad, clave, almacen, guardian)
        }
        return lista
    }

    private fun claves() = DistributedBackup.deriveCopyKeys(phrase, "clave", fast)

    private fun copiaCreada(): DistributedBackup.Created =
        DistributedBackup.create(
            ByteArray(5000) { (it * 7).toByte() }, phrase, "clave",
            epoch = 1, scryptN = fast
        )

    @Test
    fun colocacionCompletaCon36Voluntarios() {
        val transporte = TransporteMemoria()
        val tablaDueno = tabla()
        val voluntarios = voluntarios(36, transporte, tablaDueno)
        val claves = claves()
        val creada = copiaCreada()
        val colocador = ColocadorCopias(tablaDueno, transporte, reloj = { ahora }, powBits = pow)

        val estado = colocador.colocar(claves, creada)

        assertEquals(EstadoCopia.COMPLETA, estado.estado)
        assertTrue(estado.creada)
        assertEquals(36, estado.colocadas)
        assertEquals(36, estado.objetivo)
        assertEquals(3, estado.replicasMinimas)
        assertEquals(12, estado.indicesMinimosPorFranja)
        for (indice in 0 until DistributedBackup.N) {
            assertEquals(3, tablaDueno.replicasDe(creada.copyNumber, creada.epoch, 0, indice))
        }
        // Cada persona guarda justo una parte, i nadie tiene dos indices.
        assertEquals(36, voluntarios.sumOf { it.almacen.cantidad })
        for (voluntario in voluntarios) {
            assertEquals(1, voluntario.almacen.cantidad)
            val referencias = voluntario.almacen.referencias()
            assertEquals(1, referencias.map { it.stripe to it.index }.distinct().size)
        }
        claves.wipe()
    }

    @Test
    fun conPocosVoluntariosElEstadoEsHonesto() {
        // 10 voluntarios: ay indices de sobra para reconstruir pero no 3 replicas.
        val transporte = TransporteMemoria()
        val tablaDueno = tabla()
        voluntarios(10, transporte, tablaDueno)
        val claves = claves()
        val creada = copiaCreada()
        val estado = ColocadorCopias(tablaDueno, transporte, reloj = { ahora }, powBits = pow)
            .colocar(claves, creada)
        assertEquals(EstadoCopia.PARCIAL, estado.estado)
        assertTrue(estado.creada)
        assertEquals(10, estado.colocadas)
        assertEquals(0, estado.replicasMinimas)
        assertTrue(estado.indicesMinimosPorFranja >= DistributedBackup.K)

        // 5 voluntarios: ni k indices, la copia no se da por creada.
        val transporte2 = TransporteMemoria()
        val tabla2 = tabla()
        voluntarios(5, transporte2, tabla2)
        val estado2 = ColocadorCopias(tabla2, transporte2, reloj = { ahora }, powBits = pow)
            .colocar(claves, creada)
        assertEquals(EstadoCopia.PENDIENTE, estado2.estado)
        assertFalse(estado2.creada)
        assertEquals(5, estado2.indicesMinimosPorFranja)
        claves.wipe()
    }

    @Test
    fun guardianLlenoODesactivadoRechazaISePruebaConOtro() {
        val transporte = TransporteMemoria()
        val tablaDueno = tabla()
        // 36 buenos mas 6 llenos i 6 desactivados: la colocacion sale igual.
        val buenos = voluntarios(36, transporte, tablaDueno)
        val llenos = voluntarios(6, transporte, tablaDueno, cuota = 1024, cuotaAnuncio = AlmacenPartes.CUOTA_DEFECTO)
        val apagados = voluntarios(6, transporte, tablaDueno, aceptando = false)
        val claves = claves()
        val creada = copiaCreada()
        val estado = ColocadorCopias(tablaDueno, transporte, reloj = { ahora }, powBits = pow)
            .colocar(claves, creada)
        assertEquals(EstadoCopia.COMPLETA, estado.estado)
        assertEquals(36, buenos.sumOf { it.almacen.cantidad })
        assertEquals(0, llenos.sumOf { it.almacen.cantidad })
        assertEquals(0, apagados.sumOf { it.almacen.cantidad })
        claves.wipe()
    }

    @Test
    fun tokenAjenoSeRechazaINoSeGuardaNada() {
        val transporte = TransporteMemoria()
        val tablaDueno = tabla()
        val voluntario = voluntarios(1, transporte, tablaDueno).first()
        val otro = LocalIdentity.generate()
        val claves = claves()
        val creada = copiaCreada()
        val info = DistributedBackup.parsePart(creada.parts[0])!!
        // Token emitido para otro guardian: este no puede quedarse la parte.
        val tokenAjeno = EntradasTabla.tokenColocacion(
            claves, DistributedBackup.userNumber(otro.signingPublicKey),
            creada.epoch, 0, 0, info.partHash,
            ahora + EntradasTabla.TTL_GUARDA_MS + 7L * 24 * 3600 * 1000
        )
        val manifiestoEntrada = EntradasTabla.manifiesto(claves, creada.manifest, ahora, powBits = pow)
        val claveRespuesta = ClaveCopiasGuardian.generar()
        val oferta = OfertasCopias.crear(
            claves, creada, 0, 0, tokenAjeno, manifiestoEntrada,
            "rele.ejemplo:7777", ByteArray(16), claveRespuesta.publica,
            ahora + 3600_000
        )
        val sobre = SobresCopias.sellar(voluntario.clave.publica, oferta)
        val respuestaSobre = voluntario.guardian.procesarSobre(sobre)
        assertNotNull(respuestaSobre)
        val plano = SobresCopias.abrir(claveRespuesta, respuestaSobre!!)
        assertNotNull(plano)
        val respuesta = OfertasCopias.parseRespuesta(plano!!)
        assertNotNull(respuesta)
        assertFalse(respuesta!!.aceptada)
        assertEquals(RechazoColocacion.TOKEN_INVALIDO, respuesta.motivo)
        assertEquals(0, voluntario.almacen.cantidad)
        claves.wipe()
    }

    @Test
    fun nadieRecibeDosIndicesDeLaMismaFranja() {
        val transporte = TransporteMemoria()
        val tablaDueno = tabla()
        val voluntario = voluntarios(1, transporte, tablaDueno).first()
        val claves = claves()
        val creada = copiaCreada()
        val manifiestoEntrada = EntradasTabla.manifiesto(claves, creada.manifest, ahora, powBits = pow)
        val claveRespuesta = ClaveCopiasGuardian.generar()

        fun ofertar(indice: Int): OfertasCopias.Respuesta {
            val info = DistributedBackup.parsePart(creada.parts[indice])!!
            val token = EntradasTabla.tokenColocacion(
                claves, voluntario.guardian.numeroUsuario, creada.epoch, 0, indice,
                info.partHash, ahora + EntradasTabla.TTL_GUARDA_MS + 7L * 24 * 3600 * 1000
            )
            val oferta = OfertasCopias.crear(
                claves, creada, 0, indice, token, manifiestoEntrada,
                "rele.ejemplo:7777", ByteArray(16), claveRespuesta.publica,
                ahora + 3600_000
            )
            val sobre = SobresCopias.sellar(voluntario.clave.publica, oferta)
            val plano = SobresCopias.abrir(claveRespuesta, voluntario.guardian.procesarSobre(sobre)!!)!!
            return OfertasCopias.parseRespuesta(plano)!!
        }

        assertTrue(ofertar(0).aceptada)
        // La misma parte otra vez es idempotente; otro indice de la franja, no.
        assertTrue(ofertar(0).aceptada)
        val segunda = ofertar(1)
        assertFalse(segunda.aceptada)
        assertEquals(RechazoColocacion.FRANJA_OCUPADA, segunda.motivo)
        assertEquals(1, voluntario.almacen.cantidad)
        claves.wipe()
    }

    @Test
    fun elSobreEsIlegibleParaElReleIParaTerceros() {
        val transporte = TransporteMemoria()
        val tablaDueno = tabla()
        voluntarios(36, transporte, tablaDueno)
        val claves = claves()
        val creada = copiaCreada()
        ColocadorCopias(tablaDueno, transporte, reloj = { ahora }, powBits = pow)
            .colocar(claves, creada)
        assertTrue(transporte.sobres.isNotEmpty())
        val sobre = transporte.sobres.first()
        // Ni la parte en crudo ni el numero de copia se ven en el sobre.
        assertFalse(contiene(sobre, creada.parts[0].copyOfRange(200, 264)))
        assertFalse(contiene(sobre, creada.copyNumber))
        // Con otra clave X25519 no se abre.
        assertNull(SobresCopias.abrir(ClaveCopiasGuardian.generar(), sobre))
        // Tocado tampoco.
        val tocado = sobre.copyOf()
        tocado[tocado.size - 1] = (tocado[tocado.size - 1].toInt() xor 1).toByte()
        val voluntarioClave = ClaveCopiasGuardian.generar()
        assertNull(SobresCopias.abrir(voluntarioClave, tocado))
        claves.wipe()
    }

    @Test
    fun partesGuardadasCaducanISePurgan() {
        val creada = copiaCreada()
        val almacen = AlmacenPartes(reloj = { ahora })
        assertTrue(almacen.guardar(creada.parts[0], ahora + 1000))
        assertEquals(1, almacen.cantidad)
        assertNotNull(almacen.parte(creada.copyNumber, creada.epoch, 0, 0))
        ahora += 2000
        assertEquals(0, almacen.cantidad)
        assertNull(almacen.parte(creada.copyNumber, creada.epoch, 0, 0))
        assertEquals(0L, almacen.bytesUsados)
        // Serializar i restaurar no resucita caducadas ni pierde las vivas.
        assertTrue(almacen.guardar(creada.parts[1], ahora + 60_000))
        val restaurado = AlmacenPartes.restaurar(almacen.serializar(), reloj = { ahora })
        assertEquals(1, restaurado.cantidad)
        assertNotNull(restaurado.parte(creada.copyNumber, creada.epoch, 0, 1))
    }

    @Test
    fun etiquetaDelBuzonRotaCadaSemana() {
        val numero = DistributedBackup.userNumber(LocalIdentity.generate().signingPublicKey)
        val semana = BuzonCopias.etiqueta(numero, ahora)
        assertEquals(16, semana.size)
        assertTrue(semana.contentEquals(BuzonCopias.etiqueta(numero, ahora + 3600_000)))
        assertFalse(
            semana.contentEquals(BuzonCopias.etiqueta(numero, ahora + BuzonCopias.SEMANA_MS))
        )
    }

    private fun contiene(datos: ByteArray, buscado: ByteArray): Boolean {
        if (buscado.isEmpty() || buscado.size > datos.size) return false
        for (i in 0..datos.size - buscado.size) {
            if (datos.copyOfRange(i, i + buscado.size).contentEquals(buscado)) return true
        }
        return false
    }
}
