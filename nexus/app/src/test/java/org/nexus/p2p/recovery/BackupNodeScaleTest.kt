package org.nexus.p2p.recovery

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.nexus.p2p.security.LocalIdentity
import org.nexus.p2p.security.Wire
import org.nexus.p2p.storage.Vault

/**
 * Fase 7G en memoria: puerta de antigüedad al aceptar partes, claves i
 * topes por rele, salud local en español i ultima sincronizacion persistida
 * sin romper los datos de la 7F. Sin Android, como el test de la 7F.
 */
class BackupNodeScaleTest {
    private var ahora = 1_900_000_000_000L
    private val reloj: () -> Long = { ahora }
    private val pow = 8
    private val rele = "127.0.0.1:9000"

    private class SemillaMemoria : TransporteSemillaCopias {
        val blobs = HashMap<String, MutableList<ByteArray>>()
        override fun depositar(
            rele: String, etiqueta: ByteArray, blob: ByteArray, ttlSegundos: Int
        ): Boolean {
            blobs.getOrPut(rele + Wire.hex(etiqueta)) { ArrayList() } += blob
            return true
        }
        override fun recoger(rele: String, etiqueta: ByteArray): List<ByteArray> =
            blobs[rele + Wire.hex(etiqueta)]?.toList() ?: emptyList()
    }

    private class TransporteMemoria(
        val nodos: MutableMap<String, NodoCopias>
    ) : TransporteCopias {
        override fun entregar(
            anuncioGuardian: EntradaTabla, etiqueta: ByteArray, sobre: ByteArray
        ): ResultadoEntrega {
            val nodo = nodos[Wire.hex(anuncioGuardian.numeroFirmante)]
                ?: return ResultadoEntrega(null, false)
            return ResultadoEntrega(nodo.procesarSobreEntrante(sobre), true)
        }
        override fun depositar(
            rele: String, etiqueta: ByteArray, sobre: ByteArray, ttlSegundos: Int
        ): Boolean = false
    }

    private class Red {
        val semilla = SemillaMemoria()
        val nodos = HashMap<String, NodoCopias>()
        val transporte = TransporteMemoria(nodos)
    }

    private fun nodo(
        red: Red,
        identidad: LocalIdentity = LocalIdentity.generate(),
        vault: Vault = Vault(null, ByteArray(64) { 3 })
    ): NodoCopias {
        val nodo = NodoCopias(
            vault, identidad, reles = { listOf(rele) },
            entorno = { EntornoCopias(wifi = true, cargando = false) },
            transporteBase = red.transporte, semilla = red.semilla,
            reloj = reloj, powBits = pow
        )
        red.nodos[Wire.hex(nodo.numeroUsuario())] = nodo
        return nodo
    }

    @Test
    fun puertaDeAntiguedadLimitaPartesNuevasDeDuenosRecientes() {
        val maxNuevo = AntiguedadGuardian.maxPartesNuevas(ahora, ahora)
        // Recien visto, o ni visto todavia: al llegar al tope no entra mas.
        if (maxNuevo > 0) {
            assertTrue(PuertaAntiguedad.puedeAceptar(null, ahora, maxNuevo - 1, false))
            assertTrue(PuertaAntiguedad.puedeAceptar(ahora, ahora, maxNuevo - 1, false))
        }
        assertFalse(PuertaAntiguedad.puedeAceptar(null, ahora, maxNuevo, false))
        assertFalse(PuertaAntiguedad.puedeAceptar(ahora, ahora, maxNuevo, false))
        // Renovar una parte k ya guardamos siempre pasa, aunque sobre el tope.
        assertTrue(PuertaAntiguedad.puedeAceptar(ahora, ahora, maxNuevo + 10, true))

        // Un dueño conocido desde ace un año tiene un tope al menos igual.
        val primeraAntigua = ahora - 365L * 24 * 3600 * 1000
        val maxAntiguo = AntiguedadGuardian.maxPartesNuevas(primeraAntigua, ahora)
        assertTrue(maxAntiguo >= maxNuevo)
        assertEquals(
            maxAntiguo > maxNuevo,
            PuertaAntiguedad.puedeAceptar(primeraAntigua, ahora, maxNuevo, false)
        )
    }

    @Test
    fun clavesPorReleNormalizanYLosTopesDejanPasarElRitmo7F() {
        assertEquals(
            "sondeo|relay.example:9000",
            LimitesCopias7G.clave("sondeo", " Relay.Example:9000 ")
        )
        // Ritmo normal 7F: sondeo cada 15 min, gossip 3 voluntarios cada
        // 6 h, retos 12 al dia. Los topes tienen k dejarlo pasar.
        assertTrue(LimitesCopias7G.SONDEO_MAX_HORA >= 4)
        assertTrue(LimitesCopias7G.GOSSIP_MAX_HORA >= 3)
        assertTrue(LimitesCopias7G.RETOS_MAX_DIA >= 12)

        val limitador = LimitadorPorOrigen(
            LimitesCopias7G.SONDEO_MAX_HORA, LimitesCopias7G.HORA_MS
        )
        repeat(LimitesCopias7G.SONDEO_MAX_HORA) {
            assertTrue(
                limitador.permitir(
                    LimitesCopias7G.clave("sondeo", "relay.example:9000"), ahora
                )
            )
        }
        // Ese rele ya llego a su tope esta hora; otro rele i otra actividad
        // tienen su propio cubo i siguen pasando.
        assertFalse(
            limitador.permitir(
                LimitesCopias7G.clave("sondeo", "relay.example:9000"), ahora
            )
        )
        assertTrue(
            limitador.permitir(
                LimitesCopias7G.clave("sondeo", "otro.example:9000"), ahora
            )
        )
        assertTrue(
            limitador.permitir(
                LimitesCopias7G.clave("gossip", "relay.example:9000"), ahora
            )
        )
    }

    @Test
    fun saludSeEnsenaEnEspanolNormal() {
        val estado = EstadoVisibleCopias(
            guardandoPartes = true,
            partesGuardadas = 3,
            bytesGuardados = 2L * 1024 * 1024,
            cuotaBytes = AjustesCopias.CUOTA_DEFECTO,
            copiasDistintas = 2,
            voluntariosConocidos = 1,
            anuncioVigente = true,
            soloWifiOCargando = true,
            esperandoWifiOCarga = false,
            copiaPropia = EstadoCopia.PARCIAL,
            colocadasPropias = 36,
            objetivoPropio = 108,
            salud = SaludRed(
                voluntarios = 2,
                copiasConocidas = 1,
                replicasMiCopia = 36,
                partesBajoMinimo = 5,
                partesGuardadas = 3,
                bytesGuardados = 2L * 1024 * 1024,
                ultimaSincronizacion = ahora
            )
        )
        val texto = estado.textoSalud(ahora)
        assertTrue(texto.contains("Anuncios de voluntarios en la tabla: 2"))
        assertTrue(texto.contains("Réplicas mínimas de tu copia: 36"))
        assertTrue(texto.contains("Partes de tu copia por debajo del mínimo de réplicas: 5"))
        assertTrue(texto.contains("Partes que guardas: 3 (2 MiB)"))
        assertTrue(texto.contains("Última sincronización: ahora mismo"))
        assertTrue(estado.textoSalud(ahora + 2 * 3600_000L).contains("hace 2 horas"))
        assertTrue(
            estado.textoSalud(ahora + 3L * 24 * 3600 * 1000).contains("hace 3 días")
        )

        // Sin sincronizar todavia se dice tal cual, sin inventar fecha.
        val sinSincronizar = EstadoVisibleCopias(
            false, 0, 0L, AjustesCopias.CUOTA_DEFECTO, 0, 0, false,
            soloWifiOCargando = true, esperandoWifiOCarga = false,
            copiaPropia = null, colocadasPropias = 0, objetivoPropio = 0
        )
        assertTrue(sinSincronizar.textoSalud(ahora).contains("todavía nunca"))
    }

    @Test
    fun saludDelNodoYUltimaSincronizacionPersisten() {
        val red = Red()
        val guardian = nodo(red)
        guardian.configurar(true, AjustesCopias.CUOTA_DEFECTO, soloWifiOCargando = true)

        val identidadDueno = LocalIdentity.generate()
        val vaultDueno = Vault(null, ByteArray(64) { 4 })
        val dueno = nodo(red, identidadDueno, vaultDueno)
        // Antes de crear ni sincronizar, la salud lo dice: nunca.
        assertEquals(0L, dueno.salud().ultimaSincronizacion)
        assertEquals(0, dueno.salud().partesGuardadas)

        val frase = BackupManager.generatePhrase()
        dueno.crearCopiaDistribuida(ByteArray(1000) { 7 }, frase, "contrasena-larga")

        // Crear sincroniza la semilla: queda marcada, i el guardian guarda
        // su parte aunque el dueño sea recien visto.
        assertEquals(ahora, dueno.salud().ultimaSincronizacion)
        assertTrue(dueno.salud().voluntarios >= 1)
        assertEquals(1, guardian.salud().partesGuardadas)
        assertEquals(
            dueno.salud().ultimaSincronizacion,
            dueno.estadoVisible().salud.ultimaSincronizacion
        )

        // Reinicio con el mismo Vault: la ultima sincronizacion sigue ahi.
        val dueno2 = nodo(red, identidadDueno, vaultDueno)
        assertEquals(ahora, dueno2.salud().ultimaSincronizacion)
    }

    @Test
    fun datos7FSinUltimaSincronizacionCarganIgual() {
        // Un Vault tal como lo dejaba la 7F: ultimas con ritmos, sin la
        // entrada de sincronizacion de la 7G.
        val vault = Vault(null, ByteArray(64) { 6 })
        val ultimas7f = Wire.concat(
            listOf(
                Wire.ascii("NXB3-ULTIMAS1"),
                Wire.concat(Wire.utf8("buzon"), Wire.longBytes(ahora - 1000)),
                Wire.concat(Wire.utf8("gossip"), Wire.longBytes(ahora - 2000))
            )
        )
        vault.put("copias/ultimas", ultimas7f)

        val red = Red()
        val nodo = nodo(red, vault = vault)
        assertEquals(0L, nodo.salud().ultimaSincronizacion)
        assertTrue(nodo.estadoVisible().textoSalud(ahora).contains("todavía nunca"))
        // Los ritmos 7F no se pierden al guardar estado con el codigo 7G.
        val guardadas = vault.get("copias/ultimas")
        assertTrue(guardadas != null)
        val texto = String(guardadas!!, Charsets.UTF_8)
        assertTrue(texto.contains("buzon"))
        assertTrue(texto.contains("gossip"))
    }

    @Test
    fun grifoDeAntiguedadFrenaAlDuenoNuevoYSeAbreConLosDias() {
        val red = Red()
        val guardian = nodo(red)
        guardian.configurar(true, AjustesCopias.CUOTA_DEFECTO, soloWifiOCargando = true)
        val dueno = nodo(red)

        // Foto de dos franjas: el unico guardian podria guardar una parte
        // de cada franja, pero el dueño es recien visto i el grifo del
        // primer dia solo deja pasar una parte nueva.
        val frase = BackupManager.generatePhrase()
        val estado = dueno.crearCopiaDistribuida(
            ByteArray(500_000) { 5 }, frase, "contrasena-larga"
        )
        assertEquals(1, estado.colocadas)
        assertEquals(1, guardian.estadoVisible().partesGuardadas)

        // Al dia siguiente el manifiesto ya es conocido, la ventana del
        // grifo paso i el anuncio del guardian aun esta vigente: la
        // segunda franja entra en el mismo guardian.
        ahora += 25L * 3600 * 1000
        val completado = dueno.completarColocacion(frase, "contrasena-larga")
        assertEquals(2, completado.colocadas)
        assertEquals(2, guardian.estadoVisible().partesGuardadas)
    }
}
