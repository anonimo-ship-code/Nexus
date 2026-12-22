package org.nexus.p2p.recovery

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.nexus.p2p.security.LocalIdentity
import org.nexus.p2p.security.Wire
import org.nexus.p2p.storage.Vault

/**
 * Fase 7F en memoria: consentimiento, cuota, Wi-Fi/cargando, persistencia,
 * borrado con LIBERA, estado visible i intercambio por malla. Sin Android,
 * sin compilar nada raro: transportes de memoria i prueba de trabajo floja.
 */
class BackupNodeTest {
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
        vault: Vault = Vault(null, ByteArray(64) { 3 }),
        entorno: () -> EntornoCopias = { EntornoCopias(wifi = true, cargando = false) }
    ): NodoCopias {
        val nodo = NodoCopias(
            vault, identidad, reles = { listOf(rele) }, entorno = entorno,
            transporteBase = red.transporte, semilla = red.semilla,
            reloj = reloj, powBits = pow
        )
        red.nodos[Wire.hex(nodo.numeroUsuario())] = nodo
        return nodo
    }

    private fun frase(): String = org.nexus.p2p.recovery.BackupManager.generatePhrase()

    @Test
    fun ajustesNacenApagadosYSeSerializan() {
        val ajustes = AjustesCopias()
        assertFalse(ajustes.guardarPartes)
        assertEquals(128L * 1024 * 1024, ajustes.cuotaBytes)
        assertTrue(ajustes.soloWifiOCargando)

        val cambiados = AjustesCopias(
            guardarPartes = true, cuotaBytes = 64L * 1024 * 1024,
            soloWifiOCargando = false, ofrecido = true
        )
        val restaurados = AjustesCopias.restaurar(cambiados.serializar())
        assertTrue(restaurados.guardarPartes)
        assertEquals(64L * 1024 * 1024, restaurados.cuotaBytes)
        assertFalse(restaurados.soloWifiOCargando)
        assertTrue(restaurados.ofrecido)

        // Cuota fuera de rango: se recorta a lo k dice el diseño.
        assertEquals(AjustesCopias.CUOTA_MINIMA, AjustesCopias.cuotaValida(1))
        assertEquals(AjustesCopias.CUOTA_MAXIMA, AjustesCopias.cuotaValida(Long.MAX_VALUE))
        assertFalse(AjustesCopias.restaurar(byteArrayOf(1, 2, 3)).guardarPartes)
    }

    @Test
    fun decisionesWifiOCargando() {
        val soloWifi = AjustesCopias(soloWifiOCargando = true)
        assertTrue(DecisionesCopias.puedeTransferir(soloWifi, EntornoCopias(true, false)))
        assertTrue(DecisionesCopias.puedeTransferir(soloWifi, EntornoCopias(false, true)))
        assertFalse(DecisionesCopias.puedeTransferir(soloWifi, EntornoCopias(false, false)))

        val conDatos = AjustesCopias(soloWifiOCargando = false)
        assertTrue(DecisionesCopias.puedeTransferir(conDatos, EntornoCopias(false, false)))
        // Los latidos pequeños van siempre.
        assertTrue(DecisionesCopias.puedeLatir(soloWifi, EntornoCopias(false, false)))
    }

    @Test
    fun sinConsentimientoNoSeAnunciaNiSeGuardaYAlApagarSeLibera() {
        val red = Red()
        val guardian = nodo(red)
        val dueno = nodo(red)

        // Apagado por defecto: ni anuncio ni partes.
        assertFalse(guardian.estadoVisible().anuncioVigente)
        assertEquals(0, guardian.estadoVisible().partesGuardadas)
        assertTrue(guardian.estadoVisible().texto().contains("No guardas partes"))

        guardian.configurar(true, AjustesCopias.CUOTA_DEFECTO, soloWifiOCargando = true)
        assertTrue(guardian.estadoVisible().anuncioVigente)

        val estado = dueno.crearCopiaDistribuida(ByteArray(1000) { 7 }, frase(), "contrasena-larga")
        // Un solo guardian no hace una copia completa, i el estado lo dice.
        assertEquals(EstadoCopia.PENDIENTE, estado.estado)
        assertEquals(1, guardian.estadoVisible().partesGuardadas)
        assertTrue(dueno.estadoVisible().texto().contains("pendiente de colocación"))

        // Apagar: LIBERA en la tabla, partes borradas i anuncio retirado.
        guardian.configurar(false, AjustesCopias.CUOTA_DEFECTO, soloWifiOCargando = true)
        assertEquals(0, guardian.estadoVisible().partesGuardadas)
        assertFalse(guardian.estadoVisible().guardandoPartes)
        assertFalse(guardian.estadoVisible().anuncioVigente)
    }

    @Test
    fun estadoPersisteEnElVaultSeparado() {
        val red = Red()
        val identidadGuardian = LocalIdentity.generate()
        val vaultGuardian = Vault(null, ByteArray(64) { 5 })
        val guardian = nodo(red, identidadGuardian, vaultGuardian)
        guardian.configurar(true, 64L * 1024 * 1024, soloWifiOCargando = false)

        val dueno = nodo(red)
        dueno.crearCopiaDistribuida(ByteArray(1000) { 9 }, frase(), "contrasena-larga")
        assertEquals(1, guardian.estadoVisible().partesGuardadas)

        // Reinicio: mismo Vault, misma identidad, todo sigue ahi.
        val guardian2 = nodo(red, identidadGuardian, vaultGuardian)
        assertTrue(guardian2.ajustes().guardarPartes)
        assertEquals(64L * 1024 * 1024, guardian2.ajustes().cuotaBytes)
        assertFalse(guardian2.ajustes().soloWifiOCargando)
        assertEquals(1, guardian2.estadoVisible().partesGuardadas)
        assertTrue(guardian2.estadoVisible().anuncioVigente)
    }

    @Test
    fun sinWifiNiCargaLaColocacionEsperaYLuegoSeCompleta() {
        val red = Red()
        val guardian = nodo(red)
        guardian.configurar(true, AjustesCopias.CUOTA_DEFECTO, soloWifiOCargando = true)

        var entornoDueno = EntornoCopias(wifi = false, cargando = false)
        val dueno = nodo(red, entorno = { entornoDueno })
        val frase = frase()
        val estado = dueno.crearCopiaDistribuida(ByteArray(1000) { 4 }, frase, "contrasena-larga")
        assertEquals(0, estado.colocadas)
        assertEquals(0, guardian.estadoVisible().partesGuardadas)
        assertTrue(dueno.estadoVisible().esperandoWifiOCarga)
        assertTrue(dueno.tieneCopiaPendiente())

        entornoDueno = EntornoCopias(wifi = true, cargando = false)
        val completado = dueno.completarColocacion(frase, "contrasena-larga")
        assertEquals(1, completado.colocadas)
        assertEquals(1, guardian.estadoVisible().partesGuardadas)
    }

    @Test
    fun intercambioMeshMueveTablaYSobresYEndpointNoLlevaAjenos() {
        val red = Red()
        // Transporte k no entrega nada: los sobres solo pueden ir por malla.
        val sinRed = object : TransporteCopias {
            override fun entregar(
                anuncioGuardian: EntradaTabla, etiqueta: ByteArray, sobre: ByteArray
            ): ResultadoEntrega = ResultadoEntrega(null, false)
            override fun depositar(
                rele: String, etiqueta: ByteArray, sobre: ByteArray, ttlSegundos: Int
            ): Boolean = false
        }
        fun nodoSinRed(identidad: LocalIdentity = LocalIdentity.generate()): NodoCopias {
            val nodo = NodoCopias(
                Vault(null, ByteArray(64) { 3 }), identidad,
                reles = { listOf(rele) },
                entorno = { EntornoCopias(wifi = true, cargando = false) },
                transporteBase = sinRed, semilla = red.semilla,
                reloj = reloj, powBits = pow
            )
            red.nodos[Wire.hex(nodo.numeroUsuario())] = nodo
            return nodo
        }

        val guardian = nodoSinRed()
        guardian.configurar(true, AjustesCopias.CUOTA_DEFECTO, soloWifiOCargando = true)
        val dueno = nodoSinRed()
        // El dueño aprende el anuncio por la semilla i crea: los sobres
        // quedan encolados para la malla porque el transporte no entrega.
        dueno.crearCopiaDistribuida(ByteArray(1000) { 6 }, frase(), "contrasena-larga")
        assertEquals(0, guardian.estadoVisible().partesGuardadas)

        // Encuentro Bluetooth: tabla i sobres en las dos direcciones.
        val payloadDueno = dueno.intercambioMesh(null, NodoCopias.MODO_MESH_ENDPOINT)
        val payloadGuardian = guardian.intercambioMesh(
            payloadDueno, NodoCopias.MODO_MESH_ENDPOINT
        )
        dueno.intercambioMesh(payloadGuardian, NodoCopias.MODO_MESH_ENDPOINT)
        assertEquals(1, guardian.estadoVisible().partesGuardadas)
        assertTrue(dueno.estadoVisible().voluntariosConocidos >= 1)

        // Modo apagado: ni tabla ni sobres.
        assertEquals(null, dueno.intercambioMesh(null, NodoCopias.MODO_MESH_OFF))
    }

    @Test
    fun trabajoPeriodicoSinConsentimientoNiCopiaNoHaceNada() {
        val red = Red()
        val nodo = nodo(red)
        val estado = nodo.trabajoPeriodico(forzar = true)
        assertFalse(estado.guardandoPartes)
        assertEquals(0, estado.partesGuardadas)
        assertEquals(0, estado.voluntariosConocidos)
        assertEquals(null, estado.copiaPropia)
    }
}
