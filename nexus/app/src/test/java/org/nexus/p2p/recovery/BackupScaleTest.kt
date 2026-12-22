package org.nexus.p2p.recovery

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.nexus.p2p.security.LocalIdentity

class BackupScaleTest {
    private val pow = 8
    private val fast = 1 shl 10
    private val phrase = "ABCD-EFGH-JKMN-PQRS-TVWX-YZ23"
    private var ahora = 1_800_000_000_000L

    private fun tabla() = BackupTable(reloj = { ahora }, powBits = pow)

    private fun anuncio(identidad: LocalIdentity): ByteArray =
        EntradasTabla.anuncio(
            identidad, ByteArray(32) { (it + 1).toByte() },
            listOf("rele.ejemplo:7777"), 128L * 1024 * 1024, ahora, powBits = pow
        )

    private fun claves(password: String) = DistributedBackup.deriveCopyKeys(phrase, password, fast)

    private fun copiaCreada(password: String): DistributedBackup.Created =
        DistributedBackup.create(ByteArray(5000) { (it * 7).toByte() }, phrase, password,
            epoch = 1, scryptN = fast)

    /** GUARDA valido de [guardian] para la parte [indice] de la franja 0, con token del dueño. */
    private fun guarda(
        guardian: LocalIdentity,
        claves: DistributedBackup.CopyKeys,
        creada: DistributedBackup.Created,
        indice: Int
    ): ByteArray {
        val parte = DistributedBackup.parsePart(creada.parts[indice])!!
        val token = EntradasTabla.tokenColocacion(
            claves, DistributedBackup.userNumber(guardian.signingPublicKey),
            creada.epoch, 0, indice, parte.partHash, ahora + EntradasTabla.TTL_GUARDA_MS
        )
        return EntradasTabla.guarda(
            guardian, creada.copyNumber, claves.ownerPublicKey, creada.epoch, 0, indice,
            parte.partHash, DistributedBackup.PART_BYTES, token, ahora, powBits = pow
        )
    }

    /**
     * Busca una contraseña cuya copia caiga dentro o fuera de mi trozo, para
     * no depender de numeros sacados a mano: la derivacion es determinista,
     * asi k siempre sale la misma.
     */
    private fun buscarPassword(relevante: Boolean, bits: Int, miNumero: ByteArray): String {
        for (i in 0 until 500) {
            val password = "clave$i"
            val claves = claves(password)
            val es = TroceadoTabla.esRelevante(claves.copyNumber, miNumero, emptyList(), bits)
            claves.wipe()
            if (es == relevante) return password
        }
        error("No se encontro copia para el trozo pedido.")
    }

    // ------------------------------------------------------------- troceado

    @Test
    fun prefijoEsDeterministaYBitABit() {
        // 10100000 11110000 seguido de ceros.
        val numero = ByteArray(16)
        numero[0] = 0b10100000.toByte()
        numero[1] = 0b11110000.toByte()
        assertEquals(0, TroceadoTabla.prefijoDe(numero, 0))
        assertEquals(1, TroceadoTabla.prefijoDe(numero, 1))
        assertEquals(0b10, TroceadoTabla.prefijoDe(numero, 2))
        assertEquals(0b101, TroceadoTabla.prefijoDe(numero, 3))
        assertEquals(0b10100000, TroceadoTabla.prefijoDe(numero, 8))
        assertEquals(0b101000001111, TroceadoTabla.prefijoDe(numero, 12))
        // Mismo numero i mismos bits, mismo prefijo siempre.
        assertEquals(
            TroceadoTabla.prefijoDe(numero, 12),
            TroceadoTabla.prefijoDe(numero.copyOf(), 12)
        )
        // Con 0 bits todo el mundo comparte trozo: tabla completa.
        assertEquals(
            TroceadoTabla.prefijoDe(ByteArray(16) { 0xff.toByte() }, 0),
            TroceadoTabla.prefijoDe(ByteArray(16), 0)
        )
    }

    @Test(expected = IllegalArgumentException::class)
    fun prefijoConBitsAbsurdosFalla() {
        TroceadoTabla.prefijoDe(ByteArray(16), 31)
    }

    @Test
    fun bitsParaCreceConLaTablaYtieneTope() {
        assertEquals(0, TroceadoTabla.bitsPara(0))
        assertEquals(0, TroceadoTabla.bitsPara(TroceadoTabla.ENTRADAS_POR_TROZO))
        assertEquals(1, TroceadoTabla.bitsPara(TroceadoTabla.ENTRADAS_POR_TROZO + 1))
        assertEquals(1, TroceadoTabla.bitsPara(2 * TroceadoTabla.ENTRADAS_POR_TROZO))
        assertEquals(2, TroceadoTabla.bitsPara(2 * TroceadoTabla.ENTRADAS_POR_TROZO + 1))
        // La tabla de la 7B topa en 250000 entradas: con 4 bits caben.
        assertEquals(4, TroceadoTabla.bitsPara(250_000))
        assertEquals(TroceadoTabla.MAX_BITS, TroceadoTabla.bitsPara(Int.MAX_VALUE))
        // Monotono: al crecer la tabla los bits nunca bajan.
        var anterior = 0
        for (total in listOf(0, 100, 16_384, 16_385, 50_000, 250_000, 10_000_000)) {
            val bits = TroceadoTabla.bitsPara(total)
            assertTrue(bits >= anterior)
            anterior = bits
        }
    }

    @Test
    fun relevanciaPropioSiempreAjenoSegunTrozo() {
        // Mi numero empieza por 10; bits=2, mi trozo es el 0b10.
        val miNumero = ByteArray(16)
        miNumero[0] = 0b10000000.toByte()
        val deMiTrozo = ByteArray(16)
        deMiTrozo[0] = 0b10111111.toByte()
        val deOtroTrozo = ByteArray(16)
        deOtroTrozo[0] = 0b01111111.toByte()

        // Con bits=0 todo relevante, como en la 7F.
        assertTrue(TroceadoTabla.esRelevante(deOtroTrozo, miNumero, emptyList(), 0))
        // Ajeno de mi trozo si, ajeno de otro trozo no.
        assertTrue(TroceadoTabla.esRelevante(deMiTrozo, miNumero, emptyList(), 2))
        assertFalse(TroceadoTabla.esRelevante(deOtroTrozo, miNumero, emptyList(), 2))
        // Lo propio siempre, aunque caiga en otro trozo.
        assertTrue(
            TroceadoTabla.esRelevante(deOtroTrozo, miNumero, listOf(deOtroTrozo.copyOf()), 2)
        )
        // Determinista: repetir da lo mismo.
        assertEquals(
            TroceadoTabla.esRelevante(deMiTrozo, miNumero, emptyList(), 2),
            TroceadoTabla.esRelevante(deMiTrozo.copyOf(), miNumero.copyOf(), emptyList(), 2)
        )
    }

    // ----------------------------------------------- sincronizacion parcial

    @Test
    fun sincronizacionParcialConvergeEnLoRelevanteYdescartaLoDemas() {
        val bits = 1
        val miNumero = ByteArray(16) // Mi trozo con 1 bit es el 0.
        val passwordRelevante = buscarPassword(true, bits, miNumero)
        val passwordIrrelevante = buscarPassword(false, bits, miNumero)
        val clavesRelevante = claves(passwordRelevante)
        val clavesIrrelevante = claves(passwordIrrelevante)
        val creadaRelevante = copiaCreada(passwordRelevante)
        val creadaIrrelevante = copiaCreada(passwordIrrelevante)

        // Tabla remota completa, estilo 7F: las dos copias i dos voluntarios.
        val guardian = LocalIdentity.generate()
        val remota = tabla()
        remota.agregar(anuncio(guardian))
        remota.agregar(anuncio(LocalIdentity.generate()))
        remota.agregar(
            EntradasTabla.manifiesto(clavesRelevante, creadaRelevante.manifest, ahora, powBits = pow)
        )
        remota.agregar(guarda(guardian, clavesRelevante, creadaRelevante, 0))
        remota.agregar(
            EntradasTabla.manifiesto(
                clavesIrrelevante, creadaIrrelevante.manifest, ahora, powBits = pow
            )
        )
        assertEquals(5, remota.cantidad)

        // Yo, con troceado, me quedo solo lo relevante: los dos anuncios
        // (no se trocean), el manifiesto i el guarda de mi trozo.
        val local = tabla()
        val nuevas = SincronizacionParcial.recibirEnTabla(
            local, remota.entradasRaw(), miNumero, emptyList(), bits, ahora, pow
        )
        assertEquals(4, nuevas)
        assertEquals(4, local.cantidad)
        assertNotNull(local.manifiestoDe(creadaRelevante.copyNumber))
        assertNull(local.manifiestoDe(creadaIrrelevante.copyNumber))
        assertEquals(1, local.copiasConocidas().size)
        assertTrue(local.copiasConocidas()[0].contentEquals(creadaRelevante.copyNumber))
        assertEquals(2, local.voluntarios().size)
        assertEquals(1, local.replicasDe(creadaRelevante.copyNumber, creadaRelevante.epoch, 0, 0))
        // Lo guardado es exactamente el filtro de lo remoto: convergencia.
        val esperado = SincronizacionParcial.filtrarRelevantes(
            remota.entradasRaw(), miNumero, emptyList(), bits, ahora, pow
        ).map { it.toList() }.toSet()
        assertEquals(esperado, local.entradasRaw().map { it.toList() }.toSet())
        // Repetir la sincronizacion no mueve nada.
        assertEquals(
            0,
            SincronizacionParcial.recibirEnTabla(
                local, remota.entradasRaw(), miNumero, emptyList(), bits, ahora, pow
            )
        )

        // Si la copia irrelevante pasa a ser propia (guardo una parte suya),
        // la siguiente sincronizacion la trae entera.
        val nuevasPropia = SincronizacionParcial.recibirEnTabla(
            local, remota.entradasRaw(), miNumero,
            listOf(creadaIrrelevante.copyNumber), bits, ahora, pow
        )
        assertEquals(1, nuevasPropia)
        assertNotNull(local.manifiestoDe(creadaIrrelevante.copyNumber))
        assertEquals(remota.cantidad, local.cantidad)

        clavesRelevante.wipe()
        clavesIrrelevante.wipe()
    }

    @Test
    fun sincronizacionSinTrocearEsLaDeLa7F() {
        val claves = claves("clave")
        val creada = copiaCreada("clave")
        val remota = tabla()
        remota.agregar(anuncio(LocalIdentity.generate()))
        remota.agregar(EntradasTabla.manifiesto(claves, creada.manifest, ahora, powBits = pow))

        // Con bits=0 entra todo, i lo k mando a un 7F es todo lo k guardo.
        val local = tabla()
        val nuevas = SincronizacionParcial.recibirEnTabla(
            local, remota.entradasRaw(), ByteArray(16), emptyList(), 0, ahora, pow
        )
        assertEquals(remota.cantidad, nuevas)
        assertEquals(
            remota.entradasRaw().map { it.toList() },
            local.entradasRaw().map { it.toList() }
        )
        assertEquals(
            remota.cantidad,
            SincronizacionParcial.entradasParaEnviar(
                remota, ByteArray(16), emptyList(), 0, ahora, pow
            ).size
        )
        // Entrada basura: el filtro la descarta i no entra.
        assertEquals(
            0,
            SincronizacionParcial.recibirEnTabla(
                local, listOf(ByteArray(200) { 7 }), ByteArray(16), emptyList(), 0, ahora, pow
            )
        )
        claves.wipe()
    }

    // -------------------------------------------------------------- limitador

    @Test
    fun limitadorPermiteCortaYreponeTrasLaVentana() {
        val limitador = LimitadorPorOrigen(maxPorVentana = 3, ventanaMs = 1000)
        assertEquals(3, limitador.restantes("rele.ejemplo:7777", 0))
        assertTrue(limitador.permitir("rele.ejemplo:7777", 0))
        assertTrue(limitador.permitir("rele.ejemplo:7777", 100))
        assertEquals(1, limitador.restantes("rele.ejemplo:7777", 100))
        // Restantes no gasta: preguntar dos veces da lo mismo.
        assertEquals(1, limitador.restantes("rele.ejemplo:7777", 100))
        assertTrue(limitador.permitir("rele.ejemplo:7777", 200))
        // Cupo agotado: corta, i seguir intentandolo no gasta nada.
        assertFalse(limitador.permitir("rele.ejemplo:7777", 300))
        assertFalse(limitador.permitir("rele.ejemplo:7777", 999))
        assertEquals(0, limitador.restantes("rele.ejemplo:7777", 999))
        // Otra clave tiene su propio cupo.
        assertTrue(limitador.permitir("192.0.2.1", 300))
        assertEquals(2, limitador.restantes("192.0.2.1", 300))
        // Al salir el primer uso de la ventana deslizante se repone un hueco.
        assertTrue(limitador.permitir("rele.ejemplo:7777", 1000))
        assertFalse(limitador.permitir("rele.ejemplo:7777", 1000))
        assertTrue(limitador.permitir("rele.ejemplo:7777", 1100))
        // Pasada la ventana entera, cupo completo otra vez.
        assertEquals(3, limitador.restantes("rele.ejemplo:7777", 5000))
    }

    @Test
    fun limitadorAcotaLaMemoriaDeClaves() {
        val limitador = LimitadorPorOrigen(maxPorVentana = 1, ventanaMs = 10_000, maxClaves = 4)
        // Preguntar por una clave desconocida no la crea.
        assertEquals(1, limitador.restantes("nadie", 0))
        assertEquals(0, limitador.clavesGuardadas)
        // Rotar claves sin parar no hace crecer la memoria mas alla del tope.
        repeat(100) { i ->
            assertTrue(limitador.permitir("origen-$i", 0))
            assertTrue(limitador.clavesGuardadas <= 4)
        }
        assertEquals(4, limitador.clavesGuardadas)
        // Las claves con la ventana pasada se purgan antes de echar a nadie.
        val otro = LimitadorPorOrigen(maxPorVentana = 1, ventanaMs = 1000, maxClaves = 2)
        assertTrue(otro.permitir("a", 0))
        assertTrue(otro.permitir("b", 0))
        assertEquals(2, otro.clavesGuardadas)
        assertTrue(otro.permitir("c", 2000))
        assertEquals(1, otro.clavesGuardadas)
    }

    // ------------------------------------------------------------- antiguedad

    @Test
    fun antiguedadPesoYlimitesMonotonosConTope() {
        val dia = AntiguedadGuardian.DIA_MS
        // Identidad nueva: peso 0 i grifo de partes nuevas casi cerrado.
        assertEquals(0, AntiguedadGuardian.peso(ahora, ahora))
        assertEquals(0, AntiguedadGuardian.peso(ahora, ahora + 23 * 3600 * 1000L))
        assertEquals(1, AntiguedadGuardian.maxPartesNuevas(ahora, ahora))
        assertEquals(1, AntiguedadGuardian.maxPartesNuevas(ahora, ahora + 23 * 3600 * 1000L))
        // Sube con los dias.
        assertEquals(10, AntiguedadGuardian.peso(ahora, ahora + dia))
        assertEquals(2, AntiguedadGuardian.maxPartesNuevas(ahora, ahora + dia))
        assertEquals(70, AntiguedadGuardian.peso(ahora, ahora + 7 * dia))
        assertEquals(8, AntiguedadGuardian.maxPartesNuevas(ahora, ahora + 7 * dia))
        // Topes: esperar mas no da ventaja infinita.
        assertEquals(
            AntiguedadGuardian.PESO_MAXIMO, AntiguedadGuardian.peso(ahora, ahora + 10 * dia)
        )
        assertEquals(
            AntiguedadGuardian.PESO_MAXIMO, AntiguedadGuardian.peso(ahora, ahora + 365 * dia)
        )
        assertEquals(
            AntiguedadGuardian.MAX_PARTES_NUEVAS,
            AntiguedadGuardian.maxPartesNuevas(ahora, ahora + 11 * dia)
        )
        assertEquals(
            AntiguedadGuardian.MAX_PARTES_NUEVAS,
            AntiguedadGuardian.maxPartesNuevas(ahora, ahora + 365 * dia)
        )
        // Monotono dia a dia, i primera vez en el futuro cuenta como nuevo.
        var pesoAnterior = -1
        var partesAnterior = -1
        for (dias in 0..30) {
            val peso = AntiguedadGuardian.peso(ahora, ahora + dias * dia)
            val partes = AntiguedadGuardian.maxPartesNuevas(ahora, ahora + dias * dia)
            assertTrue(peso >= pesoAnterior)
            assertTrue(partes >= partesAnterior)
            pesoAnterior = peso
            partesAnterior = partes
        }
        assertEquals(0, AntiguedadGuardian.peso(ahora + dia, ahora))
        assertEquals(1, AntiguedadGuardian.maxPartesNuevas(ahora + dia, ahora))
    }

    // ---------------------------------------------------------------- metricas

    @Test
    fun metricasConTablaPoblada() {
        val claves = claves("clave")
        val creada = copiaCreada("clave")
        val tabla = tabla()
        tabla.agregar(EntradasTabla.manifiesto(claves, creada.manifest, ahora, powBits = pow))
        // Una persona por indice de la franja 0, i dos mas para el indice 0:
        // el indice 0 llega a 3 replicas i los demas se quedan en 1.
        for (indice in 0 until DistributedBackup.N) {
            val guardian = LocalIdentity.generate()
            tabla.agregar(anuncio(guardian))
            tabla.agregar(guarda(guardian, claves, creada, indice))
        }
        repeat(2) {
            val guardian = LocalIdentity.generate()
            tabla.agregar(anuncio(guardian))
            tabla.agregar(guarda(guardian, claves, creada, 0))
        }

        val salud = MetricasSalud.calcular(
            tabla, creada.copyNumber,
            partesGuardadas = 5, bytesGuardados = 12_345,
            ultimaSincronizacion = ahora - 1000, ahora = ahora
        )
        assertEquals(14, salud.voluntarios)
        assertEquals(1, salud.copiasConocidas)
        // El minimo manda: la parte mas floja tiene 1 replica, no la media.
        assertEquals(1, salud.replicasMiCopia)
        assertEquals(11, salud.partesBajoMinimo)
        assertEquals(5, salud.partesGuardadas)
        assertEquals(12_345L, salud.bytesGuardados)
        assertEquals(ahora - 1000, salud.ultimaSincronizacion)

        // Sin copia propia no ay replicas ni partes bajo minimo k enseñar,
        // pero los voluntarios i copias de la tabla se siguen viendo.
        val sinCopia = MetricasSalud.calcular(tabla, null, 0, 0, 0, ahora)
        assertEquals(14, sinCopia.voluntarios)
        assertEquals(1, sinCopia.copiasConocidas)
        assertEquals(0, sinCopia.replicasMiCopia)
        assertEquals(0, sinCopia.partesBajoMinimo)
        assertEquals(0L, sinCopia.ultimaSincronizacion)
        claves.wipe()
    }

    @Test
    fun metricasConTablaVacia() {
        val salud = MetricasSalud.calcular(tabla(), ByteArray(16), -1, -1, ahora + 1000, ahora)
        assertEquals(0, salud.voluntarios)
        assertEquals(0, salud.copiasConocidas)
        assertEquals(0, salud.replicasMiCopia)
        assertEquals(0, salud.partesBajoMinimo)
        // Valores absurdos del llamante se acotan, no se enseñan tal cual.
        assertEquals(0, salud.partesGuardadas)
        assertEquals(0L, salud.bytesGuardados)
        assertEquals(ahora, salud.ultimaSincronizacion)
    }
}
