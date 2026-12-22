package org.nexus.p2p.recovery

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.nexus.p2p.security.LocalIdentity

class BackupTableTest {
    private val pow = 8
    private val fast = 1 shl 10
    private val phrase = "ABCD-EFGH-JKMN-PQRS-TVWX-YZ23"
    private var ahora = 1_800_000_000_000L

    private fun tabla(
        maxBytes: Long = BackupTable.MAX_TABLA_BYTES,
        maxGuardaPorUsuario: Int = 16_384,
        powBits: Int = pow
    ) = BackupTable(reloj = { ahora }, maxBytes = maxBytes,
        maxGuardaPorUsuario = maxGuardaPorUsuario, powBits = powBits)

    private fun anuncio(identidad: LocalIdentity, cuota: Long = 128L * 1024 * 1024): ByteArray =
        EntradasTabla.anuncio(
            identidad, ByteArray(32) { (it + 1).toByte() },
            listOf("rele.ejemplo:7777"), cuota, ahora, powBits = pow
        )

    private fun claves() = DistributedBackup.deriveCopyKeys(phrase, "clave", fast)

    private fun copiaCreada(): DistributedBackup.Created =
        DistributedBackup.create(ByteArray(5000) { (it * 7).toByte() }, phrase, "clave",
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

    @Test
    fun anuncioValidoSeVeComoVoluntario() {
        val tabla = tabla()
        val identidad = LocalIdentity.generate()
        assertTrue(tabla.agregar(anuncio(identidad)))
        val numero = DistributedBackup.userNumber(identidad.signingPublicKey)
        val visto = tabla.anuncioDe(numero)
        assertNotNull(visto)
        assertEquals(listOf("rele.ejemplo:7777"), visto!!.reles)
        assertEquals(128L * 1024 * 1024, visto.cuotaBytes)
        assertEquals(1, tabla.voluntarios().size)
        assertEquals(ahora, tabla.primeraVezVisto(numero))
        // Repetido no entra dos veces.
        assertFalse(tabla.agregar(anuncio(identidad)))
        assertEquals(1, tabla.cantidad)
    }

    @Test
    fun entradaFalsificadaSeRechaza() {
        val tabla = tabla()
        val identidad = LocalIdentity.generate()
        val raw = anuncio(identidad)
        // Tocar la firma: ya no verifica i no entra.
        val tocada = raw.copyOf()
        tocada[tocada.size - 1] = (tocada[tocada.size - 1].toInt() xor 1).toByte()
        assertFalse(tabla.agregar(tocada))
        // Tocar el contenido firmado tampoco cuela.
        val tocada2 = raw.copyOf()
        tocada2[60] = (tocada2[60].toInt() xor 1).toByte()
        assertFalse(tabla.agregar(tocada2))
        assertEquals(0, tabla.cantidad)
        assertTrue(tabla.agregar(raw))
    }

    @Test
    fun guardaSinTokenDelDuenoSeRechaza() {
        val tabla = tabla()
        val guardian = LocalIdentity.generate()
        val otro = LocalIdentity.generate()
        val claves = claves()
        val creada = copiaCreada()
        tabla.agregar(anuncio(guardian))
        // Token emitido para otro guardian: este no puede usarlo.
        val parte = DistributedBackup.parsePart(creada.parts[0])!!
        val tokenAjeno = EntradasTabla.tokenColocacion(
            claves, DistributedBackup.userNumber(otro.signingPublicKey),
            creada.epoch, 0, 0, parte.partHash, ahora + EntradasTabla.TTL_GUARDA_MS
        )
        val conTokenAjeno = EntradasTabla.guarda(
            guardian, creada.copyNumber, claves.ownerPublicKey, creada.epoch, 0, 0,
            parte.partHash, DistributedBackup.PART_BYTES, tokenAjeno, ahora, powBits = pow
        )
        assertFalse(tabla.agregar(conTokenAjeno))
        // Token para otra parte distinta tampoco vale para esta.
        val tokenOtraParte = EntradasTabla.tokenColocacion(
            claves, DistributedBackup.userNumber(guardian.signingPublicKey),
            creada.epoch, 0, 1,
            DistributedBackup.parsePart(creada.parts[1])!!.partHash,
            ahora + EntradasTabla.TTL_GUARDA_MS
        )
        val conTokenOtraParte = EntradasTabla.guarda(
            guardian, creada.copyNumber, claves.ownerPublicKey, creada.epoch, 0, 0,
            parte.partHash, DistributedBackup.PART_BYTES, tokenOtraParte, ahora, powBits = pow
        )
        assertFalse(tabla.agregar(conTokenOtraParte))
        // Con su token bueno si entra i cuenta como replica.
        assertTrue(tabla.agregar(guarda(guardian, claves, creada, 0)))
        assertEquals(1, tabla.replicasDe(creada.copyNumber, creada.epoch, 0, 0))
        claves.wipe()
    }

    @Test
    fun guardaSinAnuncioVigenteNoCuentaComoReplica() {
        val tabla = tabla()
        val guardian = LocalIdentity.generate()
        val claves = claves()
        val creada = copiaCreada()
        // El GUARDA es valido i se guarda, pero sin anuncio no es replica viva.
        assertTrue(tabla.agregar(guarda(guardian, claves, creada, 0)))
        assertEquals(0, tabla.replicasDe(creada.copyNumber, creada.epoch, 0, 0))
        tabla.agregar(anuncio(guardian))
        assertEquals(1, tabla.replicasDe(creada.copyNumber, creada.epoch, 0, 0))
        claves.wipe()
    }

    @Test
    fun caducadasSeRechazanISePurgan() {
        val tabla = tabla()
        val identidad = LocalIdentity.generate()
        val corto = EntradasTabla.anuncio(
            identidad, ByteArray(32) { (it + 1).toByte() }, listOf("rele.ejemplo:7777"),
            1024, ahora, ttlMs = 1000, powBits = pow
        )
        assertTrue(tabla.agregar(corto))
        ahora += 2000
        // Ya caducado: ni se ve ni vuelve a entrar, i la purga lo saca.
        assertTrue(tabla.voluntarios().isEmpty())
        assertFalse(tabla.agregar(corto))
        assertEquals(1, tabla.purgarCaducadas())
        assertEquals(0, tabla.cantidad)
    }

    @Test
    fun fusionEsIdempotenteIConmutativa() {
        val a = LocalIdentity.generate()
        val b = LocalIdentity.generate()
        val c = LocalIdentity.generate()
        val entradas = listOf(anuncio(a), anuncio(b), anuncio(c))
        val tabla1 = tabla()
        val tabla2 = tabla()
        assertEquals(3, tabla1.fusionar(entradas))
        assertEquals(3, tabla2.fusionar(entradas.reversed()))
        // Mismo conjunto, mismo resultado, de igual el orden de llegada.
        assertEquals(tabla1.entradasRaw().map { it.toList() }, tabla2.entradasRaw().map { it.toList() })
        // Fusionar otra vez no mueve nada.
        assertEquals(0, tabla1.fusionar(entradas))
        assertEquals(0, tabla1.fusionar(tabla2))
    }

    @Test
    fun sincronizacionConvergeINoRepite() {
        val claves = claves()
        val creada = copiaCreada()
        val guardian = LocalIdentity.generate()
        val tablaA = tabla()
        val tablaB = tabla()
        tablaA.agregar(anuncio(LocalIdentity.generate()))
        tablaA.agregar(EntradasTabla.manifiesto(claves, creada.manifest, ahora, powBits = pow))
        tablaB.agregar(anuncio(guardian))
        tablaB.agregar(guarda(guardian, claves, creada, 0))
        val movidas = tablaA.sincronizarCon(tablaB)
        assertEquals(4, movidas)
        assertEquals(tablaA.entradasRaw().map { it.toList() }, tablaB.entradasRaw().map { it.toList() })
        // Ya sincronizadas: la segunda vez no viaja nada.
        assertEquals(0, tablaA.sincronizarCon(tablaB))
        claves.wipe()
    }

    @Test
    fun replicasIPartesBajoMinimo() {
        val tabla = tabla()
        val claves = claves()
        val creada = copiaCreada()
        tabla.agregar(EntradasTabla.manifiesto(claves, creada.manifest, ahora, powBits = pow))
        // Tres personas con la parte 0 i una con la parte 1.
        repeat(3) {
            val guardian = LocalIdentity.generate()
            tabla.agregar(anuncio(guardian))
            tabla.agregar(guarda(guardian, claves, creada, 0))
        }
        val guardian = LocalIdentity.generate()
        tabla.agregar(anuncio(guardian))
        tabla.agregar(guarda(guardian, claves, creada, 1))
        assertEquals(3, tabla.replicasDe(creada.copyNumber, creada.epoch, 0, 0))
        assertEquals(1, tabla.replicasDe(creada.copyNumber, creada.epoch, 0, 1))
        val bajoMinimo = tabla.partesBajoMinimo(creada.copyNumber)
        // La parte 0 cumple el minimo de 3; las otras 11 no.
        assertEquals(11, bajoMinimo.size)
        assertTrue(bajoMinimo.none { it.franja == 0 && it.indice == 0 })
        assertEquals(1, bajoMinimo.first { it.indice == 1 }.replicas)
        assertNotNull(tabla.manifiestoDe(creada.copyNumber))
        claves.wipe()
    }

    @Test
    fun unaPersonaUnaPartePorFranja() {
        val tabla = tabla()
        val claves = claves()
        val creada = copiaCreada()
        val guardian = LocalIdentity.generate()
        tabla.agregar(anuncio(guardian))
        tabla.agregar(guarda(guardian, claves, creada, 0))
        tabla.agregar(guarda(guardian, claves, creada, 1))
        // Solo le cuenta el indice menor; el otro es violacion visible, no replica.
        assertEquals(1, tabla.replicasDe(creada.copyNumber, creada.epoch, 0, 0))
        assertEquals(0, tabla.replicasDe(creada.copyNumber, creada.epoch, 0, 1))
        assertEquals(1, tabla.violaciones().size)
        assertEquals(1, tabla.violaciones()[0].indice)
        claves.wipe()
    }

    @Test
    fun liberaIRevocaQuitanReplicas() {
        val tabla = tabla()
        val claves = claves()
        val creada = copiaCreada()
        val guardian = LocalIdentity.generate()
        tabla.agregar(EntradasTabla.manifiesto(claves, creada.manifest, ahora, powBits = pow))
        tabla.agregar(anuncio(guardian))
        tabla.agregar(guarda(guardian, claves, creada, 0))
        assertEquals(1, tabla.replicasDe(creada.copyNumber, creada.epoch, 0, 0))
        // El guardian libera su parte: deja de contar al momento.
        val parte = DistributedBackup.parsePart(creada.parts[0])!!
        ahora += 1000
        tabla.agregar(
            EntradasTabla.libera(
                guardian, creada.copyNumber, creada.epoch, 0, 0, parte.partHash,
                ahora, powBits = pow
            )
        )
        assertEquals(0, tabla.replicasDe(creada.copyNumber, creada.epoch, 0, 0))
        // El dueño revoca la copia: ni manifiesto ni partes bajo minimo.
        tabla.agregar(EntradasTabla.revoca(claves, creada.epoch, ahora, powBits = pow))
        assertNull(tabla.manifiestoDe(creada.copyNumber))
        assertTrue(tabla.partesBajoMinimo(creada.copyNumber).isEmpty())
        claves.wipe()
    }

    @Test
    fun topesDeTamanoIGuardaPorUsuario() {
        // Tope de bytes: entren en el orden k entren, queda el mismo conjunto.
        val identidades = List(4) { LocalIdentity.generate() }
        val anuncios = identidades.map { anuncio(it) }
        val tabla1 = tabla(maxBytes = 700)
        val tabla2 = tabla(maxBytes = 700)
        tabla1.fusionar(anuncios)
        tabla2.fusionar(anuncios.reversed())
        assertTrue(tabla1.tamanoBytes <= 700)
        assertEquals(tabla1.entradasRaw().map { it.toList() }, tabla2.entradasRaw().map { it.toList() })

        // Tope de guardas por usuario.
        val claves = claves()
        val creada = copiaCreada()
        val guardian = LocalIdentity.generate()
        val tabla3 = tabla(maxGuardaPorUsuario = 2)
        tabla3.agregar(anuncio(guardian))
        for (indice in 0 until 3) tabla3.agregar(guarda(guardian, claves, creada, indice))
        val guardas = tabla3.entradasRaw().count {
            EntradasTabla.parse(it, ahora, pow)?.tipo == TipoEntrada.GUARDA
        }
        assertEquals(2, guardas)
        claves.wipe()
    }

    @Test
    fun pruevaDeTrabajoInsuficienteSeRechaza() {
        // Entradas echas con 8 bits no valen en una tabla k pide 20, salvo
        // casualidad de 1 entre 4096: se prueban unas pocas i alguna cae seguro.
        var rechazada = false
        for (cuota in 1L..8L) {
            val estricta = tabla(powBits = EntradasTabla.POW_BITS)
            if (!estricta.agregar(anuncio(LocalIdentity.generate(), cuota))) {
                rechazada = true
                assertEquals(0, estricta.cantidad)
                break
            }
        }
        assertTrue(rechazada)
    }

    @Test
    fun serializarIRestaurarNoResucitaCaducadas() {
        val tabla = tabla()
        val identidad = LocalIdentity.generate()
        tabla.agregar(anuncio(identidad))
        val numero = DistributedBackup.userNumber(identidad.signingPublicKey)
        val datos = tabla.serializar()
        val restaurada = BackupTable.restaurar(datos, reloj = { ahora }, powBits = pow)
        assertEquals(1, restaurada.cantidad)
        assertEquals(ahora, restaurada.primeraVezVisto(numero))
        // Dos dias despues el anuncio ya caduco: no resucita al restaurar.
        val tarde = ahora + EntradasTabla.TTL_ANUNCIO_MS + 1000
        val restauradaTarde = BackupTable.restaurar(datos, reloj = { tarde }, powBits = pow)
        assertEquals(0, restauradaTarde.cantidad)
    }
}
