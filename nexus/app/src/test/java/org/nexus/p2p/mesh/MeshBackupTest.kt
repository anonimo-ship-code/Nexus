package org.nexus.p2p.mesh

import java.io.DataInputStream
import java.io.DataOutputStream
import java.net.ServerSocket
import java.net.Socket
import java.util.concurrent.atomic.AtomicInteger
import org.junit.Assert.assertEquals
import org.junit.Test

/**
 * Fase 7F en la malla: el intercambio de copias solo pasa si los dos
 * moviles lo anuncian en el HELLO. Con un movil viejo la sesion v2 de
 * siempre termina igual i no se le manda nada k no entienda.
 */
class MeshBackupTest {
    private var ahora = 1_900_000_000_000L
    private val reloj: () -> Long = { ahora }

    private fun meet(a: MeshNode, b: MeshNode) {
        ServerSocket(0).use { server ->
            val peer = Thread {
                server.accept().use { s ->
                    b.session(
                        DataInputStream(s.getInputStream().buffered()),
                        DataOutputStream(s.getOutputStream().buffered())
                    )
                }
            }
            peer.start()
            Socket("127.0.0.1", server.localPort).use { s ->
                s.soTimeout = 5000
                a.session(
                    DataInputStream(s.getInputStream().buffered()),
                    DataOutputStream(s.getOutputStream().buffered())
                )
            }
            peer.join(5000)
        }
    }

    @Test
    fun bothSidesExchangeBackupPayloadsWhenBothAnnounceIt() {
        val llamadasA = AtomicInteger(0)
        val llamadasB = AtomicInteger(0)
        val a = MeshNode({ emptyList() }, { true }, reloj)
        val b = MeshNode({ emptyList() }, { true }, reloj)
        a.backupExchange = { payload ->
            llamadasA.incrementAndGet()
            if (payload == null) "resumen-a".toByteArray() else "respuesta-a".toByteArray()
        }
        b.backupExchange = { payload ->
            llamadasB.incrementAndGet()
            if (payload == null) "resumen-b".toByteArray() else "respuesta-b".toByteArray()
        }
        meet(a, b)
        // Primera ronda con null, segunda con lo del otro, tercera procesando.
        assertEquals(3, llamadasA.get())
        assertEquals(3, llamadasB.get())
    }

    @Test
    fun oldPeerWithoutCapabilityGetsPlainV2Session() {
        val llamadas = AtomicInteger(0)
        val nuevo = MeshNode({ emptyList() }, { true }, reloj)
        val viejo = MeshNode({ emptyList() }, { true }, reloj)
        nuevo.backupExchange = { llamadas.incrementAndGet(); "copias".toByteArray() }
        // El viejo no anuncia la capacidad: no se le manda ningun frame extra.
        meet(nuevo, viejo)
        assertEquals(0, llamadas.get())
    }
}
