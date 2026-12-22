package org.nexus.p2p.security

/**
 * Buckets gordos de tamaño para paquetes de sesion sellados (fase 5C).
 *
 * Antes de 5C el framing AEAD rellenaba el texto plano a bloques de 64 bytes, asi k
 * alguien mirando podia estimar el largo del mensaje con margen de 64 bytes. Ahora el texto
 * plano encuadrado se rellena asta un bucket de la escalera: los textos cortos i los paquetes
 * de control no se distinguen, i los mas largos solo enseñan su bucket.
 *
 * Compatibilidad: el framing es un prefijo de longitud de 4 bytes mas relleno a ceros asta
 * un multiplo de 64, i los lectores viejos ya aceptan cualquier multiplo asi, asi k
 * los clientes viejos abren paquetes 5C i 5C abre los paquetes viejos. Sin cambio de formato.
 */
object PaddingPolicy {
    private val LADDER = intArrayOf(512, 1024, 2048, 4096, 8192, 16384, 32768, 65536)

    /** Tamaño encuadrado (prefijo de longitud de 4 bytes + texto plano + relleno a ceros) para [plaintextBytes]. */
    fun bucketFor(plaintextBytes: Int): Int {
        require(plaintextBytes >= 0) { "negative plaintext size" }
        val minimum = 4 + plaintextBytes
        for (bucket in LADDER) if (minimum <= bucket) return bucket
        val step = 65536
        return ((minimum + step - 1) / step) * step
    }
}
