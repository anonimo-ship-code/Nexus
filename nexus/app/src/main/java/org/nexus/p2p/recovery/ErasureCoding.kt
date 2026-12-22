package org.nexus.p2p.recovery

/** Codificacion de borrado tipo Reed-Solomon k-de-n sobre GF(256) (Vandermonde). Con cualkier k partes se reconstruyen los datos. */
object ErasureCoding {
    private val exp = IntArray(512)
    private val log = IntArray(256)

    init {
        var x = 1
        for (i in 0 until 255) {
            exp[i] = x
            log[x] = i
            x = x shl 1
            if (x and 0x100 != 0) x = x xor 0x11d
        }
        for (i in 255 until 512) exp[i] = exp[i - 255]
    }

    private fun mul(a: Int, b: Int) = if (a == 0 || b == 0) 0 else exp[log[a] + log[b]]
    private fun inv(a: Int): Int { require(a != 0); return exp[255 - log[a]] }

    fun shareSize(length: Int, k: Int) = (length + k - 1) / k

    /** Devuelve n partes; la parte i usa el punto de evaluacion i + 1. */
    fun encode(data: ByteArray, k: Int, n: Int): List<ByteArray> {
        require(k in 1..n && n <= 255) { "Invalid k/n." }
        val size = shareSize(data.size, k)
        val padded = data.copyOf(size * k)
        return (0 until n).map { i ->
            val x = i + 1
            val share = ByteArray(size)
            for (j in 0 until size) {
                var acc = 0
                var power = 1
                for (m in 0 until k) {
                    acc = acc xor mul(padded[m * size + j].toInt() and 0xff, power)
                    power = mul(power, x)
                }
                share[j] = acc.toByte()
            }
            share
        }
    }

    /** [shares] mapea el indice de la parte (desde 0) a sus bytes; hacen falta al menos k entradas del mismo tamaño. */
    fun decode(shares: Map<Int, ByteArray>, k: Int, length: Int): ByteArray {
        require(shares.size >= k) { "Not enough shares." }
        val chosen = shares.entries.sortedBy { it.key }.take(k)
        val size = chosen[0].value.size
        require(chosen.all { it.value.size == size }) { "Share sizes differ." }
        require(length <= size * k) { "Invalid length." }

        // Se invierte la matriz Vandermonde k x k con eliminacion de Gauss-Jordan.
        val a = Array(k) { r ->
            val x = chosen[r].key + 1
            IntArray(2 * k) { c ->
                when {
                    c < k -> { var p = 1; repeat(c) { p = mul(p, x) }; p }
                    else -> if (c - k == r) 1 else 0
                }
            }
        }
        for (col in 0 until k) {
            val pivot = (col until k).firstOrNull { a[it][col] != 0 } ?: error("Singular matrix.")
            val tmp = a[col]; a[col] = a[pivot]; a[pivot] = tmp
            val scale = inv(a[col][col])
            for (c in 0 until 2 * k) a[col][c] = mul(a[col][c], scale)
            for (r in 0 until k) if (r != col && a[r][col] != 0) {
                val f = a[r][col]
                for (c in 0 until 2 * k) a[r][c] = a[r][c] xor mul(f, a[col][c])
            }
        }
        val out = ByteArray(size * k)
        for (m in 0 until k) for (j in 0 until size) {
            var acc = 0
            for (r in 0 until k) acc = acc xor mul(a[m][k + r], chosen[r].value[j].toInt() and 0xff)
            out[m * size + j] = acc.toByte()
        }
        return out.copyOf(length)
    }
}
