package org.nexus.p2p.transport

/**
 * Resultado esplicito de procesar un frame que entra (fase 1C).
 * Solo [AcceptedPersisted] y [Duplicate] se pueden confirmar con ACK positivo por TCP
 * o borrar de un relay sin pensarselo mas.
 *
 * Fase 6B: se a muebido de messaging a transport para k el modulo :relay
 * compile el rele desde fuente sin arrastrar Models ni el handshake.
 */
enum class FrameResult {
    AcceptedPersisted,
    Duplicate,
    RejectedUnknown,
    RejectedInvalid,
    RejectedExpired,
    InternalError;

    val consumed: Boolean get() = this == AcceptedPersisted || this == Duplicate
}
