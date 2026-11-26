package org.nexus.p2p.session

enum class SessionFailureReason {
    MALFORMED,
    WRONG_SESSION,
    MESSAGE_EXPIRED,
    SESSION_EXPIRED,
    REPLAY,
    TOO_FAR_AHEAD,
    BAD_SIGNATURE,
    AUTHENTICATION_FAILED
}

class SessionFailure(val reason: SessionFailureReason, cause: Throwable? = null) :
    Exception(reason.name, cause)
