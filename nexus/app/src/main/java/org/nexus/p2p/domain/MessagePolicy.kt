package org.nexus.p2p.domain

data class MessagePolicy(
    val mandatorySessionRekeyDays: Int = 7,
    val relayTtlHours: Int = 24,
    val distributedRecoveryThreshold: Int = 3,
    val distributedRecoveryShares: Int = 5
) {
    init {
        require(mandatorySessionRekeyDays in 1..7)
        require(relayTtlHours in 1..168)
        require(distributedRecoveryThreshold in 2..distributedRecoveryShares)
    }
}

