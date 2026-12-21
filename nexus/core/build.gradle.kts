plugins {
    id("org.jetbrains.kotlin.jvm")
}

// Phase D1: the desktop core compiles the SAME pure-JVM sources the Android
// app uses, in place. Nothing is moved and nothing is duplicated, so the
// wire protocol (card v2, sealed sender, epoch ratchet, padding, relay v2)
// cannot drift between Android and desktop. Only Android-bound files are
// left out: UI, service, Bluetooth mesh transport and the Keystore wrapper.
sourceSets {
    main {
        kotlin {
            srcDirs("../app/src/main/java", "src/main/kotlin")
            include(
                "org/nexus/p2p/security/**",
                "org/nexus/p2p/session/**",
                "org/nexus/p2p/messaging/**",
                "org/nexus/p2p/domain/**",
                "org/nexus/p2p/transport/**",
                "org/nexus/p2p/mesh/**",
                "org/nexus/p2p/recovery/**",
                "org/nexus/p2p/relay/**",
                "org/nexus/p2p/storage/Vault.kt",
                "org/nexus/desktop/**"
            )
        }
    }
}

dependencies {
    implementation("org.bouncycastle:bcprov-jdk18on:1.86")
    testImplementation("junit:junit:4.13.2")
}

kotlin {
    jvmToolchain(17)
}

tasks.test {
    useJUnit()
}
