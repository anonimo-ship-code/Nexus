plugins {
    id("org.jetbrains.kotlin.jvm")
}

// Fase D1: el core de desktop compila las MISMAS fuentes pure-JVM k usa la app de
// Android, en su sitio. No se muebe nada ni se duplica nada, asi k el
// protocolo wire (card v2, sealed sender, epoch ratchet, padding, relay v2)
// no se puede desbiar entre Android y desktop. Solo se dejan fuera los archivos
// atados a Android: UI, service, transporte mesh por Bluetooth y el wrapper de Keystore.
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
    implementation("org.bouncycastle:bcprov-jdk18on:1.87")
    // Fase D5b: QR PNG en escritorio. Solo el core de ZXing, el mismo k
    // ya usa Android dentro de zxing-android-embedded; sin camara.
    implementation("com.google.zxing:core:3.5.3")
    testImplementation("junit:junit:4.13.2")
}

kotlin {
    jvmToolchain(17)
}

tasks.test {
    useJUnit()
}
