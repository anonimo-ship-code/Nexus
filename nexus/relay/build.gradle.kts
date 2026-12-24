plugins {
    id("org.jetbrains.kotlin.jvm")
}

// Fase 6B: el rele se compila en CI desde la misma fuente k usa la app, en
// su sitio, igual k el core de desktop. Solo entra lo k el rele necesita:
// el servidor, el transporte TCP, Wire, Identity i lo k estos dos usan
// (CryptoFailure de Wire, Hkdf de Identity desde la 5d3). Nada de UI ni de Android,
// asi k el JAR k sale se puede ligar al commit y ya no ay k fiarse del
// binario opaco de tools/ (k se retira cuando el artefacto este berificado).
sourceSets {
    main {
        kotlin {
            srcDirs("../app/src/main/java")
            include(
                "org/nexus/p2p/relay/**",
                "org/nexus/p2p/transport/Transport.kt",
                "org/nexus/p2p/transport/FrameResult.kt",
                "org/nexus/p2p/security/Wire.kt",
                "org/nexus/p2p/security/Identity.kt",
                "org/nexus/p2p/security/CryptoFailure.kt",
                "org/nexus/p2p/security/Hkdf.kt"
            )
        }
    }
}

dependencies {
    implementation("org.bouncycastle:bcprov-jdk18on:1.87")
}

kotlin {
    jvmToolchain(17)
}

// Fat-jar ejecutable: java -jar nexus-relay.jar [port] [directory] [relayId]
// Se quitan las firmas de Bouncy Castle (META-INF/*.SF|*.DSA|*.RSA) por k al
// reempaquetar ya no balen y la JVM rechazaria el JAR. Orden y fechas fijos
// para k dos compilaciones del mismo commit den el mismo hash.
tasks.register<Jar>("relayJar") {
    archiveFileName.set("nexus-relay.jar")
    manifest {
        attributes["Main-Class"] = "org.nexus.p2p.relay.RelayMainKt"
    }
    duplicatesStrategy = DuplicatesStrategy.EXCLUDE
    isPreserveFileTimestamps = false
    isReproducibleFileOrder = true
    from(sourceSets.main.get().output)
    dependsOn(configurations.runtimeClasspath)
    from({
        configurations.runtimeClasspath.get()
            .filter { it.name.endsWith(".jar") }
            .map { zipTree(it) }
    }) {
        exclude("META-INF/*.SF", "META-INF/*.DSA", "META-INF/*.RSA", "META-INF/MANIFEST.MF")
    }
}
