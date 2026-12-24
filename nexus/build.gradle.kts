plugins {
    id("com.android.application") version "8.13.2" apply false
    id("org.jetbrains.kotlin.android") version "2.4.20" apply false
    id("org.jetbrains.kotlin.jvm") version "2.4.20" apply false
    id("org.jetbrains.kotlin.plugin.compose") version "2.4.20" apply false
    id("org.jetbrains.compose") version "1.12.2" apply false
    // Fase 6B: SBOM CycloneDX generado en CI desde el grafo resuelto, no a mano.
    id("org.cyclonedx.bom") version "3.6.1"
}

// Cierre 6B: bloqueo de dependencias en todos los modulos. Ojo, esto solo
// se commitea junto a los gradle.lockfile generados i rebisados, k sin
// ellos Gradle no sabe k versiones fijar i el CI peta.
allprojects {
    dependencyLocking {
        lockAllConfigurations()
    }
}
