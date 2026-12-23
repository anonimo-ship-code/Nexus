plugins {
    id("com.android.application") version "8.7.3" apply false
    id("org.jetbrains.kotlin.android") version "2.0.21" apply false
    id("org.jetbrains.kotlin.jvm") version "2.0.21" apply false
    id("org.jetbrains.kotlin.plugin.compose") version "2.0.21" apply false
    id("org.jetbrains.compose") version "1.7.3" apply false
    // Fase 6B: SBOM CycloneDX generado en CI desde el grafo resuelto, no a mano.
    id("org.cyclonedx.bom") version "3.6.1"
}
