plugins {
    id("org.jetbrains.kotlin.jvm")
    id("org.jetbrains.kotlin.plugin.compose")
    id("org.jetbrains.compose")
}

dependencies {
    implementation(project(":core"))
    implementation(compose.desktop.currentOs)
    implementation(compose.material3)
}

kotlin {
    jvmToolchain(17)
}

compose.desktop {
    application {
        mainClass = "org.nexus.desktop.gui.MainKt"
        nativeDistributions {
            // jpackage: MSI en Windows, DMG en macOS, DEB en Linux.
            // Cada instalador se tiene k construir en su propio OS (lo ace la CI matrix).
            targetFormats(
                org.jetbrains.compose.desktop.application.dsl.TargetFormat.Msi,
                org.jetbrains.compose.desktop.application.dsl.TargetFormat.Dmg,
                org.jetbrains.compose.desktop.application.dsl.TargetFormat.Deb
            )
            packageName = "Nexus"
            description = "Nexus encrypted messaging (desktop)"
        }
    }
}
