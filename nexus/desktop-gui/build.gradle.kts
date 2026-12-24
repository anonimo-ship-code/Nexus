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
            packageVersion = "0.23.0"
            description = "Nexus encrypted messaging (desktop)"
            // Fase D5b: instaladores MSI/DMG/DEB desde CI, cada uno en su
            // OS. Sin firma de instalador todabia (eso es D6 i cuesta
            // dinero): SmartScreen i Gatekeeper avisaran la primera bez.
            windows {
                menuGroup = "Nexus"
                // UUID fijo del MSI: si cambia, Windows lo trata como otra
                // app i no actualiza encima. No tocarlo a la ligera.
                upgradeUuid = "7f3a2c41-9b6d-4e58-a1c2-5d8f0b3e6a94"
            }
            macOS {
                bundleID = "org.nexus.desktop"
            }
            linux {
                packageName = "nexus"
                debMaintainer = "Nexus"
                menuGroup = "Network"
            }
        }
    }
}
