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
                // El MSI si asepta 0.23.0 (kampos menores de 256),
                // se deja eskrito para k no dependa del global.
                msiPackageVersion = "0.23.0"
            }
            macOS {
                bundleID = "org.nexus.desktop"
                // macOS no asepta bersiones de pakete k empiezen por 0
                // (la app es 0.23.0 i el DMG petaba al konfigurar):
                // solo el pakete DMG ba komo 1.23.0, la app no kambia.
                // Kuando la app yegue a 1.0 abra k subir esto a 2.0
                // para k macOS lo bea komo aktualisasion i no komo bajar.
                dmgPackageVersion = "1.23.0"
                dmgPackageBuildVersion = "1.23.0"
            }
            linux {
                packageName = "nexus"
                debMaintainer = "Nexus"
                menuGroup = "Network"
                // El DEB tambien asepta 0.23.0 tal kual (formato Debian).
                debPackageVersion = "0.23.0"
            }
        }
    }
}
