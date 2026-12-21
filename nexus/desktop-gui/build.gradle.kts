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
            // jpackage: MSI on Windows, DMG on macOS, DEB on Linux.
            // Each installer must be built on its own OS (CI matrix does).
            targetFormats(
                org.jetbrains.compose.desktop.application.dsl.TargetFormat.Msi,
                org.jetbrains.compose.desktop.application.dsl.TargetFormat.Dmg,
                org.jetbrains.compose.desktop.application.dsl.TargetFormat.Deb
            )
            packageName = "Nexus"
            packageVersion = "0.1.0"
            description = "Nexus encrypted messaging (desktop)"
        }
    }
}
