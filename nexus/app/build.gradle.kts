plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
}

val nexusReleaseStoreFile = System.getenv("NEXUS_KEYSTORE_PATH")?.takeIf { it.isNotBlank() }
val nexusReleaseStorePassword = System.getenv("NEXUS_KEYSTORE_PASSWORD")?.takeIf { it.isNotBlank() }
val nexusReleaseKeyAlias = System.getenv("NEXUS_KEY_ALIAS")?.takeIf { it.isNotBlank() }
val nexusReleaseKeyPassword = System.getenv("NEXUS_KEY_PASSWORD")?.takeIf { it.isNotBlank() }
val nexusReleaseSigningConfigured =
    nexusReleaseStoreFile != null &&
    nexusReleaseStorePassword != null &&
    nexusReleaseKeyAlias != null &&
    nexusReleaseKeyPassword != null

dependencies {
    coreLibraryDesugaring("com.android.tools:desugar_jdk_libs:2.1.5")
    // API de bajo nivel: se usa directamente, sin rejistrar ni remplazar el provider de Android.
    implementation("org.bouncycastle:bcprov-jdk18on:1.86")
    implementation("com.journeyapps:zxing-android-embedded:4.3.0") // escaneo de QR (CaptureActivity) + el core de ZXing (para acer el QR)
    implementation("androidx.core:core:1.20.0")

    testImplementation("junit:junit:4.13.2")
}

android {
    namespace = "org.nexus.p2p"
    compileSdk = 35
    packaging {
        resources {
            excludes += listOf(
                "META-INF/versions/9/OSGI-INF/MANIFEST.MF",
                "META-INF/versions/9/module-info.class"
            )
        }
    }

    defaultConfig {
        applicationId = "org.nexus.p2p"
        minSdk = 23
        targetSdk = 35
        versionCode = 23
        versionName = "0.23.0-phase-d5b"
    }

    signingConfigs {
        if (nexusReleaseSigningConfigured) {
            create("release") {
                storeFile = file(nexusReleaseStoreFile!!)
                storePassword = nexusReleaseStorePassword
                keyAlias = nexusReleaseKeyAlias
                keyPassword = nexusReleaseKeyPassword
            }
        }
    }

    buildTypes {
        release {
            isMinifyEnabled = true
            isShrinkResources = true
            isDebuggable = false
            if (nexusReleaseSigningConfigured) {
                signingConfig = signingConfigs.getByName("release")
            }
            proguardFiles(
                getDefaultProguardFile("proguard-android-optimize.txt"),
                "proguard-rules.pro"
            )
        }
    }

    buildFeatures {
        buildConfig = true
    }

    // K el fallo de un test se vea entero en el log de CI: sin esto Gradle
    // solo imprime la linea del AssertionError i el mensaje (con el
    // diagnostico k mete el test) se pierde. Solo afecta a como se cuenta
    // el fallo, no a k tests corren ni a lint.
    testOptions {
        unitTests {
            all {
                it.testLogging.events("failed")
                it.testLogging.exceptionFormat =
                    org.gradle.api.tasks.testing.logging.TestExceptionFormat.FULL
                it.testLogging.showCauses = true
                it.testLogging.showStackTraces = true
                it.testLogging.showStandardStreams = true
            }
        }
    }

    compileOptions {
        isCoreLibraryDesugaringEnabled = true
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

}

// Kotlin 2.4 ya no asepta el kotlinOptions de antes con el jvmTarget
// komo texto: eso da error al konfigurar. Se pone en el bloke nuebo
// compilerOptions, kon el tipo JvmTarget de berdad, i el 17 se keda
// igual k el de compileOptions para k Java i Kotlin no se peleen.
kotlin {
    compilerOptions {
        jvmTarget.set(org.jetbrains.kotlin.gradle.dsl.JvmTarget.JVM_17)
    }
}
