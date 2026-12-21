# Nexus release (R8). Reglas mínimas: solo lo que la reflexión o el
# manifiesto necesitan; el resto lo decide el análisis de alcance.

# No network, message or key material may be logged by NEXUS.
-assumenosideeffects class android.util.Log {
    public static *** d(...);
    public static *** v(...);
    public static *** i(...);
}

# Bouncy Castle low-level API is called directly; keep class names for
# stack traces and any reflective algorithm lookup, let R8 shrink code.
-keepnames class org.bouncycastle.** { *; }
-dontwarn org.bouncycastle.**

# ZXing CaptureActivity is declared in the library manifest; keep its
# entry points and the decoder classes it instantiates reflectively.
-keep class com.journeyapps.barcodescanner.** { *; }
-keep class com.google.zxing.** { *; }
-dontwarn com.google.zxing.**

# Kotlin metadata for reflection-free serialization paths.
-keepattributes Signature, InnerClasses, EnclosingMethod
-keepattributes RuntimeVisibleAnnotations, RuntimeVisibleParameterAnnotations
-dontwarn kotlin.**
