# Rust JNI bridges — never rename or strip
-keep class com.lazyflow.security.core.NativeEngine { *; }
-keep class com.lazyflow.security.core.NativeVault { *; }
-keep class com.lazyflow.security.core.** { *; }

# Shizuku IPC / reflection
-keep class rikka.shizuku.** { *; }
-keep class moe.shizuku.** { *; }
-dontwarn rikka.shizuku.**
-dontwarn moe.shizuku.**

# Keep AndroidX Biometric, Compose & Parcelable contracts clean
-keepattributes *Annotation*,Signature,InnerClasses,EnclosingMethod
-keepclassmembers class * implements android.os.Parcelable {
    public static final android.os.Parcelable$Creator *;
}
-keepclassmembers class com.lazyflow.security.** {
    @androidx.annotation.Keep *;
}
