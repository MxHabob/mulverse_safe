# JNA (required by UniFFI Kotlin bindings) references desktop AWT classes not present on Android
-dontwarn java.awt.**
-keep class com.sun.jna.** { *; }
-keepclassmembers class * extends com.sun.jna.** { *; }
-keep class uniffi.ms_pqv_ffi.** { *; }
-keep class com.mulverse.mspqv.** { *; }
