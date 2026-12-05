# Tink (X25519 + AES-GCM) keeps its public API; nothing to keep explicitly.
-dontwarn com.google.errorprone.annotations.**
-dontwarn javax.annotation.**

# kotlinx-serialization: keep generated serializers for PeerDescriptor / TcpGreeting
-keepattributes *Annotation*, InnerClasses
-dontnote kotlinx.serialization.AnnotationsKt
-keepclassmembers class kotlinx.serialization.json.** { *** Companion; }
-keepclasseswithmembers class com.v64each.tester.** { kotlinx.serialization.KSerializer serializer(...); }
