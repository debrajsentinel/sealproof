# SealProof ProGuard rules
-keep class app.sealproof.android.data.** { *; }
-keepattributes *Annotation*, Signature
-dontwarn org.bouncycastle.**
-dontwarn com.tom_roush.pdfbox.**
