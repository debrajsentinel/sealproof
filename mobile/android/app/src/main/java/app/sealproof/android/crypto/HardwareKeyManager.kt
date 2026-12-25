package app.sealproof.android.crypto

import android.content.pm.PackageManager
import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.Signature
import java.security.spec.ECGenParameterSpec

/**
 * Hardware-backed Android Keystore (StrongBox / TEE) ECDSA P-256 identity manager.
 * Private keys never leave secure hardware and are never transmitted.
 */
object HardwareKeyManager {
    private const val ANDROID_KEYSTORE = "AndroidKeyStore"
    private const val KEY_ALIAS = "sealproof_hw_ecdsa_p256"

    data class HardwareAssertion(
        val publicKeySpkiB64: String,
        val publicKeyFp: String,
        val signatureB64: String,
        val insideSecureHardware: Boolean,
        val algorithm: String = "AndroidKeyStore-ECDSA-P256-SHA256",
    )

    fun ensureKey(packageManager: PackageManager) {
        val ks = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
        if (ks.containsAlias(KEY_ALIAS)) return

        val kpg = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, ANDROID_KEYSTORE)
        val builder = KeyGenParameterSpec.Builder(
            KEY_ALIAS,
            KeyProperties.PURPOSE_SIGN or KeyProperties.PURPOSE_VERIFY
        )
            .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
            .setDigests(KeyProperties.DIGEST_SHA256)
            .setUserAuthenticationRequired(false)

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P &&
            packageManager.hasSystemFeature(PackageManager.FEATURE_STRONGBOX_KEYSTORE)
        ) {
            builder.setIsStrongBoxBacked(true)
        }

        kpg.initialize(builder.build())
        kpg.generateKeyPair()
    }

    fun signPayload(packageManager: PackageManager, payload: ByteArray): HardwareAssertion {
        ensureKey(packageManager)
        val ks = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
        val privateKey = ks.getKey(KEY_ALIAS, null) as java.security.PrivateKey
        val publicKey = ks.getCertificate(KEY_ALIAS).publicKey

        val sig = Signature.getInstance("SHA256withECDSA").apply {
            initSign(privateKey)
            update(payload)
        }.sign()

        // Confirm runtime hardware-backed status rather than assuming StrongBox/TEE
        val insideHw = runCatching {
            val factory = java.security.KeyFactory.getInstance(privateKey.algorithm, ANDROID_KEYSTORE)
            val info = factory.getKeySpec(privateKey, android.security.keystore.KeyInfo::class.java)
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                info.securityLevel == android.security.keystore.KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT ||
                    info.securityLevel == android.security.keystore.KeyProperties.SECURITY_LEVEL_STRONGBOX
            } else {
                @Suppress("DEPRECATION")
                info.isInsideSecureHardware
            }
        }.getOrDefault(false)

        val spkiBytes = publicKey.encoded
        return HardwareAssertion(
            publicKeySpkiB64 = CryptoUtils.toBase64(spkiBytes),
            publicKeyFp = CryptoUtils.sha256Hex(spkiBytes),
            signatureB64 = CryptoUtils.toBase64(sig),
            insideSecureHardware = insideHw,
            algorithm = if (insideHw) "AndroidKeyStore-HW-ECDSA-P256" else "AndroidKeyStore-SW-ECDSA-P256",
        )
    }
}
