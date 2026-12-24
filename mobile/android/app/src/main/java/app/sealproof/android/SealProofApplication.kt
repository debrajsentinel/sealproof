package app.sealproof.android

import android.app.Application
import com.tom_roush.pdfbox.android.PDFBoxResourceLoader
import org.bouncycastle.jce.provider.BouncyCastleProvider
import org.bouncycastle.pqc.jcajce.provider.BouncyCastlePQCProvider
import java.security.Security

class SealProofApplication : Application() {
    override fun onCreate() {
        super.onCreate()
        PDFBoxResourceLoader.init(applicationContext)
        // Ensure modern BouncyCastle & PQC providers are registered for PKCS#7 / Dilithium3
        Security.removeProvider(BouncyCastleProvider.PROVIDER_NAME)
        Security.addProvider(BouncyCastleProvider())
        Security.removeProvider(BouncyCastlePQCProvider.PROVIDER_NAME)
        Security.addProvider(BouncyCastlePQCProvider())
    }
}
