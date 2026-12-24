package app.sealproof.android

import android.app.Application
import com.tom_roush.pdfbox.android.PDFBoxResourceLoader
import org.bouncycastle.jce.provider.BouncyCastleProvider
import java.security.Security

class SealProofApplication : Application() {
    override fun onCreate() {
        super.onCreate()
        PDFBoxResourceLoader.init(applicationContext)
        // Ensure modern BouncyCastle provider is registered for PKCS#7 / ML-DSA-65
        Security.removeProvider(BouncyCastleProvider.PROVIDER_NAME)
        Security.addProvider(BouncyCastleProvider())
    }
}
