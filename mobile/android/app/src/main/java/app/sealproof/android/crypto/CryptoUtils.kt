package app.sealproof.android.crypto

import android.graphics.Bitmap
import android.graphics.Color
import android.util.Base64
import com.google.zxing.BarcodeFormat
import com.google.zxing.qrcode.QRCodeWriter
import java.io.ByteArrayInputStream
import java.security.KeyStore
import java.security.MessageDigest
import java.security.PrivateKey
import java.security.SecureRandom
import java.security.cert.X509Certificate

object CryptoUtils {
    private val rng = SecureRandom()

    fun sha256Hex(data: ByteArray): String {
        val digest = MessageDigest.getInstance("SHA-256").digest(data)
        return bytesToHex(digest)
    }

    fun sha256Hex(text: String): String = sha256Hex(text.toByteArray(Charsets.UTF_8))

    fun bytesToHex(bytes: ByteArray): String {
        val hex = CharArray(bytes.size * 2)
        val digits = "0123456789abcdef"
        for (i in bytes.indices) {
            val v = bytes[i].toInt() and 0xFF
            hex[i * 2] = digits[v ushr 4]
            hex[i * 2 + 1] = digits[v and 0x0F]
        }
        return String(hex)
    }

    fun hexToBytes(hex: String): ByteArray {
        val clean = hex.trim().replace("\\s+".toRegex(), "")
        require(clean.length % 2 == 0) { "Hex string must have even length" }
        return ByteArray(clean.length / 2) { i ->
            clean.substring(i * 2, i * 2 + 2).toInt(16).toByte()
        }
    }

    fun toBase64(bytes: ByteArray): String = Base64.encodeToString(bytes, Base64.NO_WRAP)

    fun fromBase64(b64: String): ByteArray = Base64.decode(b64, Base64.DEFAULT)

    fun shortFingerprint(hex: String, chars: Int = 20): String =
        hex.lowercase().take(chars).chunked(4).joinToString(":")

    fun truncateMiddle(value: String, head: Int = 10, tail: Int = 8): String =
        if (value.length <= head + tail + 3) value else "${value.take(head)}...${value.takeLast(tail)}"

    fun randomId(prefix: String, numBytes: Int = 8): String {
        val buf = ByteArray(numBytes)
        rng.nextBytes(buf)
        return "${prefix}_${bytesToHex(buf)}"
    }

    fun generateQrBitmap(content: String, sizePx: Int = 256): Bitmap {
        val matrix = QRCodeWriter().encode(content, BarcodeFormat.QR_CODE, sizePx, sizePx)
        val bmp = Bitmap.createBitmap(sizePx, sizePx, Bitmap.Config.ARGB_8888)
        for (x in 0 until sizePx) {
            for (y in 0 until sizePx) {
                bmp.setPixel(x, y, if (matrix.get(x, y)) Color.BLACK else Color.WHITE)
            }
        }
        return bmp
    }

    data class Pkcs12Identity(
        val privateKey: PrivateKey,
        val certificate: X509Certificate,
        val subjectCn: String,
        val fingerprintHex: String,
    )

    fun parsePkcs12(bytes: ByteArray, password: String): Pkcs12Identity {
        val ks = KeyStore.getInstance("PKCS12")
        ks.load(ByteArrayInputStream(bytes), password.toCharArray())
        val alias = ks.aliases().toList().firstOrNull { ks.isKeyEntry(it) }
            ?: error("No private key entry found in PKCS#12 archive.")
        val key = ks.getKey(alias, password.toCharArray()) as? PrivateKey
            ?: error("Unable to unlock private key.")
        val cert = ks.getCertificate(alias) as? X509Certificate
            ?: error("No X.509 certificate found in archive.")
        val dn = cert.subjectX500Principal.name
        val cn = Regex("CN=([^,]+)").find(dn)?.groupValues?.get(1) ?: dn
        return Pkcs12Identity(
            privateKey = key,
            certificate = cert,
            subjectCn = cn,
            fingerprintHex = sha256Hex(cert.encoded),
        )
    }
}
