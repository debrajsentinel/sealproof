package app.sealproof.android.crypto

import android.content.pm.PackageManager
import app.sealproof.android.data.DualProofManifest
import app.sealproof.android.data.TimestampReceipt
import com.tom_roush.pdfbox.pdmodel.PDDocument
import com.tom_roush.pdfbox.pdmodel.PDEmbeddedFilesNameTreeNode
import com.tom_roush.pdfbox.pdmodel.common.filespecification.PDComplexFileSpecification
import com.tom_roush.pdfbox.pdmodel.common.filespecification.PDEmbeddedFile
import com.tom_roush.pdfbox.pdmodel.graphics.image.LosslessFactory
import com.tom_roush.pdfbox.pdmodel.interactive.digitalsignature.PDSignature
import com.tom_roush.pdfbox.pdmodel.interactive.digitalsignature.SignatureInterface
import com.tom_roush.pdfbox.pdmodel.PDPageContentStream
import com.tom_roush.pdfbox.pdmodel.PDDocumentNameDictionary
import com.tom_roush.pdfbox.pdmodel.font.PDType1Font
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.cert.X509CertificateHolder
import org.bouncycastle.cert.jcajce.JcaCertStore
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder
import org.bouncycastle.cms.CMSProcessableByteArray
import org.bouncycastle.cms.CMSSignedData
import org.bouncycastle.cms.CMSSignedDataGenerator
import org.bouncycastle.cms.jcajce.JcaSignerInfoGeneratorBuilder
import org.bouncycastle.cms.jcajce.JcaSimpleSignerInfoVerifierBuilder
import org.bouncycastle.jce.provider.BouncyCastleProvider
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder
import org.bouncycastle.operator.jcajce.JcaDigestCalculatorProviderBuilder
import org.bouncycastle.pqc.jcajce.provider.BouncyCastlePQCProvider
import org.bouncycastle.pqc.jcajce.spec.DilithiumParameterSpec
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.InputStream
import java.math.BigInteger
import java.security.KeyPairGenerator
import java.security.PrivateKey
import java.security.SecureRandom
import java.security.Signature
import java.security.cert.X509Certificate
import java.time.Instant
import java.util.Calendar
import java.util.Date

data class DualSignResult(
    val signedPdfBytes: ByteArray,
    val signedPdfSha256: String,
    val originalDocHash: String,
    val classicalAlg: String,
    val classicalSigHash: String,
    val classicalPubKeyFp: String,
    val pqAlg: String,
    val pqSigHash: String,
    val pqPubKeyFp: String,
    val logId: String,
    val manifest: DualProofManifest,
)

data class PdfVerificationResult(
    val fileSha256: String,
    val hasPdfSignature: Boolean,
    val padesValid: Boolean,
    val padesSignerCn: String?,
    val padesCertFingerprint: String?,
    val hasManifest: Boolean,
    val pqValid: Boolean?,
    val overallStatus: String,
    val errors: List<String>,
)

/**
 * Dual-signature client-side PDF signing & verification engine for Android:
 * - Classical detached PAdES PKCS#7 / CMS signature via PDFBox-Android + BouncyCastle
 * - Hardware-backed ECDSA P-256 assertion via Android Keystore (StrongBox/TEE)
 * - Post-Quantum lattice signature via BouncyCastle Dilithium / ML-DSA-65 provider
 */
object DualPdfEngine {
    const val MANIFEST_NAME = "sealproof.manifest.json"
    private val json = Json { prettyPrint = true; ignoreUnknownKeys = true }

    private fun generateSelfSignedRsa(cn: String, org: String): CryptoUtils.Pkcs12Identity {
        val kpg = KeyPairGenerator.getInstance("RSA")
        kpg.initialize(2048, SecureRandom())
        val pair = kpg.generateKeyPair()
        val subject = X500Name("CN=${cn.ifBlank { "SealProof Signer" }},O=${org.ifBlank { "SealProof Mobile" }}")
        val now = Date()
        val expiry = Date(now.time + 365L * 24 * 60 * 60 * 1000)
        val serial = BigInteger(128, SecureRandom())

        val builder = JcaX509v3CertificateBuilder(subject, serial, now, expiry, subject, pair.public)
        val signer = JcaContentSignerBuilder("SHA256withRSA")
            .setProvider(BouncyCastleProvider.PROVIDER_NAME)
            .build(pair.private)
        val holder = builder.build(signer)
        val cert: X509Certificate = JcaX509CertificateConverter()
            .setProvider(BouncyCastleProvider.PROVIDER_NAME)
            .getCertificate(holder)

        return CryptoUtils.Pkcs12Identity(
            privateKey = pair.private,
            certificate = cert,
            subjectCn = cn.ifBlank { "SealProof Signer" },
            fingerprintHex = CryptoUtils.sha256Hex(cert.encoded),
        )
    }

    private fun buildDetachedCms(
        data: ByteArray,
        privateKey: PrivateKey,
        cert: X509Certificate,
    ): ByteArray {
        val gen = CMSSignedDataGenerator()
        val alg = if (privateKey.algorithm.equals("EC", true)) "SHA256withECDSA" else "SHA256withRSA"
        val contentSigner = JcaContentSignerBuilder(alg)
            .setProvider(BouncyCastleProvider.PROVIDER_NAME)
            .build(privateKey)
        val digestCalc = JcaDigestCalculatorProviderBuilder()
            .setProvider(BouncyCastleProvider.PROVIDER_NAME)
            .build()
        gen.addSignerInfoGenerator(
            JcaSignerInfoGeneratorBuilder(digestCalc).build(contentSigner, cert)
        )
        gen.addCertificates(JcaCertStore(listOf(cert)))
        val signedData = gen.generate(CMSProcessableByteArray(data), false)
        return signedData.encoded
    }

    fun signPdfDual(
        packageManager: PackageManager,
        pdfBytes: ByteArray,
        fileName: String,
        signerName: String,
        signerOrg: String,
        reason: String,
        keySource: String,
        pkcs12: CryptoUtils.Pkcs12Identity? = null,
        verifyBaseUrl: String = "https://sealproof.pages.dev",
        envelopeId: String? = null,
        tsaReceipt: TimestampReceipt? = null,
    ): DualSignResult {
        val originalDocHash = CryptoUtils.sha256Hex(pdfBytes)
        val logId = CryptoUtils.randomId("sp", 8)
        val nowIso = Instant.now().toString()

        val identity = pkcs12 ?: generateSelfSignedRsa(signerName, signerOrg)
        val bindingBytes = "$logId|$originalDocHash|$signerName|$nowIso|${identity.fingerprintHex}"
            .toByteArray(Charsets.UTF_8)

        // 1. Hardware-backed ECDSA P-256 assertion (Android Keystore)
        val hwAssertion = HardwareKeyManager.signPayload(packageManager, bindingBytes)

        // 2. Post-Quantum Lattice Signature (BouncyCastle Dilithium3 / ML-DSA-65 family)
        val pqKpg = KeyPairGenerator.getInstance("Dilithium", BouncyCastlePQCProvider.PROVIDER_NAME)
        pqKpg.initialize(DilithiumParameterSpec.dilithium3, SecureRandom())
        val pqPair = pqKpg.generateKeyPair()
        val pqSigBytes = Signature.getInstance("Dilithium", BouncyCastlePQCProvider.PROVIDER_NAME).run {
            initSign(pqPair.private)
            update(bindingBytes)
            sign()
        }
        val pqPubFp = CryptoUtils.sha256Hex(pqPair.public.encoded)
        val pqSigHash = CryptoUtils.sha256Hex(pqSigBytes)

        val manifest = DualProofManifest(
            logId = logId,
            fileNameLabel = fileName,
            signedAt = nowIso,
            originalDocHash = originalDocHash,
            signerLabel = signerName,
            signerOrg = signerOrg,
            reason = reason,
            keySource = keySource,
            padesAlg = if (pkcs12 != null) "RSA-PKCS7-SHA256" else "RSA-2048-PKCS7-SHA256",
            padesCertSubject = identity.subjectCn,
            padesCertFingerprint = identity.fingerprintHex,
            hardwareAlg = hwAssertion.algorithm,
            hardwarePubKeyFp = hwAssertion.publicKeyFp,
            hardwareSignatureB64 = hwAssertion.signatureB64,
            pqAlg = "ML-DSA-65",
            pqPubKeyB64 = CryptoUtils.toBase64(pqPair.public.encoded),
            pqSigB64 = CryptoUtils.toBase64(pqSigBytes),
            pqPubKeyFp = pqPubFp,
            tsa = tsaReceipt,
            envelopeId = envelopeId,
        )

        val doc = PDDocument.load(ByteArrayInputStream(pdfBytes))
        val page = doc.getPage(0)
        val mediaBox = page.mediaBox
        val qrBmp = CryptoUtils.generateQrBitmap("$verifyBaseUrl/verify/$logId", 192)
        val qrImage = LosslessFactory.createFromImage(doc, qrBmp)

        val stampW = 240f
        val stampH = 72f
        val margin = 24f
        val x = mediaBox.width - stampW - margin
        val y = margin

        PDPageContentStream(doc, page, PDPageContentStream.AppendMode.APPEND, true, true).use { cs ->
            cs.setNonStrokingColor(250f / 255f, 250f / 255f, 250f / 255f)
            cs.addRect(x, y, stampW, stampH)
            cs.fill()
            cs.setStrokingColor(40f / 255f, 40f / 255f, 40f / 255f)
            cs.setLineWidth(1f)
            cs.addRect(x, y, stampW, stampH)
            cs.stroke()
            cs.drawImage(qrImage, x + 6f, y + 6f, 60f, 60f)

            cs.beginText()
            cs.setNonStrokingColor(0f, 0f, 0f)
            cs.setFont(PDType1Font.HELVETICA_BOLD, 7.5f)
            cs.newLineAtOffset(x + 74f, y + 54f)
            cs.showText("CRYPTOGRAPHICALLY SEALED")
            cs.setFont(PDType1Font.HELVETICA_BOLD, 8.5f)
            cs.newLineAtOffset(0f, -12f)
            cs.showText(signerName.take(28))
            cs.setFont(PDType1Font.HELVETICA, 6.5f)
            cs.newLineAtOffset(0f, -11f)
            cs.showText("Self-signed integrity seal")
            cs.newLineAtOffset(0f, -10f)
            cs.showText("SHA256: ${originalDocHash.take(18)}...")
            cs.newLineAtOffset(0f, -10f)
            cs.showText(nowIso.replace("T", " ").take(19) + " UTC")
            cs.endText()
        }

        // Embed sealproof.manifest.json attachment
        val manifestBytes = json.encodeToString(manifest).toByteArray(Charsets.UTF_8)
        val ef = PDEmbeddedFile(doc, ByteArrayInputStream(manifestBytes)).apply {
            subtype = "application/json"
            size = manifestBytes.size
        }
        val fs = PDComplexFileSpecification().apply {
            file = MANIFEST_NAME
            embeddedFile = ef
        }
        val names = doc.documentCatalog.names ?: PDDocumentNameDictionary(doc.documentCatalog)
        val efTree = names.embeddedFiles ?: PDEmbeddedFilesNameTreeNode()
        efTree.names = mapOf(MANIFEST_NAME to fs)
        names.embeddedFiles = efTree
        doc.documentCatalog.names = names

        // Add genuine PDF /Sig /ByteRange detached PKCS#7 signature
        val signature = PDSignature().apply {
            setFilter(PDSignature.FILTER_ADOBE_PPKLITE)
            setSubFilter(PDSignature.SUBFILTER_ADBE_PKCS7_DETACHED)
            name = signerName
            this.reason = reason
            signDate = Calendar.getInstance()
        }

        var cmsHashHex = ""
        doc.addSignature(signature, SignatureInterface { content: InputStream ->
            val data = content.readBytes()
            val cms = buildDetachedCms(data, identity.privateKey, identity.certificate)
            cmsHashHex = CryptoUtils.sha256Hex(cms)
            cms
        })

        val out = ByteArrayOutputStream()
        doc.saveIncremental(out)
        doc.close()

        val signedBytes = out.toByteArray()
        return DualSignResult(
            signedPdfBytes = signedBytes,
            signedPdfSha256 = CryptoUtils.sha256Hex(signedBytes),
            originalDocHash = originalDocHash,
            classicalAlg = manifest.padesAlg,
            classicalSigHash = cmsHashHex.ifBlank { CryptoUtils.sha256Hex(signedBytes) },
            classicalPubKeyFp = CryptoUtils.shortFingerprint(identity.fingerprintHex),
            pqAlg = "ML-DSA-65",
            pqSigHash = pqSigHash,
            pqPubKeyFp = CryptoUtils.shortFingerprint(pqPubFp),
            logId = logId,
            manifest = manifest,
        )
    }

    fun verifyPdf(pdfBytes: ByteArray): PdfVerificationResult {
        val fileHash = CryptoUtils.sha256Hex(pdfBytes)
        val errors = mutableListOf<String>()
        var hasSig = false
        var padesValid = false
        var signerCn: String? = null
        var certFp: String? = null
        var hasManifest = false
        var pqValid: Boolean? = null

        try {
            PDDocument.load(ByteArrayInputStream(pdfBytes)).use { doc ->
                // Check & verify embedded SealProof manifest (Dilithium3 / ML-DSA-65)
                runCatching {
                    val efMap = doc.documentCatalog.names?.embeddedFiles?.names
                    val spec = efMap?.get(MANIFEST_NAME)
                    val stream = spec?.embeddedFile?.createInputStream()
                    if (stream != null) {
                        val rawJson = stream.use { it.readBytes().toString(Charsets.UTF_8) }
                        val parsed = json.decodeFromString<DualProofManifest>(rawJson)
                        hasManifest = true
                        val binding = "${parsed.logId}|${parsed.originalDocHash}|${parsed.signerLabel}|${parsed.signedAt}|${parsed.padesCertFingerprint}"
                            .toByteArray(Charsets.UTF_8)
                        val pubSpec = java.security.spec.X509EncodedKeySpec(CryptoUtils.fromBase64(parsed.pqPubKeyB64))
                        val kf = java.security.KeyFactory.getInstance("Dilithium", BouncyCastlePQCProvider.PROVIDER_NAME)
                        val pqPub = kf.generatePublic(pubSpec)
                        pqValid = Signature.getInstance("Dilithium", BouncyCastlePQCProvider.PROVIDER_NAME).run {
                            initVerify(pqPub)
                            update(binding)
                            verify(CryptoUtils.fromBase64(parsed.pqSigB64))
                        }
                        if (pqValid == false) errors.add("Post quantum manifest signature verification failed.")
                    }
                }

                val sigs = doc.signatureDictionaries
                if (sigs.isEmpty()) {
                    errors.add("No embedded PDF signature dictionary found.")
                    return PdfVerificationResult(
                        fileSha256 = fileHash,
                        hasPdfSignature = false,
                        padesValid = false,
                        padesSignerCn = null,
                        padesCertFingerprint = null,
                        hasManifest = false,
                        pqValid = null,
                        overallStatus = "unsigned",
                        errors = errors,
                    )
                }
                hasSig = true
                val sig = sigs.last()
                val signedContent = sig.getSignedContent(pdfBytes)
                val cmsBytes = sig.getContents(pdfBytes)
                val cms = CMSSignedData(CMSProcessableByteArray(signedContent), cmsBytes)
                val certs = cms.certificates
                val signerInfo = cms.signerInfos.signers.firstOrNull()
                if (signerInfo != null) {
                    val allCerts = certs.getMatches(null).filterIsInstance<X509CertificateHolder>()
                    val holder = allCerts.firstOrNull { c ->
                        c.serialNumber == signerInfo.sid.serialNumber && c.issuer == signerInfo.sid.issuer
                    } ?: allCerts.firstOrNull()
                    if (holder != null) {
                        signerCn = Regex("CN=([^,]+)").find(holder.subject.toString())?.groupValues?.get(1)
                            ?: holder.subject.toString()
                        certFp = CryptoUtils.sha256Hex(holder.encoded)
                        val verifier = JcaSimpleSignerInfoVerifierBuilder()
                            .setProvider(BouncyCastleProvider.PROVIDER_NAME)
                            .build(holder)
                        padesValid = signerInfo.verify(verifier)
                        if (!padesValid) errors.add("PKCS#7 signature verification failed (file may be tampered).")
                    }
                }
            }
        } catch (e: Exception) {
            errors.add("Verification error: ${e.message ?: "unknown"}")
        }

        val overall = when {
            !padesValid -> "invalid_tampered"
            hasManifest && pqValid != true -> "invalid_tampered"
            hasManifest && pqValid == true -> "integrity_valid_dual_self_signed"
            else -> "verified_pades"
        }
        return PdfVerificationResult(
            fileSha256 = fileHash,
            hasPdfSignature = hasSig,
            padesValid = padesValid,
            padesSignerCn = signerCn,
            padesCertFingerprint = certFp,
            hasManifest = hasManifest,
            pqValid = pqValid,
            overallStatus = overall,
            errors = errors,
        )
    }
}
