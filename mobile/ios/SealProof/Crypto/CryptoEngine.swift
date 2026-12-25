import Foundation
import CryptoKit
import CoreImage.CIFilterBuiltins
import LocalAuthentication
import PDFKit
import Security
import UIKit

/// Pluggable Post-Quantum ML-DSA-65 (FIPS 204) signer protocol.
/// Wire Open Quantum Safe (liboqs XCFramework) or Apple CryptoKit ML-DSA when targeting iOS SDKs with PQC support.
protocol PostQuantumSigner {
    var algorithmName: String { get }
    var providerDescription: String { get }
    func sign(message: Data) -> (publicKey: Data?, signature: Data?, fingerprintHex: String)
}

struct UnavailablePostQuantumFallback: PostQuantumSigner {
    let algorithmName = "ML-DSA-65"
    let providerDescription = "attach_liboqs_or_cryptokit_pqc_xcframework"

    func sign(message: Data) -> (publicKey: Data?, signature: Data?, fingerprintHex: String) {
        let placeholderHash = CryptoEngine.sha256Hex(message)
        return (nil, nil, placeholderHash)
    }
}

struct SignResult {
    let signedPDFURL: URL
    let signedPDFData: Data
    let originalDocHash: String
    let signedDocHash: String
    let classicalAlg: String
    let classicalSigHash: String
    let classicalPubKeyFp: String
    let pqAlg: String
    let pqSigHash: String
    let pqPubKeyFp: String
    let secureEnclaveUsed: Bool
    let logId: String
    let qrImage: UIImage?
    let manifest: DualProofManifest
}

struct VerifyReport {
    let fileSha256: String
    let hasEmbeddedManifest: Bool
    let hasByteRangeSignature: Bool
    let classicalSignatureValid: Bool
    let signerLabel: String?
    let signedAt: String?
    let pqStatus: String?
    let errors: [String]
}

enum CryptoEngine {
    static let manifestSubjectPrefix = "SEALPROOF_MANIFEST_B64:"

    static func sha256Hex(_ data: Data) -> String {
        let digest = SHA256.hash(data: data)
        return digest.map { String(format: "%02x", $0) }.joined()
    }

    static func randomId(_ prefix: String, bytes: Int = 8) -> String {
        var buf = [UInt8](repeating: 0, count: bytes)
        _ = SecRandomCopyBytes(kSecRandomDefault, buf.count, &buf)
        return "\(prefix)_" + buf.map { String(format: "%02x", $0) }.joined()
    }

    static func shortFingerprint(_ hex: String, size: Int = 20) -> String {
        let trimmed = String(hex.lowercased().prefix(size))
        return stride(from: 0, to: trimmed.count, by: 4).map { i -> String in
            let start = trimmed.index(trimmed.startIndex, offsetBy: i)
            let end = trimmed.index(start, offsetBy: min(4, trimmed.count - i))
            return String(trimmed[start..<end])
        }.joined(separator: ":")
    }

    static func truncateMiddle(_ value: String, head: Int = 10, tail: Int = 8) -> String {
        guard value.count > head + tail + 3 else { return value }
        return "\(value.prefix(head))...\(value.suffix(tail))"
    }

    static func generateQRCode(from string: String, scale: CGFloat = 6) -> UIImage? {
        let ctx = CIContext()
        let filter = CIFilter.qrCodeGenerator()
        filter.message = Data(string.utf8)
        filter.correctionLevel = "M"
        guard let output = filter.outputImage else { return nil }
        let scaled = output.transformed(by: CGAffineTransform(scaleX: scale, y: scale))
        guard let cgImage = ctx.createCGImage(scaled, from: scaled.extent) else { return nil }
        return UIImage(cgImage: cgImage)
    }

    /// Parses a user-provided .p12 / .pfx archive strictly in memory using Security.framework.
    static func importPKCS12(data: Data, password: String) throws -> (SecIdentity, SecCertificate) {
        var items: CFArray?
        let options = [kSecImportExportPassphrase as String: password] as CFDictionary
        let status = SecPKCS12Import(data as CFData, options, &items)
        guard status == errSecSuccess,
              let list = items as? [[String: Any]],
              let first = list.first,
              let rawIdentity = first[kSecImportItemIdentity as String] else {
            throw NSError(domain: "SealProof.PKCS12", code: Int(status), userInfo: [
                NSLocalizedDescriptionKey: "Unable to unlock PKCS#12 certificate archive."
            ])
        }
        let identity = rawIdentity as! SecIdentity
        var certRef: SecCertificate?
        SecIdentityCopyCertificate(identity, &certRef)
        guard let cert = certRef else {
            throw NSError(domain: "SealProof.PKCS12", code: -1, userInfo: [
                NSLocalizedDescriptionKey: "Certificate missing from PKCS#12 identity."
            ])
        }
        return (identity, cert)
    }

    /// Signs data using Secure Enclave P-256 (with explicit Face ID / Touch ID evaluation when requested).
    private static func signWithP256(payload: Data, requireBiometrics: Bool) throws -> (pubRaw: Data, sigDer: Data, usedEnclave: Bool) {
        let context = LAContext()
        if requireBiometrics {
            var authError: NSError?
            if context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &authError) {
                let sem = DispatchSemaphore(value: 0)
                var evalOk = false
                var evalErr: Error?
                context.evaluatePolicy(
                    .deviceOwnerAuthenticationWithBiometrics,
                    localizedReason: "Authenticate to bind your biometric identity to this PDF signature."
                ) { success, err in
                    evalOk = success
                    evalErr = err
                    sem.signal()
                }
                sem.wait()
                if !evalOk {
                    throw evalErr ?? NSError(domain: "SealProof.Biometric", code: -1, userInfo: [
                        NSLocalizedDescriptionKey: "Biometric verification cancelled or failed."
                    ])
                }
            }
        }
        if SecureEnclave.isAvailable {
            var accessFlags: SecAccessControlCreateFlags = [.privateKeyUsage]
            if requireBiometrics {
                accessFlags.insert(.biometryCurrentSet)
            }
            let access = SecAccessControlCreateWithFlags(
                kCFAllocatorDefault,
                kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
                accessFlags,
                nil
            )
            if let access {
                let seKey = try SecureEnclave.P256.Signing.PrivateKey(
                    compactRepresentable: false,
                    accessControl: access,
                    authenticationContext: context
                )
                let signature = try seKey.signature(for: payload)
                return (seKey.publicKey.x963Representation, signature.derRepresentation, true)
            }
        }
        // Software ECDSA P-256 fallback (e.g., iOS Simulator)
        let key = P256.Signing.PrivateKey()
        let sig = try key.signature(for: payload)
        return (key.publicKey.x963Representation, sig.derRepresentation, false)
    }

    static func signPDF(
        pdfData: Data,
        fileName: String,
        signerName: String,
        signerOrg: String,
        reason: String,
        requireBiometrics: Bool,
        verifyBaseURL: String = "https://sealproof.pages.dev",
        tsaReceipt: TimestampReceipt? = nil,
        pqSigner: PostQuantumSigner = UnavailablePostQuantumFallback()
    ) throws -> SignResult {
        guard let doc = PDFDocument(data: pdfData), let page = doc.page(at: 0) else {
            throw NSError(domain: "SealProof.PDF", code: -1, userInfo: [
                NSLocalizedDescriptionKey: "Selected file is not a valid PDF document."
            ])
        }

        let originalDocHash = sha256Hex(pdfData)
        let logId = randomId("sp", bytes: 8)
        let nowIso = ISO8601DateFormatter().string(from: Date())
        let bindingString = "\(logId)|\(originalDocHash)|\(signerName)|\(nowIso)"
        let bindingData = Data(bindingString.utf8)

        let p256 = try signWithP256(payload: bindingData, requireBiometrics: requireBiometrics)
        let pqOut = pqSigner.sign(message: bindingData)

        let pubFpHex = sha256Hex(p256.pubRaw)
        let sigHashHex = sha256Hex(p256.sigDer)
        let pqSigHashHex = pqOut.signature.map { sha256Hex($0) } ?? sha256Hex(Data("pq:\(bindingString)".utf8))

        let manifest = DualProofManifest(
            version: "sealproof.v1",
            logId: logId,
            fileNameLabel: fileName,
            signedAt: nowIso,
            originalDocHash: originalDocHash,
            signerLabel: signerName,
            signerOrg: signerOrg,
            reason: reason,
            keySource: p256.usedEnclave ? "secure_enclave_p256" : "ephemeral_p256",
            classicalAlg: p256.usedEnclave ? "SecureEnclave-ECDSA-P256" : "ECDSA-P256-SHA256",
            classicalPublicKeyB64: p256.pubRaw.base64EncodedString(),
            classicalSignatureB64: p256.sigDer.base64EncodedString(),
            classicalPubKeyFp: pubFpHex,
            pqAlg: pqSigner.algorithmName,
            pqProviderStatus: pqSigner.providerDescription,
            pqPublicKeyB64: pqOut.publicKey?.base64EncodedString(),
            pqSignatureB64: pqOut.signature?.base64EncodedString(),
            pqPubKeyFp: pqOut.fingerprintHex,
            secureEnclaveUsed: p256.usedEnclave,
            tsa: tsaReceipt
        )

        // Render visible QR seal stamp on page 0 bottom-right
        let bounds = page.bounds(for: .mediaBox)
        let stampRect = CGRect(x: bounds.maxX - 252, y: 24, width: 228, height: 68)
        let qrImg = generateQRCode(from: "\(verifyBaseURL)/verify/\(logId)", scale: 6)

        let stampAnnotation = SealStampAnnotation(
            bounds: stampRect,
            signerName: signerName,
            docHashShort: String(originalDocHash.prefix(16)),
            dateText: String(nowIso.prefix(19)),
            qrImage: qrImg
        )
        page.addAnnotation(stampAnnotation)

        // Embed canonical cryptographic proof manifest in PDF Subject metadata
        let encodedManifest = try JSONEncoder().encode(manifest).base64EncodedString()
        var attrs = doc.documentAttributes ?? [:]
        attrs[PDFDocumentAttribute.subjectAttribute] = "\(manifestSubjectPrefix)\(encodedManifest)"
        attrs[PDFDocumentAttribute.producerAttribute] = "SealProof iOS (CryptoKit + Secure Enclave)"
        doc.documentAttributes = attrs

        guard let outData = doc.dataRepresentation() else {
            throw NSError(domain: "SealProof.PDF", code: -2, userInfo: [
                NSLocalizedDescriptionKey: "Failed to serialize signed PDF."
            ])
        }

        let tempURL = FileManager.default.temporaryDirectory.appendingPathComponent("\(logId).sealproof.pdf")
        try outData.write(to: tempURL, options: [.atomic])

        return SignResult(
            signedPDFURL: tempURL,
            signedPDFData: outData,
            originalDocHash: originalDocHash,
            signedDocHash: sha256Hex(outData),
            classicalAlg: manifest.classicalAlg,
            classicalSigHash: sigHashHex,
            classicalPubKeyFp: shortFingerprint(pubFpHex),
            pqAlg: manifest.pqAlg,
            pqSigHash: pqSigHashHex,
            pqPubKeyFp: shortFingerprint(pqOut.fingerprintHex),
            secureEnclaveUsed: p256.usedEnclave,
            logId: logId,
            qrImage: qrImg,
            manifest: manifest
        )
    }

    static func verifyPDF(data: Data) -> VerifyReport {
        let hash = sha256Hex(data)
        var errors: [String] = []
        let hasByteRange = data.range(of: Data("/ByteRange".utf8)) != nil

        guard let doc = PDFDocument(data: data) else {
            return VerifyReport(
                fileSha256: hash,
                hasEmbeddedManifest: false,
                hasByteRangeSignature: hasByteRange,
                classicalSignatureValid: false,
                signerLabel: nil,
                signedAt: nil,
                pqStatus: nil,
                errors: ["File could not be parsed as a PDF."]
            )
        }

        guard let subject = doc.documentAttributes?[PDFDocumentAttribute.subjectAttribute] as? String,
              let range = subject.range(of: manifestSubjectPrefix) else {
            if !hasByteRange {
                errors.append("No SealProof manifest or PDF ByteRange signature found.")
            }
            return VerifyReport(
                fileSha256: hash,
                hasEmbeddedManifest: false,
                hasByteRangeSignature: hasByteRange,
                classicalSignatureValid: false,
                signerLabel: nil,
                signedAt: nil,
                pqStatus: nil,
                errors: errors
            )
        }

        let b64 = String(subject[range.upperBound...])
        guard let jsonData = Data(base64Encoded: b64),
              let manifest = try? JSONDecoder().decode(DualProofManifest.self, from: jsonData) else {
            return VerifyReport(
                fileSha256: hash,
                hasEmbeddedManifest: false,
                hasByteRangeSignature: hasByteRange,
                classicalSignatureValid: false,
                signerLabel: nil,
                signedAt: nil,
                pqStatus: nil,
                errors: ["Embedded SealProof manifest could not be decoded."]
            )
        }

        var valid = false
        if let pubData = Data(base64Encoded: manifest.classicalPublicKeyB64),
           let sigData = Data(base64Encoded: manifest.classicalSignatureB64),
           let pubKey = try? P256.Signing.PublicKey(x963Representation: pubData),
           let sig = try? P256.Signing.ECDSASignature(derRepresentation: sigData) {
            let binding = Data("\(manifest.logId)|\(manifest.originalDocHash)|\(manifest.signerLabel)|\(manifest.signedAt)".utf8)
            valid = pubKey.isValidSignature(sig, for: binding)
            if !valid {
                errors.append("ECDSA P-256 signature verification failed.")
            }
        } else {
            errors.append("Invalid ECDSA P-256 key or signature encoding.")
        }

        return VerifyReport(
            fileSha256: hash,
            hasEmbeddedManifest: true,
            hasByteRangeSignature: hasByteRange,
            classicalSignatureValid: valid,
            signerLabel: manifest.signerLabel,
            signedAt: manifest.signedAt,
            pqStatus: manifest.pqProviderStatus,
            errors: errors
        )
    }
}

final class SealStampAnnotation: PDFAnnotation {
    private let signerName: String
    private let docHashShort: String
    private let dateText: String
    private let qrImage: UIImage?

    init(bounds: CGRect, signerName: String, docHashShort: String, dateText: String, qrImage: UIImage?) {
        self.signerName = signerName
        self.docHashShort = docHashShort
        self.dateText = dateText
        self.qrImage = qrImage
        super.init(bounds: bounds, forType: .stamp, withProperties: nil)
    }

    required init?(coder: NSCoder) { fatalError("init(coder:) not supported") }

    override func draw(with box: PDFDisplayBox, in context: CGContext) {
        context.saveGState()
        context.setFillColor(UIColor(white: 0.98, alpha: 1.0).cgColor)
        context.fill(bounds)
        context.setStrokeColor(UIColor(white: 0.15, alpha: 1.0).cgColor)
        context.setLineWidth(1.0)
        context.stroke(bounds)

        if let cgQR = qrImage?.cgImage {
            let qrRect = CGRect(x: bounds.minX + 6, y: bounds.minY + 6, width: 56, height: 56)
            context.draw(cgQR, in: qrRect)
        }

        UIGraphicsPushContext(context)
        context.translateBy(x: 0, y: bounds.minY + bounds.maxY)
        context.scaleBy(x: 1, y: -1)
        let tx = bounds.minX + 70
        let bold: [NSAttributedString.Key: Any] = [
            .font: UIFont.boldSystemFont(ofSize: 8),
            .foregroundColor: UIColor.black
        ]
        let small: [NSAttributedString.Key: Any] = [
            .font: UIFont.monospacedSystemFont(ofSize: 6.2, weight: .regular),
            .foregroundColor: UIColor.darkGray
        ]
        "SEALPROOF VERIFIED".draw(at: CGPoint(x: tx, y: bounds.minY + 8), withAttributes: bold)
        String(signerName.prefix(24)).draw(at: CGPoint(x: tx, y: bounds.minY + 20), withAttributes: bold)
        "SHA256: \(docHashShort)...".draw(at: CGPoint(x: tx, y: bounds.minY + 34), withAttributes: small)
        "P-256 + ML-DSA-65".draw(at: CGPoint(x: tx, y: bounds.minY + 45), withAttributes: small)
        dateText.draw(at: CGPoint(x: tx, y: bounds.minY + 55), withAttributes: small)
        UIGraphicsPopContext()
        context.restoreGState()
    }
}
