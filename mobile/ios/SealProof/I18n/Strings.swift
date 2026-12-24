import Foundation
import Combine

enum AppLocale: String {
    case en
    case bn

    var toggleLabel: String { self == .en ? "বাং" : "EN" }
}

final class LocaleStore: ObservableObject {
    @Published var locale: AppLocale = .en
    var s: SealStrings { locale == .bn ? .bangla : .english }

    func toggle() {
        locale = (locale == .en) ? .bn : .en
    }
}

struct SealStrings {
    let brand: String
    let tabHome: String
    let tabSign: String
    let tabVerify: String
    let tabEnvelopes: String
    let tabAPI: String
    let heroEyebrow: String
    let heroTitle: String
    let heroSubtitle: String
    let signCTA: String
    let verifyCTA: String
    let pickPDF: String
    let signerName: String
    let signerOrg: String
    let reason: String
    let anchorToggle: String
    let signNow: String
    let sharePDF: String
    let verifyPick: String
    let lookupPlaceholder: String
    let lookupBtn: String
    let zeroUploadNote: String

    static let english = SealStrings(
        brand: "SealProof",
        tabHome: "Home",
        tabSign: "Sign",
        tabVerify: "Verify",
        tabEnvelopes: "Parties",
        tabAPI: "API",
        heroEyebrow: "ZERO KNOWLEDGE HYBRID SIGNING",
        heroTitle: "Sign every PDF with dual cryptographic proof",
        heroSubtitle: "Documents and private keys stay inside iPhone memory and Secure Enclave. Combine classical PAdES signatures with post quantum proofs and public transparency logs.",
        signCTA: "Sign a PDF locally",
        verifyCTA: "Verify document",
        pickPDF: "Select PDF from Files",
        signerName: "Signer full name",
        signerOrg: "Organization (optional)",
        reason: "Signing reason",
        anchorToggle: "Anchor hash only receipt to transparency log",
        signNow: "Sign PDF with dual proofs",
        sharePDF: "Share signed PDF",
        verifyPick: "Select signed PDF to verify locally",
        lookupPlaceholder: "sp_01ab23cd...",
        lookupBtn: "Lookup",
        zeroUploadNote: "Zero upload privacy. Only 64 char SHA-256 digests cross the network."
    )

    static let bangla = SealStrings(
        brand: "SealProof",
        tabHome: "হোম",
        tabSign: "সাইন",
        tabVerify: "যাচাই",
        tabEnvelopes: "পার্টি",
        tabAPI: "এপিআই",
        heroEyebrow: "জিরো নলেজ হাইব্রিড সাইনিং",
        heroTitle: "প্রতিটি পিডিএফ সুরক্ষিত করুন দ্বৈত ক্রিপ্টোগ্রাফিক প্রমাণে",
        heroSubtitle: "আপনার ফাইল ও প্রাইভেট কী আইফোন মেমোরি ও Secure Enclave-এ থাকে। ক্লাসিক্যাল সিগনেচার, পোস্ট কোয়ান্টাম প্রমাণ ও পাবলিক ট্রান্সপারেন্সি লগ একসাথে ব্যবহার করুন।",
        signCTA: "লোকালি পিডিএফ সাইন করুন",
        verifyCTA: "ডকুমেন্ট যাচাই করুন",
        pickPDF: "Files থেকে পিডিএফ নির্বাচন করুন",
        signerName: "স্বাক্ষরকারীর পূর্ণ নাম",
        signerOrg: "প্রতিষ্ঠান (ঐচ্ছিক)",
        reason: "স্বাক্ষরের কারণ",
        anchorToggle: "ট্রান্সপারেন্সি লগে হ্যাশ যুক্ত করুন",
        signNow: "দ্বৈত প্রমাণে পিডিএফ সাইন করুন",
        sharePDF: "স্বাক্ষরিত পিডিএফ শেয়ার করুন",
        verifyPick: "যাচাই করতে স্বাক্ষরিত পিডিএফ নিন",
        lookupPlaceholder: "sp_01ab23cd...",
        lookupBtn: "খুঁজুন",
        zeroUploadNote: "জিরো আপলোড নিরাপত্তা। কেবল ৬৪ অক্ষরের SHA-256 হ্যাশ পাঠানো হয়।"
    )
}
