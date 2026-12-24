import Foundation

struct HealthResponse: Codable {
    let ok: Bool
    let service: String
    let persistence: String
    let zeroKnowledge: Bool
    let chainValid: Bool
    let logEntries: Int
    let headHash: String
}

struct TimestampRequest: Codable {
    let messageImprint: String
    let nonce: String?
}

struct TimestampReceipt: Codable {
    let status: String
    let issuer: String
    let mode: String
    let notice: String
    let serial: String
    let genTime: String
    let hashAlgorithm: String
    let messageImprint: String
    let nonce: String
    let tokenHash: String
    let attestationSignatureHex: String
}

struct LogAnchorRequest: Codable {
    let docHash: String
    let fileNameLabel: String
    let signerLabel: String
    let signerOrg: String
    let keySource: String
    let classicalAlg: String
    let classicalSigHash: String
    let classicalPubKeyFp: String
    let pqAlg: String
    let pqSigHash: String
    let pqPubKeyFp: String
    let webauthnBound: Bool
    let envelopeId: String?
    let inviteToken: String?
    let preferredLogId: String?
}

struct TransparencyLogEntry: Codable, Identifiable {
    let id: String
    let seq: Int
    let docHash: String
    let fileNameLabel: String
    let signerLabel: String
    let signerOrg: String
    let keySource: String
    let classicalAlg: String
    let classicalSigHash: String
    let classicalPubKeyFp: String
    let pqAlg: String
    let pqSigHash: String
    let pqPubKeyFp: String
    let webauthnBound: Bool
    let envelopeId: String?
    let prevHash: String
    let entryHash: String
    let tsaGenTime: String
    let tsaSerial: String
    let tsaTokenHash: String
    let createdAt: String
}

struct ChainIntegrity: Codable {
    let valid: Bool
    let totalEntries: Int
    let headHash: String
    let brokenAtSeq: Int?
}

struct AnchorLogResponse: Codable {
    let entry: TransparencyLogEntry
    let tsa: TimestampReceipt
}

struct VerifyLogResponse: Codable {
    let entry: TransparencyLogEntry
    let integrity: ChainIntegrity
}

struct EnvelopeSignerInput: Codable {
    let name: String
    let email: String
    let role: String
}

struct CreateEnvelopeRequest: Codable {
    let title: String
    let docHash: String
    let createdBy: String
    let expiresInDays: Int
    let signers: [EnvelopeSignerInput]
}

struct EnvelopeSigner: Codable, Identifiable {
    let id: String
    let slotOrder: Int
    let name: String
    let email: String
    let role: String
    let status: String
    let logId: String?
    let signedAt: String?
}

struct EnvelopeRecord: Codable, Identifiable {
    let id: String
    let title: String
    let docHash: String
    let status: String
    let createdBy: String
    let expiresAt: String
    let createdAt: String
    let updatedAt: String
    let signers: [EnvelopeSigner]
}

struct EnvelopesListResponse: Codable {
    let envelopes: [EnvelopeRecord]
}

struct InviteLinkItem: Codable {
    let slotOrder: Int
    let name: String
    let role: String
    let inviteToken: String
    let path: String
}

struct CreateEnvelopeResponse: Codable {
    let envelope: EnvelopeRecord
    let inviteLinks: [InviteLinkItem]
}

struct DualProofManifest: Codable {
    let version: String
    let logId: String
    let fileNameLabel: String
    let signedAt: String
    let originalDocHash: String
    let signerLabel: String
    let signerOrg: String
    let reason: String
    let keySource: String
    let classicalAlg: String
    let classicalPublicKeyB64: String
    let classicalSignatureB64: String
    let classicalPubKeyFp: String
    let pqAlg: String
    let pqProviderStatus: String
    let pqPublicKeyB64: String?
    let pqSignatureB64: String?
    let pqPubKeyFp: String
    let secureEnclaveUsed: Bool
    let tsa: TimestampReceipt?
}
