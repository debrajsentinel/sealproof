package app.sealproof.android.data

import kotlinx.serialization.Serializable

@Serializable
data class HealthResponse(
    val ok: Boolean,
    val service: String,
    val persistence: String,
    val zeroKnowledge: Boolean,
    val chainValid: Boolean,
    val logEntries: Int,
    val headHash: String,
)

@Serializable
data class TimestampRequest(
    val messageImprint: String,
    val nonce: String? = null,
)

@Serializable
data class TimestampReceipt(
    val status: String,
    val issuer: String,
    val mode: String,
    val notice: String,
    val serial: String,
    val genTime: String,
    val hashAlgorithm: String,
    val messageImprint: String,
    val nonce: String,
    val tokenHash: String,
    val attestationSignatureHex: String,
)

@Serializable
data class LogAnchorRequest(
    val docHash: String,
    val fileNameLabel: String,
    val signerLabel: String,
    val signerOrg: String = "",
    val keySource: String,
    val classicalAlg: String,
    val classicalSigHash: String,
    val classicalPubKeyFp: String,
    val pqAlg: String,
    val pqSigHash: String,
    val pqPubKeyFp: String,
    val webauthnBound: Boolean = false,
    val envelopeId: String? = null,
    val inviteToken: String? = null,
    val preferredLogId: String? = null,
)

@Serializable
data class TransparencyLogEntry(
    val id: String,
    val seq: Int,
    val docHash: String,
    val fileNameLabel: String,
    val signerLabel: String,
    val signerOrg: String = "",
    val keySource: String,
    val classicalAlg: String,
    val classicalSigHash: String,
    val classicalPubKeyFp: String,
    val pqAlg: String,
    val pqSigHash: String,
    val pqPubKeyFp: String,
    val webauthnBound: Boolean,
    val envelopeId: String? = null,
    val prevHash: String,
    val entryHash: String,
    val tsaGenTime: String,
    val tsaSerial: String,
    val tsaTokenHash: String,
    val createdAt: String,
)

@Serializable
data class ChainIntegrity(
    val valid: Boolean,
    val totalEntries: Int,
    val headHash: String,
    val brokenAtSeq: Int? = null,
)

@Serializable
data class AnchorLogResponse(
    val entry: TransparencyLogEntry,
    val tsa: TimestampReceipt,
)

@Serializable
data class LogsListResponse(
    val entries: List<TransparencyLogEntry>,
    val integrity: ChainIntegrity,
)

@Serializable
data class VerifyLogResponse(
    val entry: TransparencyLogEntry,
    val integrity: ChainIntegrity,
)

@Serializable
data class EnvelopeSignerInput(
    val name: String,
    val email: String,
    val role: String = "signer",
)

@Serializable
data class CreateEnvelopeRequest(
    val title: String,
    val docHash: String,
    val createdBy: String,
    val expiresInDays: Int = 14,
    val signers: List<EnvelopeSignerInput>,
)

@Serializable
data class EnvelopeSigner(
    val id: String,
    val slotOrder: Int,
    val name: String,
    val email: String,
    val role: String,
    val status: String,
    val logId: String? = null,
    val signedAt: String? = null,
)

@Serializable
data class EnvelopeRecord(
    val id: String,
    val title: String,
    val docHash: String,
    val status: String,
    val createdBy: String,
    val expiresAt: String,
    val createdAt: String,
    val updatedAt: String,
    val signers: List<EnvelopeSigner>,
)

@Serializable
data class EnvelopesListResponse(
    val envelopes: List<EnvelopeRecord>,
)

@Serializable
data class InviteLinkItem(
    val slotOrder: Int,
    val name: String,
    val role: String,
    val inviteToken: String,
    val path: String,
)

@Serializable
data class CreateEnvelopeResponse(
    val envelope: EnvelopeRecord,
    val inviteLinks: List<InviteLinkItem>,
)

@Serializable
data class DualProofManifest(
    val version: String = "sealproof.v1",
    val logId: String,
    val fileNameLabel: String,
    val signedAt: String,
    val originalDocHash: String,
    val signerLabel: String,
    val signerOrg: String,
    val reason: String,
    val keySource: String,
    val padesAlg: String,
    val padesCertSubject: String,
    val padesCertFingerprint: String,
    val hardwareAlg: String,
    val hardwarePubKeyFp: String,
    val hardwareSignatureB64: String,
    val pqAlg: String,
    val pqStandard: String = "FIPS-204",
    val pqPubKeyB64: String,
    val pqSigB64: String,
    val pqPubKeyFp: String,
    val tsa: TimestampReceipt? = null,
    val envelopeId: String? = null,
)
