package app.sealproof.android.ui

import android.content.Intent
import android.net.Uri
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.Checkbox
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.core.content.FileProvider
import app.sealproof.android.crypto.BiometricAuthHelper
import app.sealproof.android.crypto.CryptoUtils
import androidx.fragment.app.FragmentActivity
import app.sealproof.android.crypto.DualPdfEngine
import app.sealproof.android.crypto.DualSignResult
import app.sealproof.android.crypto.PdfVerificationResult
import app.sealproof.android.data.CreateEnvelopeRequest
import app.sealproof.android.data.EnvelopeRecord
import app.sealproof.android.data.EnvelopeSignerInput
import app.sealproof.android.data.LogAnchorRequest
import app.sealproof.android.data.SealProofApi
import app.sealproof.android.data.TransparencyLogEntry
import app.sealproof.android.i18n.SealStrings
import app.sealproof.android.ui.theme.SealColors
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.io.File

@Composable
private fun SealCard(content: @Composable () -> Unit) {
    Card(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(16.dp),
        colors = CardDefaults.cardColors(containerColor = SealColors.Card),
        border = BorderStroke(1.dp, SealColors.Subtle),
    ) {
        Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
            content()
        }
    }
}

@Composable
fun HomeScreen(
    strings: SealStrings,
    onGoSign: () -> Unit,
    onGoVerify: () -> Unit,
    modifier: Modifier = Modifier,
) {
    Column(
        modifier = modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(20.dp),
        verticalArrangement = Arrangement.spacedBy(16.dp)
    ) {
        Text(
            strings.heroEyebrow.uppercase(),
            fontFamily = FontFamily.Monospace,
            fontSize = 12.sp,
            color = SealColors.InkMuted
        )
        Text(
            strings.heroTitle,
            fontSize = 32.sp,
            lineHeight = 36.sp,
            fontWeight = FontWeight.SemiBold,
            color = SealColors.InkPrimary
        )
        Text(
            strings.heroSubtitle,
            fontSize = 15.sp,
            lineHeight = 22.sp,
            color = SealColors.InkSecondary
        )
        Row(horizontalArrangement = Arrangement.spacedBy(12.dp)) {
            Button(
                onClick = onGoSign,
                colors = ButtonDefaults.buttonColors(
                    containerColor = SealColors.InkPrimary,
                    contentColor = SealColors.Base
                ),
                shape = RoundedCornerShape(8.dp)
            ) {
                Text(strings.signCta, fontWeight = FontWeight.SemiBold)
            }
            OutlinedButton(
                onClick = onGoVerify,
                border = BorderStroke(1.dp, SealColors.Strong),
                shape = RoundedCornerShape(8.dp)
            ) {
                Text(strings.verifyCta, color = SealColors.InkPrimary)
            }
        }
        Spacer(Modifier.height(4.dp))
        SealCard {
            Text("PAdES PKCS#7", fontFamily = FontFamily.Monospace, color = SealColors.InkPrimary)
            Text("Detached CMS ByteRange signature embedded in standard PDF dictionaries.", color = SealColors.InkSecondary, fontSize = 14.sp)
        }
        SealCard {
            Text("ML-DSA-65 (FIPS 204)", fontFamily = FontFamily.Monospace, color = SealColors.InkPrimary)
            Text("Post quantum lattice proof bound to the document digest and certificate fingerprint.", color = SealColors.InkSecondary, fontSize = 14.sp)
        }
        SealCard {
            Text("Android Keystore (TEE / StrongBox)", fontFamily = FontFamily.Monospace, color = SealColors.InkPrimary)
            Text("Hardware backed ECDSA P-256 assertion generated inside secure silicon.", color = SealColors.InkSecondary, fontSize = 14.sp)
        }
    }
}

@Composable
fun SignScreen(strings: SealStrings, modifier: Modifier = Modifier) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    val api = remember { SealProofApi() }

    var pdfBytes by remember { mutableStateOf<ByteArray?>(null) }
    var fileName by remember { mutableStateOf("") }
    var docHash by remember { mutableStateOf("") }
    var signerName by remember { mutableStateOf("") }
    var signerOrg by remember { mutableStateOf("") }
    var reason by remember { mutableStateOf("Approved and executed") }
    var anchorToLog by remember { mutableStateOf(true) }
    var requireBiometric by remember { mutableStateOf(true) }
    var isSigning by remember { mutableStateOf(false) }
    var statusError by remember { mutableStateOf<String?>(null) }
    var result by remember { mutableStateOf<DualSignResult?>(null) }

    val picker = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri: Uri? ->
        uri ?: return@rememberLauncherForActivityResult
        val bytes = context.contentResolver.openInputStream(uri)?.use { it.readBytes() } ?: return@rememberLauncherForActivityResult
        pdfBytes = bytes
        fileName = uri.lastPathSegment?.substringAfterLast('/') ?: "document.pdf"
        docHash = CryptoUtils.sha256Hex(bytes)
        result = null
        statusError = null
    }

    Column(
        modifier = modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(20.dp),
        verticalArrangement = Arrangement.spacedBy(16.dp)
    ) {
        Text(strings.signCta, fontSize = 24.sp, fontWeight = FontWeight.SemiBold, color = SealColors.InkPrimary)
        Text(strings.zeroUploadNote, fontSize = 13.sp, color = SealColors.InkMuted)

        SealCard {
            OutlinedButton(
                onClick = { picker.launch(arrayOf("application/pdf")) },
                border = BorderStroke(1.dp, SealColors.Strong),
                modifier = Modifier.fillMaxWidth()
            ) {
                Text(if (fileName.isBlank()) strings.pickPdf else fileName, color = SealColors.InkPrimary)
            }
            if (docHash.isNotBlank()) {
                Text(
                    "SHA-256: ${CryptoUtils.truncateMiddle(docHash, 14, 12)}",
                    fontFamily = FontFamily.Monospace,
                    fontSize = 12.sp,
                    color = SealColors.InkSecondary
                )
            }
        }

        SealCard {
            OutlinedTextField(
                value = signerName,
                onValueChange = { signerName = it },
                label = { Text(strings.signerNameLabel) },
                modifier = Modifier.fillMaxWidth(),
                singleLine = true
            )
            OutlinedTextField(
                value = signerOrg,
                onValueChange = { signerOrg = it },
                label = { Text(strings.signerOrgLabel) },
                modifier = Modifier.fillMaxWidth(),
                singleLine = true
            )
            OutlinedTextField(
                value = reason,
                onValueChange = { reason = it },
                label = { Text(strings.reasonLabel) },
                modifier = Modifier.fillMaxWidth(),
                singleLine = true
            )
            Row(verticalAlignment = Alignment.CenterVertically) {
                Checkbox(checked = requireBiometric, onCheckedChange = { requireBiometric = it })
                Text("Require Fingerprint / Face Unlock before signing", fontSize = 13.sp, color = SealColors.InkSecondary)
            }
            Row(verticalAlignment = Alignment.CenterVertically) {
                Checkbox(checked = anchorToLog, onCheckedChange = { anchorToLog = it })
                Text(strings.anchorToggle, fontSize = 13.sp, color = SealColors.InkSecondary)
            }
        }

        if (statusError != null) {
            Text(statusError!!, color = SealColors.InkPrimary, fontSize = 13.sp)
        }

        Button(
            enabled = !isSigning && pdfBytes != null && signerName.isNotBlank(),
            onClick = {
                val performSign: () -> Unit = {
                    scope.launch {
                        isSigning = true
                        statusError = null
                        try {
                            val tsa = if (anchorToLog) runCatching { api.requestTimestamp(docHash) }.getOrNull() else null
                            val signed = withContext(Dispatchers.Default) {
                                DualPdfEngine.signPdfDual(
                                    packageManager = context.packageManager,
                                    pdfBytes = pdfBytes!!,
                                    fileName = fileName,
                                    signerName = signerName.trim(),
                                    signerOrg = signerOrg.trim(),
                                    reason = reason.trim(),
                                    keySource = if (requireBiometric) "webauthn_hybrid" else "ephemeral_dual",
                                    tsaReceipt = tsa
                                )
                            }
                            if (anchorToLog) {
                                runCatching {
                                    api.anchorLog(
                                        LogAnchorRequest(
                                            docHash = signed.signedPdfSha256,
                                            fileNameLabel = fileName,
                                            signerLabel = signerName.trim(),
                                            signerOrg = signerOrg.trim(),
                                            keySource = if (requireBiometric) "webauthn_hybrid" else "ephemeral_dual",
                                            classicalAlg = signed.classicalAlg,
                                            classicalSigHash = signed.classicalSigHash,
                                            classicalPubKeyFp = signed.classicalPubKeyFp,
                                            pqAlg = signed.pqAlg,
                                            pqSigHash = signed.pqSigHash,
                                            pqPubKeyFp = signed.pqPubKeyFp,
                                            webauthnBound = requireBiometric,
                                            preferredLogId = signed.logId
                                        )
                                    )
                                }
                            }
                            result = signed
                        } catch (e: Exception) {
                            statusError = e.message ?: "Signing failed."
                        } finally {
                            isSigning = false
                        }
                    }
                }
                val activity = context as? FragmentActivity
                if (requireBiometric && activity != null && BiometricAuthHelper.canAuthenticate(activity)) {
                    BiometricAuthHelper.authenticate(
                        activity = activity,
                        subtitle = "Hash: ${CryptoUtils.truncateMiddle(docHash, 10, 8)}",
                        onSuccess = performSign,
                        onError = { msg -> statusError = msg }
                    )
                } else {
                    performSign()
                }
            },
            colors = ButtonDefaults.buttonColors(
                containerColor = SealColors.InkPrimary,
                contentColor = SealColors.Base
            ),
            modifier = Modifier.fillMaxWidth()
        ) {
            Text(if (isSigning) "Signing locally..." else strings.signNow)
        }

        result?.let { r ->
            val qrBmp = remember(r.logId) {
                CryptoUtils.generateQrBitmap("https://sealproof.pages.dev/verify/${r.logId}", 240)
            }
            SealCard {
                Text("Dual signature sealed", fontWeight = FontWeight.SemiBold, color = SealColors.InkPrimary)
                Text("Log ID: ${r.logId}", fontFamily = FontFamily.Monospace, fontSize = 12.sp, color = SealColors.InkSecondary)
                Image(
                    bitmap = qrBmp.asImageBitmap(),
                    contentDescription = "Verification QR code",
                    modifier = Modifier.size(140.dp).background(SealColors.InkPrimary).padding(4.dp)
                )
                Button(
                    onClick = {
                        val dir = File(context.cacheDir, "signed").apply { mkdirs() }
                        val outFile = File(dir, "${r.logId}.sealproof.pdf").apply {
                            writeBytes(r.signedPdfBytes)
                        }
                        val uri = FileProvider.getUriForFile(
                            context,
                            "${context.packageName}.fileprovider",
                            outFile
                        )
                        val share = Intent(Intent.ACTION_SEND).apply {
                            type = "application/pdf"
                            putExtra(Intent.EXTRA_STREAM, uri)
                            addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
                        }
                        context.startActivity(Intent.createChooser(share, strings.sharePdf))
                    },
                    colors = ButtonDefaults.buttonColors(
                        containerColor = SealColors.InkPrimary,
                        contentColor = SealColors.Base
                    ),
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Text(strings.sharePdf)
                }
            }
        }
    }
}

@Composable
fun VerifyScreen(strings: SealStrings, initialLogId: String?, modifier: Modifier = Modifier) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    val api = remember { SealProofApi() }

    var report by remember { mutableStateOf<PdfVerificationResult?>(null) }
    var queryId by remember { mutableStateOf(initialLogId.orEmpty()) }
    var logEntry by remember { mutableStateOf<TransparencyLogEntry?>(null) }
    var logError by remember { mutableStateOf<String?>(null) }

    val picker = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri: Uri? ->
        uri ?: return@rememberLauncherForActivityResult
        scope.launch {
            val bytes = context.contentResolver.openInputStream(uri)?.use { it.readBytes() } ?: return@launch
            report = withContext(Dispatchers.Default) { DualPdfEngine.verifyPdf(bytes) }
        }
    }

    LaunchedEffect(initialLogId) {
        if (!initialLogId.isNullOrBlank()) {
            runCatching { api.verifyLog(initialLogId) }
                .onSuccess { logEntry = it.entry }
                .onFailure { logError = it.message }
        }
    }

    Column(
        modifier = modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(20.dp),
        verticalArrangement = Arrangement.spacedBy(16.dp)
    ) {
        Text(strings.verifyCta, fontSize = 24.sp, fontWeight = FontWeight.SemiBold, color = SealColors.InkPrimary)
        SealCard {
            OutlinedButton(
                onClick = { picker.launch(arrayOf("application/pdf")) },
                border = BorderStroke(1.dp, SealColors.Strong),
                modifier = Modifier.fillMaxWidth()
            ) {
                Text(strings.verifyPick, color = SealColors.InkPrimary)
            }
            report?.let { r ->
                Text("Status: ${r.overallStatus}", fontWeight = FontWeight.SemiBold, color = SealColors.InkPrimary)
                Text("SHA-256: ${CryptoUtils.truncateMiddle(r.fileSha256, 12, 10)}", fontFamily = FontFamily.Monospace, fontSize = 12.sp, color = SealColors.InkSecondary)
                r.padesSignerCn?.let { Text("Certificate CN: $it", color = SealColors.InkSecondary, fontSize = 13.sp) }
                r.errors.forEach { Text(it, color = SealColors.InkMuted, fontSize = 12.sp) }
            }
        }

        SealCard {
            OutlinedTextField(
                value = queryId,
                onValueChange = { queryId = it },
                placeholder = { Text(strings.lookupPlaceholder) },
                modifier = Modifier.fillMaxWidth(),
                singleLine = true
            )
            Button(
                onClick = {
                    scope.launch {
                        logError = null
                        logEntry = null
                        runCatching { api.verifyLog(queryId.trim()) }
                            .onSuccess { logEntry = it.entry }
                            .onFailure { logError = it.message }
                    }
                },
                colors = ButtonDefaults.buttonColors(
                    containerColor = SealColors.InkPrimary,
                    contentColor = SealColors.Base
                ),
                modifier = Modifier.fillMaxWidth()
            ) {
                Text(strings.lookupBtn)
            }
            logError?.let { Text(it, color = SealColors.InkMuted, fontSize = 13.sp) }
            logEntry?.let { e ->
                Text("Anchored #${e.seq} · ${e.signerLabel}", color = SealColors.InkPrimary, fontWeight = FontWeight.SemiBold)
                Text("Doc: ${CryptoUtils.truncateMiddle(e.docHash, 12, 10)}", fontFamily = FontFamily.Monospace, fontSize = 12.sp, color = SealColors.InkSecondary)
                Text("Entry: ${CryptoUtils.truncateMiddle(e.entryHash, 12, 10)}", fontFamily = FontFamily.Monospace, fontSize = 12.sp, color = SealColors.InkSecondary)
            }
        }
    }
}

@Composable
fun EnvelopesScreen(strings: SealStrings, modifier: Modifier = Modifier) {
    val scope = rememberCoroutineScope()
    val api = remember { SealProofApi() }

    var envelopes by remember { mutableStateOf<List<EnvelopeRecord>>(emptyList()) }
    var title by remember { mutableStateOf("") }
    var docHash by remember { mutableStateOf("") }
    var ownerEmail by remember { mutableStateOf("") }
    var signerName by remember { mutableStateOf("") }
    var signerEmail by remember { mutableStateOf("") }
    var message by remember { mutableStateOf<String?>(null) }

    LaunchedEffect(Unit) {
        runCatching { api.listEnvelopes() }.onSuccess { envelopes = it.envelopes }
    }

    Column(
        modifier = modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(20.dp),
        verticalArrangement = Arrangement.spacedBy(16.dp)
    ) {
        Text(strings.createEnvelopeTitle, fontSize = 24.sp, fontWeight = FontWeight.SemiBold, color = SealColors.InkPrimary)
        SealCard {
            OutlinedTextField(value = title, onValueChange = { title = it }, label = { Text("Envelope title") }, modifier = Modifier.fillMaxWidth(), singleLine = true)
            OutlinedTextField(value = docHash, onValueChange = { docHash = it }, label = { Text("Document SHA-256 hex") }, modifier = Modifier.fillMaxWidth(), singleLine = true)
            OutlinedTextField(value = ownerEmail, onValueChange = { ownerEmail = it }, label = { Text("Coordinator email") }, modifier = Modifier.fillMaxWidth(), singleLine = true)
            OutlinedTextField(value = signerName, onValueChange = { signerName = it }, label = { Text("Signer name") }, modifier = Modifier.fillMaxWidth(), singleLine = true)
            OutlinedTextField(value = signerEmail, onValueChange = { signerEmail = it }, label = { Text("Signer email") }, modifier = Modifier.fillMaxWidth(), singleLine = true)
            Button(
                onClick = {
                    scope.launch {
                        runCatching {
                            api.createEnvelope(
                                CreateEnvelopeRequest(
                                    title = title.trim(),
                                    docHash = docHash.trim().lowercase(),
                                    createdBy = ownerEmail.trim(),
                                    signers = listOf(EnvelopeSignerInput(signerName.trim(), signerEmail.trim()))
                                )
                            )
                        }.onSuccess {
                            message = "Created envelope ${it.envelope.id} with ${it.inviteLinks.size} invite link(s)."
                            title = ""; docHash = ""; signerName = ""; signerEmail = ""
                            runCatching { api.listEnvelopes() }.onSuccess { r -> envelopes = r.envelopes }
                        }.onFailure { message = it.message }
                    }
                },
                colors = ButtonDefaults.buttonColors(containerColor = SealColors.InkPrimary, contentColor = SealColors.Base),
                modifier = Modifier.fillMaxWidth()
            ) {
                Text(strings.createEnvelopeBtn)
            }
            message?.let { Text(it, color = SealColors.InkSecondary, fontSize = 13.sp) }
        }

        envelopes.forEach { env ->
            SealCard {
                Text(env.title, fontWeight = FontWeight.SemiBold, color = SealColors.InkPrimary)
                Text("${env.id} · ${env.status}", fontFamily = FontFamily.Monospace, fontSize = 12.sp, color = SealColors.InkMuted)
                env.signers.forEach { s ->
                    Text("${s.slotOrder}. ${s.name} (${s.role}) — ${s.status}", fontSize = 13.sp, color = SealColors.InkSecondary)
                }
            }
        }
    }
}

@Composable
fun ApiScreen(modifier: Modifier = Modifier) {
    val scope = rememberCoroutineScope()
    val api = remember { SealProofApi() }
    var output by remember { mutableStateOf("Tap Check Health to query https://sealproof.pages.dev") }

    Column(
        modifier = modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(20.dp),
        verticalArrangement = Arrangement.spacedBy(16.dp)
    ) {
        Text("Backend API", fontSize = 24.sp, fontWeight = FontWeight.SemiBold, color = SealColors.InkPrimary)
        SealCard {
            Text("GET /api/v1/health", fontFamily = FontFamily.Monospace, color = SealColors.InkPrimary)
            Text("GET /api/v1/logs", fontFamily = FontFamily.Monospace, color = SealColors.InkPrimary)
            Text("POST /api/v1/timestamp", fontFamily = FontFamily.Monospace, color = SealColors.InkPrimary)
            Text("POST /api/v1/envelopes", fontFamily = FontFamily.Monospace, color = SealColors.InkPrimary)
            Button(
                onClick = {
                    scope.launch {
                        runCatching { api.health() }
                            .onSuccess { h ->
                                output = "ok=${h.ok}\npersistence=${h.persistence}\nchainValid=${h.chainValid}\nlogEntries=${h.logEntries}"
                            }
                            .onFailure { output = "Error: ${it.message}" }
                    }
                },
                colors = ButtonDefaults.buttonColors(containerColor = SealColors.InkPrimary, contentColor = SealColors.Base),
                modifier = Modifier.fillMaxWidth()
            ) {
                Text("Check Health")
            }
            Text(output, fontFamily = FontFamily.Monospace, fontSize = 12.sp, color = SealColors.InkSecondary)
        }
    }
}
