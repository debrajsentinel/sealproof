import SwiftUI
import UniformTypeIdentifiers

struct ContentView: View {
    @EnvironmentObject private var localeStore: LocaleStore
    @Binding var deepLinkLogId: String?
    @State private var selectedTab = 0

    var body: some View {
        NavigationStack {
            TabView(selection: $selectedTab) {
                HomeView(onGoSign: { selectedTab = 1 }, onGoVerify: { selectedTab = 2 })
                    .tabItem { Label(localeStore.s.tabHome, systemImage: "house") }
                    .tag(0)

                SignView()
                    .tabItem { Label(localeStore.s.tabSign, systemImage: "signature") }
                    .tag(1)

                VerifyView(initialLogId: deepLinkLogId)
                    .tabItem { Label(localeStore.s.tabVerify, systemImage: "checkmark.shield") }
                    .tag(2)

                EnvelopesView()
                    .tabItem { Label(localeStore.s.tabEnvelopes, systemImage: "person.2") }
                    .tag(3)

                APIView()
                    .tabItem { Label(localeStore.s.tabAPI, systemImage: "chevron.left.forwardslash.chevron.right") }
                    .tag(4)
            }
            .tint(SealColors.inkPrimary)
            .navigationTitle(localeStore.s.brand)
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .topBarTrailing) {
                    Button(localeStore.locale.toggleLabel) {
                        localeStore.toggle()
                    }
                    .foregroundStyle(SealColors.inkSecondary)
                }
            }
        }
        .onChange(of: deepLinkLogId) { _, newValue in
            if newValue != nil { selectedTab = 2 }
        }
    }
}

struct HomeView: View {
    @EnvironmentObject private var localeStore: LocaleStore
    let onGoSign: () -> Void
    let onGoVerify: () -> Void

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 16) {
                Text(localeStore.s.heroEyebrow)
                    .font(.system(size: 12, design: .monospaced))
                    .foregroundStyle(SealColors.inkMuted)

                Text(localeStore.s.heroTitle)
                    .font(.system(size: 32, weight: .semibold))
                    .foregroundStyle(SealColors.inkPrimary)

                Text(localeStore.s.heroSubtitle)
                    .font(.system(size: 15))
                    .foregroundStyle(SealColors.inkSecondary)

                HStack(spacing: 12) {
                    Button(localeStore.s.signCTA, action: onGoSign)
                        .buttonStyle(.borderedProminent)
                        .tint(SealColors.inkPrimary)
                        .foregroundStyle(SealColors.base)

                    Button(localeStore.s.verifyCTA, action: onGoVerify)
                        .buttonStyle(.bordered)
                        .tint(SealColors.strong)
                        .foregroundStyle(SealColors.inkPrimary)
                }

                SealCard {
                    Text("Secure Enclave P-256").font(.system(.subheadline, design: .monospaced)).foregroundStyle(SealColors.inkPrimary)
                    Text("Hardware backed signing keys bound optionally to Face ID or Touch ID.").font(.footnote).foregroundStyle(SealColors.inkSecondary)
                }
                SealCard {
                    Text("Post Quantum Ready (ML-DSA-65)").font(.system(.subheadline, design: .monospaced)).foregroundStyle(SealColors.inkPrimary)
                    Text("Pluggable FIPS 204 manifest layer wired for liboqs or Apple CryptoKit PQC.").font(.footnote).foregroundStyle(SealColors.inkSecondary)
                }
                SealCard {
                    Text("Transparency Log").font(.system(.subheadline, design: .monospaced)).foregroundStyle(SealColors.inkPrimary)
                    Text("Hash only anchoring against https://sealproof.pages.dev with QR verification.").font(.footnote).foregroundStyle(SealColors.inkSecondary)
                }
            }
            .padding(20)
        }
        .background(SealColors.base)
    }
}

struct SignView: View {
    @EnvironmentObject private var localeStore: LocaleStore
    @State private var showPicker = false
    @State private var pdfData: Data?
    @State private var fileName = ""
    @State private var docHash = ""
    @State private var signerName = ""
    @State private var signerOrg = ""
    @State private var reason = "Approved and executed"
    @State private var requireBiometrics = false
    @State private var anchorToLog = true
    @State private var isSigning = false
    @State private var errorMsg: String?
    @State private var result: SignResult?

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 16) {
                Text(localeStore.s.signCTA).font(.title2.weight(.semibold)).foregroundStyle(SealColors.inkPrimary)
                Text(localeStore.s.zeroUploadNote).font(.footnote).foregroundStyle(SealColors.inkMuted)

                SealCard {
                    Button(fileName.isEmpty ? localeStore.s.pickPDF : fileName) {
                        showPicker = true
                    }
                    .foregroundStyle(SealColors.inkPrimary)
                    if !docHash.isEmpty {
                        Text("SHA-256: \(CryptoEngine.truncateMiddle(docHash, head: 14, tail: 10))")
                            .font(.system(size: 12, design: .monospaced))
                            .foregroundStyle(SealColors.inkSecondary)
                    }
                }

                SealCard {
                    TextField(localeStore.s.signerName, text: $signerName)
                        .textFieldStyle(.roundedBorder)
                    TextField(localeStore.s.signerOrg, text: $signerOrg)
                        .textFieldStyle(.roundedBorder)
                    TextField(localeStore.s.reason, text: $reason)
                        .textFieldStyle(.roundedBorder)
                    Toggle("Require Face ID / Touch ID", isOn: $requireBiometrics)
                        .tint(SealColors.inkPrimary)
                    Toggle(localeStore.s.anchorToggle, isOn: $anchorToLog)
                        .tint(SealColors.inkPrimary)
                }

                if let errorMsg {
                    Text(errorMsg).font(.footnote).foregroundStyle(SealColors.inkPrimary)
                }

                Button {
                    Task { await executeSign() }
                } label: {
                    Text(isSigning ? "Signing locally..." : localeStore.s.signNow)
                        .frame(maxWidth: .infinity)
                }
                .buttonStyle(.borderedProminent)
                .tint(SealColors.inkPrimary)
                .foregroundStyle(SealColors.base)
                .disabled(isSigning || pdfData == nil || signerName.trimmingCharacters(in: .whitespaces).isEmpty)

                if let result {
                    SealCard {
                        Text("Signed successfully").font(.headline).foregroundStyle(SealColors.inkPrimary)
                        Text("Log ID: \(result.logId)").font(.system(size: 12, design: .monospaced)).foregroundStyle(SealColors.inkSecondary)
                        if let qr = result.qrImage {
                            Image(uiImage: qr)
                                .interpolation(.none)
                                .resizable()
                                .frame(width: 140, height: 140)
                                .padding(6)
                                .background(Color.white)
                                .clipShape(RoundedRectangle(cornerRadius: 8))
                        }
                        ShareLink(item: result.signedPDFURL) {
                            Label(localeStore.s.sharePDF, systemImage: "square.and.arrow.up")
                                .frame(maxWidth: .infinity)
                        }
                        .buttonStyle(.bordered)
                        .tint(SealColors.strong)
                        .foregroundStyle(SealColors.inkPrimary)
                    }
                }
            }
            .padding(20)
        }
        .background(SealColors.base)
        .fileImporter(isPresented: $showPicker, allowedContentTypes: [.pdf]) { res in
            if case .success(let url) = res {
                let accessed = url.startAccessingSecurityScopedResource()
                defer { if accessed { url.stopAccessingSecurityScopedResource() } }
                if let data = try? Data(contentsOf: url) {
                    pdfData = data
                    fileName = url.lastPathComponent
                    docHash = CryptoEngine.sha256Hex(data)
                    result = nil
                    errorMsg = nil
                }
            }
        }
    }

    private func executeSign() async {
        guard let data = pdfData else { return }
        isSigning = true
        errorMsg = nil
        defer { isSigning = false }
        do {
            let tsa = anchorToLog ? try? await SealProofAPI.shared.requestTimestamp(docHash: docHash) : nil
            let signed = try await CryptoEngine.signPDF(
                pdfData: data,
                fileName: fileName,
                signerName: signerName.trimmingCharacters(in: .whitespaces),
                signerOrg: signerOrg.trimmingCharacters(in: .whitespaces),
                reason: reason.trimmingCharacters(in: .whitespaces),
                requireBiometrics: requireBiometrics,
                tsaReceipt: tsa
            )
            if anchorToLog {
                _ = try? await SealProofAPI.shared.anchorLog(
                    LogAnchorRequest(
                        docHash: signed.signedDocHash,
                        fileNameLabel: fileName,
                        signerLabel: signerName.trimmingCharacters(in: .whitespaces),
                        signerOrg: signerOrg.trimmingCharacters(in: .whitespaces),
                        keySource: signed.secureEnclaveUsed ? "webauthn_hybrid" : "ephemeral_dual",
                        classicalAlg: signed.classicalAlg,
                        classicalSigHash: signed.classicalSigHash,
                        classicalPubKeyFp: signed.classicalPubKeyFp,
                        pqAlg: signed.pqAlg,
                        pqSigHash: signed.pqSigHash,
                        pqPubKeyFp: signed.pqPubKeyFp,
                        webauthnBound: signed.secureEnclaveUsed,
                        envelopeId: nil,
                        inviteToken: nil,
                        preferredLogId: signed.logId
                    )
                )
            }
            result = signed
        } catch {
            errorMsg = error.localizedDescription
        }
    }
}

struct VerifyView: View {
    @EnvironmentObject private var localeStore: LocaleStore
    let initialLogId: String?
    @State private var showPicker = false
    @State private var report: VerifyReport?
    @State private var queryId = ""
    @State private var logEntry: TransparencyLogEntry?
    @State private var logError: String?

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 16) {
                Text(localeStore.s.verifyCTA).font(.title2.weight(.semibold)).foregroundStyle(SealColors.inkPrimary)

                SealCard {
                    Button(localeStore.s.verifyPick) { showPicker = true }
                        .foregroundStyle(SealColors.inkPrimary)
                    if let report {
                        Text(report.classicalSignatureValid ? "Signature valid" : "Signature invalid or unsigned")
                            .font(.headline).foregroundStyle(SealColors.inkPrimary)
                        Text("SHA-256: \(CryptoEngine.truncateMiddle(report.fileSha256, head: 12, tail: 10))")
                            .font(.system(size: 12, design: .monospaced)).foregroundStyle(SealColors.inkSecondary)
                        if let label = report.signerLabel {
                            Text("Signer: \(label)").font(.footnote).foregroundStyle(SealColors.inkSecondary)
                        }
                        ForEach(report.errors, id: \.self) { err in
                            Text(err).font(.caption).foregroundStyle(SealColors.inkMuted)
                        }
                    }
                }

                SealCard {
                    TextField(localeStore.s.lookupPlaceholder, text: $queryId)
                        .textFieldStyle(.roundedBorder)
                        .autocorrectionDisabled()
                        .textInputAutocapitalization(.never)
                    Button(localeStore.s.lookupBtn) {
                        Task { await lookupLog() }
                    }
                    .buttonStyle(.borderedProminent)
                    .tint(SealColors.inkPrimary)
                    .foregroundStyle(SealColors.base)

                    if let logError {
                        Text(logError).font(.footnote).foregroundStyle(SealColors.inkMuted)
                    }
                    if let logEntry {
                        Text("Anchored #\(logEntry.seq) · \(logEntry.signerLabel)").font(.headline).foregroundStyle(SealColors.inkPrimary)
                        Text("Entry: \(CryptoEngine.truncateMiddle(logEntry.entryHash, head: 12, tail: 10))")
                            .font(.system(size: 12, design: .monospaced)).foregroundStyle(SealColors.inkSecondary)
                    }
                }
            }
            .padding(20)
        }
        .background(SealColors.base)
        .onAppear {
            if let initialLogId, !initialLogId.isEmpty {
                queryId = initialLogId
                Task { await lookupLog() }
            }
        }
        .fileImporter(isPresented: $showPicker, allowedContentTypes: [.pdf]) { res in
            if case .success(let url) = res {
                let accessed = url.startAccessingSecurityScopedResource()
                defer { if accessed { url.stopAccessingSecurityScopedResource() } }
                if let data = try? Data(contentsOf: url) {
                    report = CryptoEngine.verifyPDF(data: data)
                }
            }
        }
    }

    private func lookupLog() async {
        logError = nil
        logEntry = nil
        let id = queryId.trimmingCharacters(in: .whitespaces)
        guard !id.isEmpty else { return }
        do {
            let res = try await SealProofAPI.shared.verifyLog(logId: id)
            logEntry = res.entry
        } catch {
            logError = error.localizedDescription
        }
    }
}

struct EnvelopesView: View {
    @State private var envelopes: [EnvelopeRecord] = []
    @State private var loading = false

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 16) {
                Text("Multi party envelopes").font(.title2.weight(.semibold)).foregroundStyle(SealColors.inkPrimary)
                if loading {
                    ProgressView().tint(SealColors.inkPrimary)
                } else if envelopes.isEmpty {
                    SealCard {
                        Text("No envelopes anchored yet.").foregroundStyle(SealColors.inkSecondary)
                    }
                }
                ForEach(envelopes) { env in
                    SealCard {
                        Text(env.title).font(.headline).foregroundStyle(SealColors.inkPrimary)
                        Text("\(env.id) · \(env.status)").font(.system(size: 12, design: .monospaced)).foregroundStyle(SealColors.inkMuted)
                        ForEach(env.signers) { s in
                            Text("\(s.slotOrder). \(s.name) (\(s.role)) — \(s.status)").font(.footnote).foregroundStyle(SealColors.inkSecondary)
                        }
                    }
                }
            }
            .padding(20)
        }
        .background(SealColors.base)
        .task {
            loading = true
            defer { loading = false }
            envelopes = (try? await SealProofAPI.shared.listEnvelopes().envelopes) ?? []
        }
    }
}

struct APIView: View {
    @State private var output = "Tap Check Health to query https://sealproof.pages.dev"

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 16) {
                Text("Backend API").font(.title2.weight(.semibold)).foregroundStyle(SealColors.inkPrimary)
                SealCard {
                    Text("GET /api/v1/health").font(.system(.subheadline, design: .monospaced)).foregroundStyle(SealColors.inkPrimary)
                    Text("GET /api/v1/logs").font(.system(.subheadline, design: .monospaced)).foregroundStyle(SealColors.inkPrimary)
                    Text("POST /api/v1/timestamp").font(.system(.subheadline, design: .monospaced)).foregroundStyle(SealColors.inkPrimary)
                    Text("POST /api/v1/envelopes").font(.system(.subheadline, design: .monospaced)).foregroundStyle(SealColors.inkPrimary)
                    Button("Check Health") {
                        Task {
                            do {
                                let h = try await SealProofAPI.shared.health()
                                output = "ok=\(h.ok)\npersistence=\(h.persistence)\nchainValid=\(h.chainValid)\nlogEntries=\(h.logEntries)"
                            } catch {
                                output = "Error: \(error.localizedDescription)"
                            }
                        }
                    }
                    .buttonStyle(.borderedProminent)
                    .tint(SealColors.inkPrimary)
                    .foregroundStyle(SealColors.base)

                    Text(output)
                        .font(.system(size: 12, design: .monospaced))
                        .foregroundStyle(SealColors.inkSecondary)
                }
            }
            .padding(20)
        }
        .background(SealColors.base)
    }
}
