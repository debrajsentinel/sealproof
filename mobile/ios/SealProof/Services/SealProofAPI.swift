import Foundation

enum SealAPIError: LocalizedError {
    case http(Int, String)

    var errorDescription: String? {
        switch self {
        case .http(let code, let body): return "HTTP \(code): \(body)"
        }
    }
}

final class SealProofAPI {
    static let shared = SealProofAPI()
    let baseURL: String

    init(baseURL: String = "https://sealproof.pages.dev") {
        self.baseURL = baseURL
    }

    func health() async throws -> HealthResponse {
        try await get("/api/v1/health")
    }

    func requestTimestamp(docHash: String) async throws -> TimestampReceipt {
        try await post("/api/v1/timestamp", body: TimestampRequest(messageImprint: docHash, nonce: nil))
    }

    func anchorLog(_ req: LogAnchorRequest) async throws -> AnchorLogResponse {
        try await post("/api/v1/logs", body: req)
    }

    func verifyLog(logId: String) async throws -> VerifyLogResponse {
        try await get("/api/v1/verify/\(logId)")
    }

    func listEnvelopes() async throws -> EnvelopesListResponse {
        try await get("/api/v1/envelopes")
    }

    func createEnvelope(_ req: CreateEnvelopeRequest) async throws -> CreateEnvelopeResponse {
        try await post("/api/v1/envelopes", body: req)
    }

    private func get<T: Decodable>(_ path: String) async throws -> T {
        guard let url = URL(string: baseURL + path) else { throw URLError(.badURL) }
        var req = URLRequest(url: url)
        req.httpMethod = "GET"
        req.timeoutInterval = 20
        let (data, res) = try await URLSession.shared.data(for: req)
        if let http = res as? HTTPURLResponse, !(200...299).contains(http.statusCode) {
            throw SealAPIError.http(http.statusCode, String(data: data, encoding: .utf8) ?? "")
        }
        return try JSONDecoder().decode(T.self, from: data)
    }

    private func post<B: Encodable, T: Decodable>(_ path: String, body: B) async throws -> T {
        guard let url = URL(string: baseURL + path) else { throw URLError(.badURL) }
        var req = URLRequest(url: url)
        req.httpMethod = "POST"
        req.timeoutInterval = 20
        req.setValue("application/json", forHTTPHeaderField: "Content-Type")
        req.httpBody = try JSONEncoder().encode(body)
        let (data, res) = try await URLSession.shared.data(for: req)
        if let http = res as? HTTPURLResponse, !(200...299).contains(http.statusCode) {
            throw SealAPIError.http(http.statusCode, String(data: data, encoding: .utf8) ?? "")
        }
        return try JSONDecoder().decode(T.self, from: data)
    }
}
