package app.sealproof.android.data

import app.sealproof.android.BuildConfig
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import java.io.IOException
import java.util.concurrent.TimeUnit

class SealProofApi(
    private val baseUrl: String = BuildConfig.API_BASE_URL,
) {
    private val json = Json { ignoreUnknownKeys = true }
    private val jsonMedia = "application/json; charset=utf-8".toMediaType()
    private val client = OkHttpClient.Builder()
        .connectTimeout(15, TimeUnit.SECONDS)
        .readTimeout(20, TimeUnit.SECONDS)
        .build()

    suspend fun health(): HealthResponse = get("/api/v1/health")

    suspend fun listLogs(limit: Int = 15): LogsListResponse =
        get("/api/v1/logs?limit=$limit")

    suspend fun verifyLog(logId: String): VerifyLogResponse =
        get("/api/v1/verify/$logId")

    suspend fun requestTimestamp(docHash: String): TimestampReceipt =
        post("/api/v1/timestamp", json.encodeToString(TimestampRequest(messageImprint = docHash)))

    suspend fun anchorLog(req: LogAnchorRequest): AnchorLogResponse =
        post("/api/v1/logs", json.encodeToString(req))

    suspend fun listEnvelopes(): EnvelopesListResponse =
        get("/api/v1/envelopes")

    suspend fun createEnvelope(req: CreateEnvelopeRequest): CreateEnvelopeResponse =
        post("/api/v1/envelopes", json.encodeToString(req))

    private suspend inline fun <reified T> get(path: String): T = withContext(Dispatchers.IO) {
        val request = Request.Builder()
            .url("$baseUrl$path")
            .get()
            .build()
        client.newCall(request).execute().use { res ->
            val body = res.body?.string().orEmpty()
            if (!res.isSuccessful) {
                throw IOException("HTTP ${res.code}: $body")
            }
            json.decodeFromString<T>(body)
        }
    }

    private suspend inline fun <reified T> post(path: String, jsonBody: String): T =
        withContext(Dispatchers.IO) {
            val request = Request.Builder()
                .url("$baseUrl$path")
                .post(jsonBody.toRequestBody(jsonMedia))
                .build()
            client.newCall(request).execute().use { res ->
                val body = res.body?.string().orEmpty()
                if (!res.isSuccessful) {
                    throw IOException("HTTP ${res.code}: $body")
                }
                json.decodeFromString<T>(body)
            }
        }
}
