package com.lazyflow.security.threat

import android.util.Base64
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.json.JSONObject
import java.net.HttpURLConnection
import java.net.URL

data class VtReport(
    val ok: Boolean,
    val malicious: Int = 0,
    val suspicious: Int = 0,
    val harmless: Int = 0,
    val undetected: Int = 0,
    val summary: String
) {
    val total: Int get() = malicious + suspicious + harmless + undetected
    val isFlagged: Boolean get() = malicious > 0 || suspicious > 0
}

/**
 * Optional user-supplied VirusTotal v3 cross-checker.
 * - Zero hardcoded keys. Only called when the user provides their own API key in Settings.
 * - Zero file uploads: file checks send ONLY the SHA-256 hash.
 */
object VirusTotalClient {
    suspend fun checkFileHash(apiKey: String, sha256: String): VtReport = withContext(Dispatchers.IO) {
        val key = apiKey.trim()
        val hash = sha256.trim().lowercase()
        if (key.isBlank() || hash.length != 64) {
            return@withContext VtReport(ok = false, summary = "No VirusTotal key configured.")
        }
        queryStats("https://www.virustotal.com/api/v3/files/$hash", key, "file hash")
    }

    suspend fun checkUrl(apiKey: String, urlStr: String): VtReport = withContext(Dispatchers.IO) {
        val key = apiKey.trim()
        val clean = urlStr.trim()
        if (key.isBlank() || clean.isBlank()) {
            return@withContext VtReport(ok = false, summary = "No VirusTotal key configured.")
        }
        val urlId = Base64.encodeToString(
            clean.toByteArray(Charsets.UTF_8),
            Base64.URL_SAFE or Base64.NO_PADDING or Base64.NO_WRAP
        )
        queryStats("https://www.virustotal.com/api/v3/urls/$urlId", key, "URL")
    }

    private fun queryStats(endpoint: String, apiKey: String, kind: String): VtReport {
        return runCatching {
            val conn = (URL(endpoint).openConnection() as HttpURLConnection).apply {
                requestMethod = "GET"
                connectTimeout = 6000
                readTimeout = 8000
                setRequestProperty("x-apikey", apiKey)
                setRequestProperty("Accept", "application/json")
            }
            try {
                val code = conn.responseCode
                when {
                    code == 404 -> VtReport(ok = true, summary = "Not yet indexed on VirusTotal ($kind).")
                    code == 401 || code == 403 -> VtReport(ok = false, summary = "Invalid VirusTotal API key.")
                    code == 429 -> VtReport(ok = false, summary = "VirusTotal rate limit reached (try later).")
                    code !in 200..299 -> VtReport(ok = false, summary = "VirusTotal HTTP $code.")
                    else -> {
                        val body = conn.inputStream.bufferedReader().use { it.readText() }
                        val stats = JSONObject(body)
                            .getJSONObject("data")
                            .getJSONObject("attributes")
                            .getJSONObject("last_analysis_stats")
                        val mal = stats.optInt("malicious", 0)
                        val sus = stats.optInt("suspicious", 0)
                        val harm = stats.optInt("harmless", 0)
                        val und = stats.optInt("undetected", 0)
                        val total = mal + sus + harm + und
                        val label = when {
                            mal > 0 -> "VirusTotal: $mal/$total engines flagged malicious"
                            sus > 0 -> "VirusTotal: $sus/$total engines marked suspicious"
                            else -> "VirusTotal: 0/$total engines flagged ($kind clean)"
                        }
                        VtReport(true, mal, sus, harm, und, label)
                    }
                }
            } finally {
                conn.disconnect()
            }
        }.getOrElse { err ->
            VtReport(ok = false, summary = "VirusTotal lookup failed: ${err.message ?: "network error"}")
        }
    }
}
