package com.lazyflow.security.data

import android.content.Context
import com.lazyflow.security.core.NativeEngine
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.File
import java.net.HttpURLConnection
import java.net.URL

data class FeedUpdateResult(
    val ok: Boolean,
    val totalDomains: Int,
    val summary: String
)

/**
 * Privacy-first manual threat-feed updater.
 * Downloads curated public open-source domain lists directly over HTTPS with zero user telemetry,
 * validates non-empty responses, writes atomically to private app storage, and reloads Rust Core.
 */
object FeedUpdater {
    private val SOURCES = listOf(
        "phishing.txt" to "https://urlhaus.abuse.ch/downloads/hostfile/",
        "ads.txt" to "https://adaway.org/hosts.txt",
        "trackers.txt" to "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts"
    )

    private const val MAX_BYTES_PER_FEED = 6 * 1024 * 1024 // 6 MB cap per list

    fun feedDir(context: Context): File = File(context.filesDir, "feeds").apply { mkdirs() }

    fun loadCachedFeeds(context: Context): Int {
        val dir = feedDir(context)
        return NativeEngine.loadFeedDir(dir.absolutePath)
    }

    suspend fun updateAllFeeds(context: Context): FeedUpdateResult = withContext(Dispatchers.IO) {
        val dir = feedDir(context)
        var fetched = 0
        for ((filename, urlStr) in SOURCES) {
            val content = downloadTextCapped(urlStr, MAX_BYTES_PER_FEED)
            if (content != null && content.length > 200) {
                val tmp = File(dir, "$filename.tmp")
                val dest = File(dir, filename)
                tmp.writeText(content)
                if (!tmp.renameTo(dest)) {
                    dest.writeText(content)
                    tmp.delete()
                }
                fetched++
            }
        }
        val loadedTotal = NativeEngine.loadFeedDir(dir.absolutePath)
        val store = SecurityStore(context)
        store.setLastFeedUpdateMs(System.currentTimeMillis())

        if (fetched > 0 && loadedTotal > 0) {
            store.logEvent("Threat feeds updated", "$loadedTotal live domains active ($fetched/${SOURCES.size} lists)", "clean")
            FeedUpdateResult(true, loadedTotal, "Updated $fetched/${SOURCES.size} feeds · $loadedTotal domains active")
        } else if (loadedTotal > 0) {
            FeedUpdateResult(false, loadedTotal, "Network unavailable · kept $loadedTotal cached domains")
        } else {
            FeedUpdateResult(false, 0, "Could not reach feed servers · built-in Rust lists active")
        }
    }

    private fun downloadTextCapped(urlStr: String, maxBytes: Int): String? {
        return runCatching {
            val conn = (URL(urlStr).openConnection() as HttpURLConnection).apply {
                connectTimeout = 6000
                readTimeout = 8000
                instanceFollowRedirects = true
                setRequestProperty("User-Agent", "LazyFlow-Security/1.8")
            }
            try {
                if (conn.responseCode !in 200..299) return null
                conn.inputStream.use { input ->
                    val out = java.io.ByteArrayOutputStream()
                    val buf = ByteArray(16384)
                    var total = 0
                    while (total < maxBytes) {
                        val n = input.read(buf, 0, minOf(buf.size, maxBytes - total))
                        if (n <= 0) break
                        out.write(buf, 0, n)
                        total += n
                    }
                    out.toString(Charsets.UTF_8.name())
                }
            } finally {
                conn.disconnect()
            }
        }.getOrNull()
    }
}
