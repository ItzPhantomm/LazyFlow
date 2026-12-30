package com.lazyflow.security.realtime

import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.os.Build
import android.os.Environment
import android.os.FileObserver
import com.lazyflow.security.MainActivity
import com.lazyflow.security.core.NativeEngine
import com.lazyflow.security.data.SecurityStore
import java.io.File
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Zero-battery-drain FileObserver for the Downloads directory.
 * Silently scans newly finished APKs, ZIPs, JARs, scripts, and executables in Rust.
 * Non-destructive: never deletes or alters user files; alerts only on real hits.
 */
object DownloadWatcher {
    private const val CHANNEL_ID = "lazyflow_downloads"
    private const val MAX_SCAN_BYTES = 16L * 1024L * 1024L
    private val WATCH_EXTS = setOf("apk", "zip", "jar", "sh", "js", "dex", "elf", "ps1", "bat")

    private val running = AtomicBoolean(false)
    private val executor = Executors.newSingleThreadExecutor()
    private var observer: FileObserver? = null

    fun start(context: Context) {
        val appCtx = context.applicationContext
        val store = SecurityStore(appCtx)
        if (!store.isDownloadWatcherEnabled()) {
            stop()
            return
        }
        if (running.getAndSet(true)) return

        val downloads = Environment.getExternalStoragePublicDirectory(Environment.DIRECTORY_DOWNLOADS)
        if (!downloads.exists() || !downloads.canRead()) {
            running.set(false)
            return
        }

        val mask = FileObserver.CLOSE_WRITE or FileObserver.MOVED_TO
        val obs = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            object : FileObserver(downloads, mask) {
                override fun onEvent(event: Int, path: String?) {
                    handleFile(appCtx, File(downloads, path ?: return))
                }
            }
        } else {
            @Suppress("DEPRECATION")
            object : FileObserver(downloads.absolutePath, mask) {
                override fun onEvent(event: Int, path: String?) {
                    handleFile(appCtx, File(downloads, path ?: return))
                }
            }
        }
        runCatching { obs.startWatching() }
        observer = obs
    }

    fun stop() {
        running.set(false)
        runCatching { observer?.stopWatching() }
        observer = null
    }

    private fun handleFile(context: Context, file: File) {
        if (!file.isFile || !file.canRead()) return
        val ext = file.extension.lowercase()
        if (ext !in WATCH_EXTS) return
        if (file.length() <= 0L || file.length() > MAX_SCAN_BYTES) return

        executor.execute {
            val store = SecurityStore(context)
            if (!store.isDownloadWatcherEnabled()) return@execute
            if (store.isAllowlisted(file.name)) return@execute
            val bytes = runCatching { file.readBytes() }.getOrNull() ?: return@execute
            val verdict = NativeEngine.scanBytes(file.name, bytes, allowlisted = false, displayLabel = file.name)
            if (verdict.isRisky) {
                store.logEvent(
                    "Download flagged: ${file.name}",
                    "${verdict.level.uppercase()} · score ${verdict.score.toInt()} · ${verdict.summary}",
                    if (verdict.level == "high") "high" else "caution"
                )
                notifyThreat(context, file.name, verdict.summary)
            }
        }
    }

    private fun notifyThreat(context: Context, fileName: String, summary: String) {
        val nm = context.getSystemService(NotificationManager::class.java) ?: return
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            nm.createNotificationChannel(
                NotificationChannel(CHANNEL_ID, "Download Guard", NotificationManager.IMPORTANCE_HIGH)
            )
        }
        val pi = PendingIntent.getActivity(
            context,
            4301,
            Intent(context, MainActivity::class.java),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )
        val builder = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            android.app.Notification.Builder(context, CHANNEL_ID)
        } else {
            @Suppress("DEPRECATION")
            android.app.Notification.Builder(context)
        }
        nm.notify(
            fileName.hashCode(),
            builder
                .setSmallIcon(android.R.drawable.ic_dialog_alert)
                .setContentTitle("Suspicious download: $fileName")
                .setContentText(summary.ifBlank { "Tap to inspect in LazyFlow" })
                .setContentIntent(pi)
                .setAutoCancel(true)
                .build()
        )
    }
}
