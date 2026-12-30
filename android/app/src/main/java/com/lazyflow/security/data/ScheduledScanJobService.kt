package com.lazyflow.security.data

import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.job.JobInfo
import android.app.job.JobParameters
import android.app.job.JobScheduler
import android.app.job.JobService
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.os.Build
import com.lazyflow.security.MainActivity
import com.lazyflow.security.core.ScanSummary
import com.lazyflow.security.scanner.SecurityScanner
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.launch

/**
 * Optional weekly charging-only background scan via Android JobScheduler.
 * Never deletes or modifies apps/files; posts a single calm notification only if risks are found.
 */
class ScheduledScanJobService : JobService() {
    companion object {
        private const val JOB_ID = 4202
        private const val WEEK_MS = 7L * 24L * 60L * 60L * 1000L
        private const val CHANNEL_ID = "lazyflow_scheduled_scan"

        fun schedule(context: Context, enabled: Boolean) {
            val js = context.getSystemService(Context.JOB_SCHEDULER_SERVICE) as? JobScheduler ?: return
            if (!enabled) {
                js.cancel(JOB_ID)
                return
            }
            val component = ComponentName(context, ScheduledScanJobService::class.java)
            val info = JobInfo.Builder(JOB_ID, component)
                .setRequiresCharging(true)
                .setRequiresDeviceIdle(false)
                .setPeriodic(WEEK_MS)
                .setPersisted(true)
                .build()
            runCatching { js.schedule(info) }
        }
    }

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)

    override fun onStartJob(params: JobParameters?): Boolean {
        val store = SecurityStore(applicationContext)
        if (!store.isScheduledScanEnabled()) return false

        scope.launch {
            runCatching {
                val start = System.currentTimeMillis()
                val scanner = SecurityScanner(applicationContext, store)
                val results = scanner.scanInstalledApps(includeSystemApps = false)
                val flagged = results.filter { it.isRisky }
                val summary = ScanSummary(
                    totalScanned = results.size,
                    appsScanned = results.size,
                    filesScanned = 0,
                    findingsCount = flagged.size,
                    durationMs = System.currentTimeMillis() - start,
                    timestampMs = System.currentTimeMillis()
                )
                store.saveLastSummary(summary)
                store.logEvent(
                    "Weekly scan finished",
                    if (flagged.isEmpty()) "${results.size} apps clean" else "${flagged.size} app(s) flagged",
                    if (flagged.isEmpty()) "clean" else "caution"
                )
                if (flagged.isNotEmpty()) {
                    notifyFindings(flagged.size, flagged.first().displayLabel)
                }
            }
            jobFinished(params, false)
        }
        return true
    }

    override fun onStopJob(params: JobParameters?): Boolean = false

    private fun notifyFindings(count: Int, topName: String) {
        val nm = getSystemService(NotificationManager::class.java) ?: return
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            nm.createNotificationChannel(
                NotificationChannel(CHANNEL_ID, "Scheduled Scans", NotificationManager.IMPORTANCE_DEFAULT)
            )
        }
        val pi = PendingIntent.getActivity(
            this,
            4202,
            Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )
        val builder = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            android.app.Notification.Builder(this, CHANNEL_ID)
        } else {
            @Suppress("DEPRECATION")
            android.app.Notification.Builder(this)
        }
        nm.notify(
            4202,
            builder
                .setSmallIcon(android.R.drawable.ic_lock_lock)
                .setContentTitle("LazyFlow found $count app(s) to review")
                .setContentText("Highest risk: $topName · tap to inspect")
                .setContentIntent(pi)
                .setAutoCancel(true)
                .build()
        )
    }
}
