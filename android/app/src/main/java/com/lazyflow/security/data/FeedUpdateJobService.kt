package com.lazyflow.security.data

import android.app.job.JobInfo
import android.app.job.JobParameters
import android.app.job.JobScheduler
import android.app.job.JobService
import android.content.ComponentName
import android.content.Context
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.launch

/**
 * Lightweight, dependency-free daily Wi-Fi-only threat-feed updater via Android JobScheduler.
 * Silently downloads URLHaus / AdAway / StevenBlack feeds when enabled by the user.
 */
class FeedUpdateJobService : JobService() {
    companion object {
        private const val JOB_ID = 4201
        private const val DAY_MS = 24L * 60L * 60L * 1000L

        fun schedule(context: Context, enabled: Boolean) {
            val js = context.getSystemService(Context.JOB_SCHEDULER_SERVICE) as? JobScheduler ?: return
            if (!enabled) {
                js.cancel(JOB_ID)
                return
            }
            val component = ComponentName(context, FeedUpdateJobService::class.java)
            val info = JobInfo.Builder(JOB_ID, component)
                .setRequiredNetworkType(JobInfo.NETWORK_TYPE_UNMETERED)
                .setPeriodic(DAY_MS)
                .setPersisted(true)
                .build()
            runCatching { js.schedule(info) }
        }
    }

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)

    override fun onStartJob(params: JobParameters?): Boolean {
        val store = SecurityStore(applicationContext)
        if (!store.isAutoFeedUpdateEnabled()) {
            return false
        }
        scope.launch {
            runCatching { FeedUpdater.updateAllFeeds(applicationContext) }
            jobFinished(params, false)
        }
        return true
    }

    override fun onStopJob(params: JobParameters?): Boolean = false
}
