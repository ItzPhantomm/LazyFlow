package com.lazyflow.security.realtime

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.os.Build
import android.service.notification.NotificationListenerService
import android.service.notification.StatusBarNotification
import com.lazyflow.security.core.NativeEngine
import com.lazyflow.security.data.SecurityStore

/**
 * Opt-in real-time notification scam checker.
 * Evaluates incoming message text locally in Rust; never stores raw message text or uploads anything.
 */
class LazyFlowNotificationListener : NotificationListenerService() {
    companion object {
        @Volatile var isConnected: Boolean = false
        private const val ALERT_CHANNEL = "lazyflow_realtime_alerts"
    }

    override fun onListenerConnected() {
        super.onListenerConnected()
        isConnected = true
        SecurityStore(applicationContext).logEvent("Message Guard on", "Offline notification scam checks active", "clean")
    }

    override fun onListenerDisconnected() {
        super.onListenerDisconnected()
        isConnected = false
    }

    override fun onNotificationPosted(sbn: StatusBarNotification?) {
        if (sbn == null || sbn.packageName == packageName) return
        val store = SecurityStore(applicationContext)
        if (!store.isRealtimeProtectionEnabled()) return

        val extras = sbn.notification.extras ?: return
        val title = extras.getCharSequence(Notification.EXTRA_TITLE)?.toString().orEmpty()
        val text = extras.getCharSequence(Notification.EXTRA_TEXT)?.toString().orEmpty()
        val combined = "$title $text".trim()
        if (combined.length < 10) return

        val verdict = NativeEngine.checkText(combined)
        if (verdict.isRisky) {
            store.logEvent(
                "Potential scam message (${sbn.packageName})",
                "Risk ${verdict.score.toInt()}/100 · ${verdict.summary}",
                verdict.level
            )
            val mgr = getSystemService(NotificationManager::class.java) ?: return
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                mgr.createNotificationChannel(
                    NotificationChannel(ALERT_CHANNEL, "LazyFlow Real-Time Alerts", NotificationManager.IMPORTANCE_HIGH)
                )
                val alert = Notification.Builder(this, ALERT_CHANNEL)
                    .setContentTitle("LazyFlow Scam Alert")
                    .setContentText("Suspicious message flagged (score ${verdict.score.toInt()}/100). Open LazyFlow to inspect.")
                    .setSmallIcon(android.R.drawable.stat_sys_warning)
                    .setAutoCancel(true)
                    .build()
                mgr.notify(202, alert)
            }
        }
    }
}
