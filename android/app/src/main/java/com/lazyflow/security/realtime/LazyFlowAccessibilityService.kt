package com.lazyflow.security.realtime

import android.accessibilityservice.AccessibilityService
import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.os.Build
import android.view.accessibility.AccessibilityEvent
import android.view.accessibility.AccessibilityNodeInfo
import com.lazyflow.security.core.NativeEngine
import com.lazyflow.security.data.SecurityStore

/**
 * Upgraded real-time Browser, IP-Logger, NSFW & Screen Lockout Guard.
 * - Detects phishing, grabbers/IP-loggers, and adult search queries inside Chrome, Brave,
 *   Firefox, Edge, Opera, DuckDuckGo, and Samsung Internet.
 * - When a dangerous site or NSFW query is matched, immediately runs GLOBAL_ACTION_BACK
 *   to pull the user away, logs the event in Home Threat Log, and raises an alert notification.
 * - Never reads password fields and never modifies text.
 */
class LazyFlowAccessibilityService : AccessibilityService() {
    companion object {
        @Volatile var isConnected: Boolean = false
        private const val ALERT_CHANNEL = "lazyflow_realtime_alerts"

        private val BROWSER_PACKAGES = setOf(
            "com.android.chrome",
            "com.chrome.beta",
            "com.chrome.dev",
            "com.brave.browser",
            "org.mozilla.firefox",
            "org.mozilla.fenix",
            "com.microsoft.emmx",
            "com.opera.browser",
            "com.opera.mini.native",
            "com.duckduckgo.mobile.android",
            "com.sec.android.app.sbrowser",
            "com.kiwibrowser.browser",
            "com.vivaldi.browser"
        )
    }

    private var lastBlockedText: String = ""
    private var lastBlockTimeMs: Long = 0L

    override fun onServiceConnected() {
        super.onServiceConnected()
        isConnected = true
        SecurityStore(applicationContext).logEvent("Accessibility Guard active", "Live browser & screen protection on", "clean")
    }

    override fun onUnbind(intent: android.content.Intent?): Boolean {
        isConnected = false
        return super.onUnbind(intent)
    }

    override fun onInterrupt() {
        isConnected = false
    }

    override fun onAccessibilityEvent(event: AccessibilityEvent?) {
        if (event == null) return
        val store = SecurityStore(applicationContext)
        if (!store.isRealtimeProtectionEnabled()) return

        val pkg = event.packageName?.toString().orEmpty()
        if (pkg == packageName) return

        // 1. Screen Overlay / Fake Virus Lockout Guard
        if (store.isScreenOverlayGuardEnabled() && event.eventType == AccessibilityEvent.TYPE_WINDOW_STATE_CHANGED) {
            val textJoined = event.text?.joinToString(" ")?.lowercase().orEmpty()
            val ransomCue = textJoined.contains("device locked") ||
                textJoined.contains("pay bitcoin") ||
                textJoined.contains("your files are encrypted") ||
                textJoined.contains("call tech support")
            if (pkg.isNotBlank() && ransomCue) {
                store.logEvent("Screen Lockout Alert ($pkg)", "Suspicious lock/ransomware text on screen", "high_risk")
                showAlert("Screen Protection Alert", "Suspicious lock screen from $pkg. Tap back or uninstall in Settings.")
            }
        }

        // 2. Real-time Browser URL & NSFW Guard
        if (!store.isBrowserShieldEnabled() && !store.isNsfwBlockEnabled()) return
        val isBrowser = BROWSER_PACKAGES.contains(pkg)
        if (!isBrowser) return

        val root = rootInActiveWindow ?: return
        try {
            val urlCandidates = mutableListOf<String>()
            collectBrowserBarTexts(root, urlCandidates, 0)
            for (raw in urlCandidates) {
                val candidate = raw.trim()
                if (candidate.length < 3 || candidate == lastBlockedText) continue

                val now = System.currentTimeMillis()
                if (now - lastBlockTimeMs < 2200L) continue

                // Check phishing / IP-logger / scam URL
                if (store.isBrowserShieldEnabled()) {
                    val normalized = if (candidate.startsWith("http://") || candidate.startsWith("https://")) {
                        candidate
                    } else "https://$candidate"
                    val verdict = NativeEngine.checkUrl(normalized)
                    if (verdict.isRisky && !store.isAllowlisted(candidate)) {
                        lastBlockedText = candidate
                        lastBlockTimeMs = now
                        performGlobalAction(GLOBAL_ACTION_BACK)
                        store.logEvent(
                            "Blocked: ${verdict.threatType}",
                            "$candidate (score ${verdict.score.toInt()}/100 · navigated back)",
                            if (verdict.isHighRisk) "high_risk" else "caution"
                        )
                        showAlert("Blocked ${verdict.threatType}", "$candidate — LazyFlow pulled you back to stay safe.")
                        return
                    }
                }

                // Check NSFW / adult domain or search query
                if (store.isNsfwBlockEnabled()) {
                    val nsfwHit = NativeEngine.checkNsfwHost(candidate)
                    if (nsfwHit != null && !store.isAllowlisted(candidate)) {
                        lastBlockedText = candidate
                        lastBlockTimeMs = now
                        performGlobalAction(GLOBAL_ACTION_BACK)
                        store.logEvent(
                            "NSFW Blocked",
                            "$candidate · ${nsfwHit.evidence}",
                            "caution"
                        )
                        showAlert("NSFW Guard Blocked", "Blocked adult content query/site ($candidate).")
                        return
                    }
                }
            }
        } finally {
            runCatching { @Suppress("DEPRECATION") root.recycle() }
        }
    }

    private fun collectBrowserBarTexts(node: AccessibilityNodeInfo?, out: MutableList<String>, depth: Int) {
        if (node == null || depth > 10 || out.size >= 8) return
        if (node.isPassword) return

        val viewId = node.viewIdResourceName?.lowercase().orEmpty()
        val isBar = viewId.contains("url") ||
            viewId.contains("address") ||
            viewId.contains("omnibox") ||
            viewId.contains("location_bar") ||
            viewId.contains("search_box") ||
            viewId.contains("toolbar_url")

        if (isBar) {
            val txt = node.text?.toString()?.trim()
            if (!txt.isNullOrBlank() && txt.length in 3..260) {
                out.add(txt)
            }
        }

        for (i in 0 until node.childCount) {
            val child = node.getChild(i) ?: continue
            collectBrowserBarTexts(child, out, depth + 1)
            runCatching { @Suppress("DEPRECATION") child.recycle() }
        }
    }

    private fun showAlert(title: String, body: String) {
        val mgr = getSystemService(NotificationManager::class.java) ?: return
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            mgr.createNotificationChannel(
                NotificationChannel(ALERT_CHANNEL, "LazyFlow Real-Time Alerts", NotificationManager.IMPORTANCE_HIGH)
            )
            val n = Notification.Builder(this, ALERT_CHANNEL)
                .setContentTitle(title)
                .setContentText(body)
                .setSmallIcon(android.R.drawable.stat_sys_warning)
                .setAutoCancel(true)
                .build()
            mgr.notify((System.currentTimeMillis() % 10000).toInt(), n)
        }
    }
}
