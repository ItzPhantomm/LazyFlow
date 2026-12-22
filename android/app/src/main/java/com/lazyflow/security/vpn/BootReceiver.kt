package com.lazyflow.security.vpn

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import androidx.core.content.ContextCompat
import com.lazyflow.security.data.SecurityStore

/**
 * Restarts the Local DNS Shield automatically after device reboot
 * if the user previously left it turned ON.
 */
class BootReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent?) {
        if (intent?.action != Intent.ACTION_BOOT_COMPLETED &&
            intent?.action != "android.intent.action.QUICKBOOT_POWERON"
        ) return

        val store = SecurityStore(context.applicationContext)
        if (store.isDnsShieldDesired()) {
            // Load any cached threat feeds first so filtering is active immediately.
            val feedDir = java.io.File(context.filesDir, "feeds")
            if (feedDir.isDirectory) {
                com.lazyflow.security.core.NativeEngine.loadFeedDir(feedDir.absolutePath)
            }
            val svc = Intent(context.applicationContext, LocalDnsShieldService::class.java)
            runCatching { ContextCompat.startForegroundService(context.applicationContext, svc) }
        }
    }
}
