package com.lazyflow.security.core

import android.Manifest
import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import android.os.Environment
import android.provider.Settings
import androidx.core.content.ContextCompat
import com.lazyflow.security.realtime.LazyFlowAccessibilityService
import com.lazyflow.security.realtime.LazyFlowNotificationListener
import com.lazyflow.security.vpn.LocalDnsShieldService

/**
 * Checks ACTUAL Android system settings (never stale in-memory booleans alone),
 * so enabled Accessibility & Notification Listener permissions update instantly.
 */
object PermissionHelper {
    fun isNotificationsGranted(context: Context): Boolean {
        return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            ContextCompat.checkSelfPermission(context, Manifest.permission.POST_NOTIFICATIONS) ==
                PackageManager.PERMISSION_GRANTED
        } else true
    }

    fun isAllFilesGranted(): Boolean {
        return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            Environment.isExternalStorageManager()
        } else true
    }

    fun isAccessibilityEnabled(context: Context): Boolean {
        if (LazyFlowAccessibilityService.isConnected) return true
        return runCatching {
            val enabled = Settings.Secure.getString(
                context.contentResolver,
                Settings.Secure.ENABLED_ACCESSIBILITY_SERVICES
            ) ?: return false
            val target = "${context.packageName}/"
            enabled.split(':').any { it.startsWith(target, ignoreCase = true) || it.contains(context.packageName) }
        }.getOrDefault(false)
    }

    fun isNotificationListenerEnabled(context: Context): Boolean {
        if (LazyFlowNotificationListener.isConnected) return true
        return runCatching {
            val enabled = Settings.Secure.getString(
                context.contentResolver,
                "enabled_notification_listeners"
            ) ?: return false
            enabled.split(':').any { it.contains(context.packageName) }
        }.getOrDefault(false)
    }

    fun isVpnActive(): Boolean = LocalDnsShieldService.isRunning.get()

    fun isBatteryUnrestricted(context: Context): Boolean {
        return runCatching {
            val pm = context.getSystemService(Context.POWER_SERVICE) as android.os.PowerManager
            pm.isIgnoringBatteryOptimizations(context.packageName)
        }.getOrDefault(false)
    }
}
