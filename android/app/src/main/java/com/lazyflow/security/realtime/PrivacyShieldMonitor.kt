package com.lazyflow.security.realtime

import android.content.ClipboardManager
import android.content.Context
import android.hardware.camera2.CameraManager
import android.hardware.display.DisplayManager
import android.media.AudioManager
import android.media.AudioRecordingConfiguration
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.os.PowerManager
import android.view.Display
import com.lazyflow.security.core.NativeEngine
import com.lazyflow.security.data.SecurityStore

/**
 * Lightweight, zero-polling event-driven Privacy Shield monitor.
 * - Microphone: AudioManager.AudioRecordingCallback (flags recording while screen is off / non-call).
 * - Camera: CameraManager.AvailabilityCallback (notes unexpected background camera opens).
 * - Screen Recording: DisplayManager.DisplayListener (detects virtual displays created for capture).
 * - Clipboard: ClipboardManager.OnPrimaryClipChangedListener (scans copied URLs locally; never logs passwords).
 */
class PrivacyShieldMonitor(
    private val context: Context,
    private val store: SecurityStore,
    private val onAlert: (title: String, detail: String, level: String) -> Unit
) {
    private val mainHandler = Handler(Looper.getMainLooper())
    private var started = false
    private var lastMicAlertMs = 0L
    private var lastCamAlertMs = 0L
    private var lastScreenAlertMs = 0L
    private var lastClipAlertMs = 0L

    private val audioManager = context.getSystemService(Context.AUDIO_SERVICE) as? AudioManager
    private val cameraManager = context.getSystemService(Context.CAMERA_SERVICE) as? CameraManager
    private val displayManager = context.getSystemService(Context.DISPLAY_SERVICE) as? DisplayManager
    private val clipboardManager = context.getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager
    private val powerManager = context.getSystemService(Context.POWER_SERVICE) as? PowerManager

    private val recordingCallback = object : AudioManager.AudioRecordingCallback() {
        override fun onRecordingConfigChanged(configs: MutableList<AudioRecordingConfiguration>) {
            if (!store.isMicCamGuardEnabled() || configs.isEmpty()) return
            val screenOn = powerManager?.isInteractive ?: true
            val inCall = (audioManager?.mode ?: AudioManager.MODE_NORMAL) == AudioManager.MODE_IN_CALL ||
                (audioManager?.mode ?: AudioManager.MODE_NORMAL) == AudioManager.MODE_IN_COMMUNICATION
            // Quiet during normal foreground calls to avoid false alarms.
            if (inCall) return
            val now = System.currentTimeMillis()
            if (now - lastMicAlertMs < 20_000L) return
            if (!screenOn || store.isPrivacyVerboseAlerts()) {
                lastMicAlertMs = now
                val title = if (!screenOn) "Microphone active while screen off" else "Microphone recording detected"
                val detail = "${configs.size} active audio stream(s) · tap Shizuku audit for app attribution"
                store.logEvent(title, detail, if (!screenOn) "high_risk" else "caution")
                onAlert(title, detail, if (!screenOn) "high_risk" else "caution")
            }
        }
    }

    private val cameraCallback = object : CameraManager.AvailabilityCallback() {
        override fun onCameraUnavailable(cameraId: String) {
            if (!store.isMicCamGuardEnabled()) return
            val screenOn = powerManager?.isInteractive ?: true
            val now = System.currentTimeMillis()
            if (now - lastCamAlertMs < 20_000L) return
            if (!screenOn || store.isPrivacyVerboseAlerts()) {
                lastCamAlertMs = now
                val title = if (!screenOn) "Camera opened while screen off" else "Camera access detected"
                val detail = "Camera #$cameraId in use · verify active app"
                store.logEvent(title, detail, if (!screenOn) "high_risk" else "caution")
                onAlert(title, detail, if (!screenOn) "high_risk" else "caution")
            }
        }
    }

    private val displayListener = object : DisplayManager.DisplayListener {
        override fun onDisplayAdded(displayId: Int) {
            if (!store.isScreenRecordGuardEnabled()) return
            val display = displayManager?.getDisplay(displayId) ?: return
            // Built-in default display is id 0; virtual/presentation displays commonly indicate screen capture or cast.
            if (displayId == Display.DEFAULT_DISPLAY) return
            val now = System.currentTimeMillis()
            if (now - lastScreenAlertMs < 15_000L) return
            lastScreenAlertMs = now
            val title = "Virtual display / capture detected"
            val detail = "Display '${display.name}' (#$displayId) attached — possible screen recording or cast"
            store.logEvent(title, detail, "caution")
            onAlert(title, detail, "caution")
        }

        override fun onDisplayRemoved(displayId: Int) {}
        override fun onDisplayChanged(displayId: Int) {}
    }

    private val clipListener = ClipboardManager.OnPrimaryClipChangedListener {
        if (!store.isClipboardGuardEnabled()) return@OnPrimaryClipChangedListener
        val now = System.currentTimeMillis()
        if (now - lastClipAlertMs < 4_000L) return@OnPrimaryClipChangedListener
        val clip = runCatching { clipboardManager?.primaryClip }.getOrNull() ?: return@OnPrimaryClipChangedListener
        // Skip sensitive password clips flagged by Android 13+ (e.g. from LazyFlow Vault).
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            val isSensitive = clip.description.extras?.getBoolean("android.content.extra.IS_SENSITIVE", false) ?: false
            if (isSensitive) return@OnPrimaryClipChangedListener
        }
        val text = clip.getItemAt(0)?.text?.toString()?.trim().orEmpty()
        if (text.length < 8) return@OnPrimaryClipChangedListener
        if (text.startsWith("http://", true) || text.startsWith("https://", true)) {
            val verdict = NativeEngine.checkUrl(text)
            if (verdict.isRisky) {
                lastClipAlertMs = now
                val title = "Risky link copied to clipboard"
                val detail = "${verdict.threatType} · ${text.take(64)}"
                store.logEvent(title, detail, verdict.level)
                onAlert(title, detail, verdict.level)
            }
        }
    }

    fun start() {
        if (started) return
        started = true
        runCatching {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.N) {
                audioManager?.registerAudioRecordingCallback(recordingCallback, mainHandler)
            }
        }
        runCatching {
            cameraManager?.registerAvailabilityCallback(cameraCallback, mainHandler)
        }
        runCatching {
            displayManager?.registerDisplayListener(displayListener, mainHandler)
        }
        runCatching {
            clipboardManager?.addPrimaryClipChangedListener(clipListener)
        }
    }

    fun stop() {
        if (!started) return
        started = false
        runCatching {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.N) {
                audioManager?.unregisterAudioRecordingCallback(recordingCallback)
            }
        }
        runCatching { cameraManager?.unregisterAvailabilityCallback(cameraCallback) }
        runCatching { displayManager?.unregisterDisplayListener(displayListener) }
        runCatching { clipboardManager?.removePrimaryClipChangedListener(clipListener) }
    }
}
