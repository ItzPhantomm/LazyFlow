package com.lazyflow.security.shizuku

import android.content.Context
import android.content.pm.PackageManager
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import rikka.shizuku.Shizuku
import java.io.BufferedReader
import java.io.InputStreamReader

data class ShizukuStatus(
    val installed: Boolean,
    val running: Boolean,
    val granted: Boolean
)

data class ShizukuAuditReport(
    val ok: Boolean,
    val sideloadedApps: List<String> = emptyList(),
    val highCpuProcesses: List<String> = emptyList(),
    val summary: String
)

/**
 * Opt-in, strictly read-only Shizuku integration for enhanced antivirus visibility on non-rooted Android.
 * Never kills, disables, deletes, or modifies any app or system file.
 */
object ShizukuGuard {
    const val SHIZUKU_PKG = "moe.shizuku.privileged.api"
    const val REQUEST_CODE = 9001

    fun status(context: Context): ShizukuStatus {
        val installed = runCatching {
            context.packageManager.getPackageInfo(SHIZUKU_PKG, 0)
            true
        }.getOrDefault(false)
        val running = runCatching { Shizuku.pingBinder() }.getOrDefault(false)
        val granted = running && runCatching {
            Shizuku.checkSelfPermission() == PackageManager.PERMISSION_GRANTED
        }.getOrDefault(false)
        return ShizukuStatus(installed, running, granted)
    }

    fun requestPermission(onResult: (Boolean) -> Unit) {
        if (!runCatching { Shizuku.pingBinder() }.getOrDefault(false)) {
            onResult(false)
            return
        }
        if (runCatching { Shizuku.checkSelfPermission() == PackageManager.PERMISSION_GRANTED }.getOrDefault(false)) {
            onResult(true)
            return
        }
        val listener = object : Shizuku.OnRequestPermissionResultListener {
            override fun onRequestPermissionResult(requestCode: Int, grantResult: Int) {
                if (requestCode == REQUEST_CODE) {
                    runCatching { Shizuku.removeRequestPermissionResultListener(this) }
                    onResult(grantResult == PackageManager.PERMISSION_GRANTED)
                }
            }
        }
        runCatching {
            Shizuku.addRequestPermissionResultListener(listener)
            Shizuku.requestPermission(REQUEST_CODE)
        }.onFailure {
            runCatching { Shizuku.removeRequestPermissionResultListener(listener) }
            onResult(false)
        }
    }

    private fun execReadOnly(cmd: Array<String>): String? {
        return runCatching {
            // Shizuku.newProcess is protected in 13.x Java API; call cleanly via reflection with fallback.
            val method = Shizuku::class.java.getDeclaredMethod(
                "newProcess",
                Array<String>::class.java,
                Array<String>::class.java,
                String::class.java
            ).apply { isAccessible = true }
            val proc = method.invoke(null, cmd, null, null) as? Process ?: return null
            val out = BufferedReader(InputStreamReader(proc.inputStream)).use { it.readText() }
            proc.waitFor()
            out
        }.getOrNull()
    }

    /**
     * Performs a read-only Shizuku cross-check:
     * 1. Lists third-party apps with unknown/null installer (sideloaded APKs).
     * 2. Samples live CPU processes (bypasses Android 8+ /proc restriction for miner detection).
     */
    suspend fun runReadOnlyAudit(context: Context): ShizukuAuditReport = withContext(Dispatchers.IO) {
        val st = status(context)
        if (!st.granted) {
            return@withContext ShizukuAuditReport(
                ok = false,
                summary = when {
                    !st.installed -> "Shizuku is not installed on this device."
                    !st.running -> "Shizuku is installed but not running. Open Shizuku and tap Start."
                    else -> "Shizuku permission not granted yet."
                }
            )
        }

        // 1. Sideloaded / unknown-installer third-party packages
        val pmOut = execReadOnly(arrayOf("sh", "-c", "pm list packages -3 -i")).orEmpty()
        val sideloaded = pmOut.lineSequence()
            .filter { it.contains("installer=null") || it.contains("installer=com.google.android.packageinstaller") }
            .map { line ->
                line.removePrefix("package:")
                    .substringBefore(" ")
                    .trim()
            }
            .filter { it.isNotBlank() && it != context.packageName }
            .take(12)
            .toList()

        // 2. Live process CPU snapshot (useful to spot rogue cryptominers)
        val topOut = execReadOnly(arrayOf("sh", "-c", "ps -A -o PID,PCPU,NAME 2>/dev/null || ps -A")).orEmpty()
        val highCpu = topOut.lineSequence()
            .drop(1)
            .map { it.trim() }
            .filter { line ->
                val parts = line.split(Regex("\\s+"))
                val cpu = parts.getOrNull(1)?.toFloatOrNull() ?: 0f
                cpu >= 25f
            }
            .take(6)
            .toList()

        val summary = buildString {
            append("Shizuku cross-check complete · ")
            append("${sideloaded.size} sideloaded app(s)")
            if (highCpu.isNotEmpty()) append(" · ${highCpu.size} high-CPU process(es) >=25%")
            else append(" · no high-CPU miner spike")
        }
        ShizukuAuditReport(
            ok = true,
            sideloadedApps = sideloaded,
            highCpuProcesses = highCpu,
            summary = summary
        )
    }
}
