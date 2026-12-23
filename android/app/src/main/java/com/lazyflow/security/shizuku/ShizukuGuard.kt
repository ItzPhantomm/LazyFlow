package com.lazyflow.security.shizuku

import android.content.Context
import android.content.pm.ApplicationInfo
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

data class ShizukuFinding(
    val packageName: String,
    val category: String, // "sideloaded" | "device_admin" | "accessibility" | "notif_listener" | "high_cpu"
    val detail: String,
    val isProtected: Boolean = false
)

data class ShizukuAuditReport(
    val ok: Boolean,
    val sideloadedApps: List<String> = emptyList(),
    val deviceAdmins: List<String> = emptyList(),
    val accessibilityServices: List<String> = emptyList(),
    val notificationListeners: List<String> = emptyList(),
    val highCpuProcesses: List<String> = emptyList(),
    val minerPortHits: List<String> = emptyList(),
    val findings: List<ShizukuFinding> = emptyList(),
    val summary: String
)

data class ShizukuActionResult(
    val ok: Boolean,
    val message: String
)

/**
 * Opt-in Shizuku integration (ADB shell UID 2000, non-root).
 * - Deep read-only persistence, sideload, permission-hijack & live CPU miner auditing.
 * - User-confirmed remediation actions (force-stop, revoke overlay, freeze/disable, uninstall).
 * - Hard guardrail prevents touching core system apps, LazyFlow itself, or allowlisted apps.
 */
object ShizukuGuard {
    const val SHIZUKU_PKG = "moe.shizuku.privileged.api"
    const val REQUEST_CODE = 9001

    private val CORE_PROTECTED = setOf(
        "android",
        "com.android.systemui",
        "com.android.settings",
        "com.android.phone",
        "com.android.vending",
        "com.google.android.gms",
        "com.google.android.gsf",
        "moe.shizuku.privileged.api"
    )

    private val MINING_PORTS_HEX = setOf("0D05", "115C", "386C", "15B3") // 3333, 4444, 14444, 5555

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

    fun isProtectedPackage(context: Context, pkg: String, allowlist: Set<String> = emptySet()): Boolean {
        val clean = pkg.trim()
        if (clean.isBlank() || clean == context.packageName || clean in CORE_PROTECTED || clean in allowlist) {
            return true
        }
        return runCatching {
            val info = context.packageManager.getApplicationInfo(clean, 0)
            (info.flags and ApplicationInfo.FLAG_SYSTEM) != 0 &&
                (info.flags and ApplicationInfo.FLAG_UPDATED_SYSTEM_APP) == 0
        }.getOrDefault(false)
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

    private fun execArgs(args: Array<String>): Pair<Int, String> {
        return runCatching {
            val method = Shizuku::class.java.getDeclaredMethod(
                "newProcess",
                Array<String>::class.java,
                Array<String>::class.java,
                String::class.java
            ).apply { isAccessible = true }
            val proc = method.invoke(null, args, null, null) as? Process
                ?: return Pair(-1, "")
            val out = BufferedReader(InputStreamReader(proc.inputStream)).use { it.readText() }
            val code = proc.waitFor()
            Pair(code, out)
        }.getOrDefault(Pair(-1, ""))
    }

    /**
     * Computes SHA-256 of an installed package's base APK locally (zero upload) for VirusTotal hash lookup.
     */
    suspend fun sha256OfPackage(context: Context, pkg: String): String? = withContext(Dispatchers.IO) {
        val safe = sanitizePkg(pkg)
        if (safe.isBlank()) return@withContext null
        runCatching {
            val sourceDir = context.packageManager.getApplicationInfo(safe, 0).sourceDir
            val file = java.io.File(sourceDir)
            if (!file.exists() || !file.canRead()) return@withContext null
            val md = java.security.MessageDigest.getInstance("SHA-256")
            file.inputStream().use { input ->
                val buf = ByteArray(32768)
                while (true) {
                    val n = input.read(buf)
                    if (n <= 0) break
                    md.update(buf, 0, n)
                }
            }
            md.digest().joinToString("") { "%02x".format(it) }
        }.getOrNull()
    }

    private fun sanitizePkg(pkg: String): String =
        pkg.trim().filter { it.isLetterOrDigit() || it == '.' || it == '_' }

    /**
     * Strictly read-only deep Shizuku audit:
     * - Sideloaded / unknown-installer apps
     * - Active Device Admins (uninstall-blocker vector)
     * - Active Accessibility Services (banking trojan / overlay vector)
     * - Active Notification Listeners (OTP stealer vector)
     * - Live high-CPU background processes (>=20%)
     * - Stratum mining-pool port check (3333, 4444, 14444, 5555)
     */
    suspend fun runReadOnlyAudit(
        context: Context,
        allowlist: Set<String> = emptySet()
    ): ShizukuAuditReport = withContext(Dispatchers.IO) {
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

        val findings = mutableListOf<ShizukuFinding>()

        // 1. Sideloaded / unknown-installer third-party packages
        val pmOut = execArgs(arrayOf("pm", "list", "packages", "-3", "-i")).second
        val sideloaded = pmOut.lineSequence()
            .filter { it.contains("installer=null") || it.contains("installer=com.google.android.packageinstaller") }
            .map { it.removePrefix("package:").substringBefore(" ").trim() }
            .filter { it.isNotBlank() && it != context.packageName }
            .take(20)
            .toList()
        sideloaded.forEach { pkg ->
            findings.add(ShizukuFinding(pkg, "sideloaded", "Installed outside official store", isProtectedPackage(context, pkg, allowlist)))
        }

        // 2. Active Device Admins (uninstall blockers / ransomware persistence)
        val adminOut = execArgs(arrayOf("dumpsys", "device_policy")).second
        val admins = Regex("ComponentInfo\\{([a-zA-Z0-9._]+)/")
            .findAll(adminOut)
            .map { it.groupValues[1] }
            .distinct()
            .filter { it != context.packageName && it != "android" }
            .take(10)
            .toList()
        admins.forEach { pkg ->
            findings.add(ShizukuFinding(pkg, "device_admin", "Active Device Admin (can block uninstall)", isProtectedPackage(context, pkg, allowlist)))
        }

        // 3. Enabled Accessibility Services
        val accOut = execArgs(arrayOf("settings", "get", "secure", "enabled_accessibility_services")).second.trim()
        val accPkgs = if (accOut.isNotBlank() && accOut != "null") {
            accOut.split(":")
                .map { it.substringBefore("/").trim() }
                .filter { it.isNotBlank() && it != context.packageName }
                .distinct()
                .take(10)
        } else emptyList()
        accPkgs.forEach { pkg ->
            findings.add(ShizukuFinding(pkg, "accessibility", "Has Accessibility control enabled", isProtectedPackage(context, pkg, allowlist)))
        }

        // 4. Enabled Notification Listeners
        val nlOut = execArgs(arrayOf("settings", "get", "secure", "enabled_notification_listeners")).second.trim()
        val nlPkgs = if (nlOut.isNotBlank() && nlOut != "null") {
            nlOut.split(":")
                .map { it.substringBefore("/").trim() }
                .filter { it.isNotBlank() && it != context.packageName }
                .distinct()
                .take(10)
        } else emptyList()
        nlPkgs.forEach { pkg ->
            findings.add(ShizukuFinding(pkg, "notif_listener", "Reads incoming notifications (OTP check)", isProtectedPackage(context, pkg, allowlist)))
        }

        // 5. Live CPU process snapshot (catches background miners bypassing Android 8+ /proc limits)
        val psOut = execArgs(arrayOf("ps", "-A", "-o", "PID,PCPU,NAME")).second
            .ifBlank { execArgs(arrayOf("ps", "-A")).second }
        val highCpu = psOut.lineSequence()
            .drop(1)
            .map { it.trim() }
            .filter { line ->
                val parts = line.split(Regex("\\s+"))
                val cpu = parts.getOrNull(1)?.toFloatOrNull() ?: 0f
                cpu >= 20f
            }
            .take(8)
            .toList()
        highCpu.forEach { line ->
            val name = line.split(Regex("\\s+")).lastOrNull().orEmpty()
            val pkg = if (name.contains(".")) name.substringBefore(":") else ""
            if (pkg.isNotBlank() && pkg != context.packageName) {
                findings.add(ShizukuFinding(pkg, "high_cpu", "High live CPU: $line", isProtectedPackage(context, pkg, allowlist)))
            }
        }

        // 6. Stratum mining port check (best-effort)
        val tcpOut = execArgs(arrayOf("cat", "/proc/net/tcp")).second + "\n" +
            execArgs(arrayOf("cat", "/proc/net/tcp6")).second
        val portHits = tcpOut.lineSequence()
            .drop(1)
            .mapNotNull { line ->
                val cols = line.trim().split(Regex("\\s+"))
                val remPort = cols.getOrNull(2)?.substringAfter(":")?.uppercase()
                if (remPort != null && remPort in MINING_PORTS_HEX) remPort else null
            }
            .distinct()
            .toList()

        val summary = buildString {
            append("Shizuku deep audit · ")
            append("${sideloaded.size} sideloaded · ")
            append("${admins.size} admin · ")
            append("${accPkgs.size} access · ")
            append("${highCpu.size} high-CPU")
            if (portHits.isNotEmpty()) append(" · ${portHits.size} mining-port hit(s)!")
        }
        ShizukuAuditReport(
            ok = true,
            sideloadedApps = sideloaded,
            deviceAdmins = admins,
            accessibilityServices = accPkgs,
            notificationListeners = nlPkgs,
            highCpuProcesses = highCpu,
            minerPortHits = portHits,
            findings = findings.distinctBy { "${it.packageName}|${it.category}" },
            summary = summary
        )
    }

    // ---------- User-Confirmed Remediation Actions (never silent/automatic!) ----------

    suspend fun forceStop(context: Context, pkg: String, allowlist: Set<String> = emptySet()): ShizukuActionResult =
        withContext(Dispatchers.IO) {
            val safe = sanitizePkg(pkg)
            if (isProtectedPackage(context, safe, allowlist)) {
                return@withContext ShizukuActionResult(false, "Blocked: $safe is a protected or allowlisted app.")
            }
            val (code, _) = execArgs(arrayOf("am", "force-stop", safe))
            ShizukuActionResult(code == 0, if (code == 0) "Force-stopped $safe." else "Could not force-stop $safe.")
        }

    suspend fun revokeOverlay(context: Context, pkg: String, allowlist: Set<String> = emptySet()): ShizukuActionResult =
        withContext(Dispatchers.IO) {
            val safe = sanitizePkg(pkg)
            if (isProtectedPackage(context, safe, allowlist)) {
                return@withContext ShizukuActionResult(false, "Blocked: $safe is a protected or allowlisted app.")
            }
            val (code, _) = execArgs(arrayOf("appops", "set", safe, "SYSTEM_ALERT_WINDOW", "ignore"))
            ShizukuActionResult(code == 0, if (code == 0) "Revoked Draw-Over-Apps for $safe." else "Could not revoke overlay for $safe.")
        }

    suspend fun freezeApp(context: Context, pkg: String, allowlist: Set<String> = emptySet()): ShizukuActionResult =
        withContext(Dispatchers.IO) {
            val safe = sanitizePkg(pkg)
            if (isProtectedPackage(context, safe, allowlist)) {
                return@withContext ShizukuActionResult(false, "Blocked: $safe is a protected or allowlisted app.")
            }
            val (code, _) = execArgs(arrayOf("pm", "disable-user", "--user", "0", safe))
            ShizukuActionResult(code == 0, if (code == 0) "Froze $safe (reversible in App Info)." else "Could not freeze $safe.")
        }

    suspend fun uninstallApp(context: Context, pkg: String, allowlist: Set<String> = emptySet()): ShizukuActionResult =
        withContext(Dispatchers.IO) {
            val safe = sanitizePkg(pkg)
            if (isProtectedPackage(context, safe, allowlist)) {
                return@withContext ShizukuActionResult(false, "Blocked: $safe is a protected or allowlisted app.")
            }
            val (code, out) = execArgs(arrayOf("pm", "uninstall", "--user", "0", safe))
            val ok = code == 0 || out.contains("Success", ignoreCase = true)
            ShizukuActionResult(ok, if (ok) "Uninstalled $safe." else "Uninstall failed: ${out.ifBlank { "blocked by policy/admin" }}")
        }

    /**
     * Read-only Shizuku appops audit for sensitive sensor/clipboard access:
     * READ_CLIPBOARD, RECORD_AUDIO, CAMERA, PROJECT_MEDIA.
     */
    suspend fun auditPrivacyAppOps(context: Context): List<String> = withContext(Dispatchers.IO) {
        if (!status(context).granted) return@withContext emptyList()
        val ops = listOf("READ_CLIPBOARD", "RECORD_AUDIO", "CAMERA", "PROJECT_MEDIA")
        val hits = mutableListOf<String>()
        for (op in ops) {
            val (_, out) = execArgs(arrayOf("cmd", "appops", "query-op", op, "allow"))
            val pkgs = out.lineSequence()
                .map { it.trim() }
                .filter { it.contains(".") && it != context.packageName && !it.startsWith("com.android.") && !it.startsWith("android") }
                .take(4)
                .toList()
            if (pkgs.isNotEmpty()) {
                hits.add("$op: ${pkgs.joinToString(", ")}")
            }
        }
        hits
    }
}
