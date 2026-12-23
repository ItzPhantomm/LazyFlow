package com.lazyflow.security.scanner

import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.net.Uri
import android.os.BatteryManager
import android.os.Build
import android.os.PowerManager
import android.provider.OpenableColumns
import com.lazyflow.security.core.AllFilesScanReport
import com.lazyflow.security.core.DeviceHealthReport
import com.lazyflow.security.core.NativeEngine
import com.lazyflow.security.core.ScanVerdict
import com.lazyflow.security.data.SecurityStore
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

class SecurityScanner(
    private val context: Context,
    private val store: SecurityStore
) {
    /**
     * Strictly read-only audit of installed apps via Android PackageManager.
     * Never modifies, disables, kills, or uninstalls any app.
     */
    suspend fun scanInstalledApps(
        includeSystemApps: Boolean = false,
        onProgress: (current: Int, total: Int, label: String) -> Unit = { _, _, _ -> }
    ): List<ScanVerdict> = withContext(Dispatchers.IO) {
        val pm = context.packageManager
        val packages = pm.getInstalledPackages(PackageManager.GET_PERMISSIONS)
            .filter { pkg ->
                val info = pkg.applicationInfo ?: return@filter false
                val isSys = (info.flags and ApplicationInfo.FLAG_SYSTEM) != 0
                includeSystemApps || !isSys
            }

        val total = packages.size.coerceAtLeast(1)
        val results = mutableListOf<ScanVerdict>()

        packages.forEachIndexed { idx, pkgInfo ->
            val appInfo = pkgInfo.applicationInfo ?: return@forEachIndexed
            val pkgName = pkgInfo.packageName
            if (pkgName == context.packageName) return@forEachIndexed

            val label = runCatching { pm.getApplicationLabel(appInfo).toString() }.getOrDefault(pkgName)
            onProgress(idx + 1, total, label)

            val installer = getInstallerPackage(pm, pkgName)
            val isSys = (appInfo.flags and ApplicationInfo.FLAG_SYSTEM) != 0
            val isUpdatedSys = (appInfo.flags and ApplicationInfo.FLAG_UPDATED_SYSTEM_APP) != 0
            val isDebuggable = (appInfo.flags and ApplicationInfo.FLAG_DEBUGGABLE) != 0
            val hasLauncher = pm.getLaunchIntentForPackage(pkgName) != null
            val perms = pkgInfo.requestedPermissions?.toList() ?: emptyList()

            val categoryLabel = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                when (appInfo.category) {
                    ApplicationInfo.CATEGORY_GAME -> "game"
                    ApplicationInfo.CATEGORY_AUDIO -> "audio"
                    ApplicationInfo.CATEGORY_VIDEO -> "video"
                    ApplicationInfo.CATEGORY_IMAGE -> "image"
                    ApplicationInfo.CATEGORY_SOCIAL -> "social"
                    ApplicationInfo.CATEGORY_NEWS -> "news"
                    ApplicationInfo.CATEGORY_MAPS -> "maps"
                    ApplicationInfo.CATEGORY_PRODUCTIVITY -> "productivity"
                    else -> null
                }
            } else null

            val verdict = NativeEngine.auditApp(
                packageName = pkgName,
                appLabel = label,
                installerPackage = installer,
                isSystemApp = isSys,
                isUpdatedSystemApp = isUpdatedSys,
                isDebuggable = isDebuggable,
                hasLauncherIcon = hasLauncher,
                permissions = perms,
                allowlisted = store.isAllowlisted(pkgName),
                appCategory = categoryLabel
            )
            results.add(verdict)
        }

        results.sortedByDescending { it.score }
    }

    suspend fun scanDocumentUri(uri: Uri): Pair<ScanVerdict, ByteArray?> = withContext(Dispatchers.IO) {
        val name = queryDisplayName(uri) ?: uri.lastPathSegment ?: "selected_file"
        val maxRead = 8 * 1024 * 1024 // 8 MB safety cap to stay fast and low-RAM
        val bytes = try {
            context.contentResolver.openInputStream(uri)?.use { stream ->
                val out = java.io.ByteArrayOutputStream()
                val buf = ByteArray(16384)
                var total = 0
                while (total < maxRead) {
                    val n = stream.read(buf, 0, minOf(buf.size, maxRead - total))
                    if (n <= 0) break
                    out.write(buf, 0, n)
                    total += n
                }
                out.toByteArray()
            } ?: ByteArray(0)
        } catch (_: Exception) {
            ByteArray(0)
        }

        val verdict = NativeEngine.scanBytes(
            target = name,
            data = bytes,
            allowlisted = store.isAllowlisted(name),
            displayLabel = name
        )
        verdict to bytes
    }

    /**
     * Read-only full storage file scanner (requires MANAGE_EXTERNAL_STORAGE on Android 11+).
     * Safely skips Android private/media-cache dirs and files > 6 MB so scans remain blazing fast.
     */
    suspend fun scanAllFilesReport(
        maxFiles: Int = 2500,
        onProgress: (current: Int, total: Int, label: String) -> Unit = { _, _, _ -> }
    ): AllFilesScanReport = withContext(Dispatchers.IO) {
        val started = System.currentTimeMillis()
        val root = android.os.Environment.getExternalStorageDirectory()
        val files = mutableListOf<java.io.File>()
        val skipDirs = setOf("Android", ".thumbnails", ".cache", "DCIM/.thumbnails")

        fun walk(dir: java.io.File) {
            if (files.size >= maxFiles) return
            val children = dir.listFiles() ?: return
            for (f in children) {
                if (files.size >= maxFiles) return
                if (f.isDirectory) {
                    if (skipDirs.contains(f.name) || f.name.startsWith(".")) continue
                    walk(f)
                } else if (f.isFile && f.length() in 1..(6 * 1024 * 1024)) {
                    files.add(f)
                }
            }
        }
        walk(root)

        val total = files.size.coerceAtLeast(1)
        var bytesScanned = 0L
        val findings = mutableListOf<ScanVerdict>()
        files.forEachIndexed { idx, file ->
            onProgress(idx + 1, total, file.name)
            bytesScanned += file.length()
            val v = NativeEngine.scanFile(
                path = file.absolutePath,
                allowlisted = store.isAllowlisted(file.name) || store.isAllowlisted(file.absolutePath),
                displayLabel = file.name
            )
            if (v.isRisky) {
                findings.add(v)
            }
        }
        AllFilesScanReport(
            filesScanned = files.size,
            bytesScanned = bytesScanned,
            findings = findings.sortedByDescending { it.score },
            durationMs = System.currentTimeMillis() - started,
            timestampMs = System.currentTimeMillis()
        )
    }

    /**
     * Collects real Android Battery health/temp/voltage, RAM usage, cleanable app cache,
     * and DNS mining-pool hit log. Zero fabricated numbers.
     */
    fun collectDeviceHealth(appsAudited: Int, riskyAppsCount: Int, durationMs: Long): DeviceHealthReport {
        val bIntent = context.registerReceiver(null, IntentFilter(Intent.ACTION_BATTERY_CHANGED))
        val level = bIntent?.getIntExtra(BatteryManager.EXTRA_LEVEL, -1) ?: 0
        val scale = bIntent?.getIntExtra(BatteryManager.EXTRA_SCALE, 100)?.coerceAtLeast(1) ?: 100
        val pct = ((level * 100f) / scale).toInt().coerceIn(0, 100)
        val tempC = (bIntent?.getIntExtra(BatteryManager.EXTRA_TEMPERATURE, 0) ?: 0) / 10f
        val voltageMv = bIntent?.getIntExtra(BatteryManager.EXTRA_VOLTAGE, 0) ?: 0
        val status = bIntent?.getIntExtra(BatteryManager.EXTRA_STATUS, -1) ?: -1
        val charging = status == BatteryManager.BATTERY_STATUS_CHARGING || status == BatteryManager.BATTERY_STATUS_FULL
        val healthLabel = when (bIntent?.getIntExtra(BatteryManager.EXTRA_HEALTH, BatteryManager.BATTERY_HEALTH_UNKNOWN)) {
            BatteryManager.BATTERY_HEALTH_GOOD -> "Good"
            BatteryManager.BATTERY_HEALTH_OVERHEAT -> "Overheat"
            BatteryManager.BATTERY_HEALTH_COLD -> "Cold"
            BatteryManager.BATTERY_HEALTH_DEAD -> "Degraded"
            BatteryManager.BATTERY_HEALTH_OVER_VOLTAGE -> "Over voltage"
            else -> "Normal"
        }

        val am = context.getSystemService(Context.ACTIVITY_SERVICE) as android.app.ActivityManager
        val memInfo = android.app.ActivityManager.MemoryInfo()
        am.getMemoryInfo(memInfo)
        val totalMb = memInfo.totalMem / (1024L * 1024L)
        val availMb = memInfo.availMem / (1024L * 1024L)
        val usedMb = (totalMb - availMb).coerceAtLeast(0L)

        val cacheBytes = dirSize(context.cacheDir) + (context.externalCacheDir?.let { dirSize(it) } ?: 0L)
        val poolHits = store.getDnsBlocks().count { it.ruleId == "LF-MNR-POOL" }

        return DeviceHealthReport(
            batteryLevelPct = pct,
            batteryTempC = tempC,
            batteryHealthLabel = healthLabel,
            batteryVoltageMv = voltageMv,
            isCharging = charging,
            ramUsedMb = usedMb,
            ramTotalMb = totalMb,
            ramAvailMb = availMb,
            isLowMemory = memInfo.lowMemory,
            cleanableCacheBytes = cacheBytes,
            miningPoolHits = poolHits,
            appsAudited = appsAudited,
            riskyAppsCount = riskyAppsCount,
            durationMs = durationMs
        )
    }

    fun clearSafeCache(): Long {
        val before = dirSize(context.cacheDir) + (context.externalCacheDir?.let { dirSize(it) } ?: 0L)
        runCatching { context.cacheDir.deleteRecursively(); context.cacheDir.mkdirs() }
        runCatching { context.externalCacheDir?.deleteRecursively(); context.externalCacheDir?.mkdirs() }
        return before
    }

    private fun dirSize(dir: java.io.File): Long {
        var total = 0L
        val files = dir.listFiles() ?: return 0L
        for (f in files) {
            total += if (f.isDirectory) dirSize(f) else f.length()
        }
        return total
    }

    fun sampleMinerTelemetry(): ScanVerdict {
        val batteryIntent = context.registerReceiver(null, IntentFilter(Intent.ACTION_BATTERY_CHANGED))
        val tempTenths = batteryIntent?.getIntExtra(BatteryManager.EXTRA_TEMPERATURE, 0) ?: 0
        val tempC = tempTenths / 10f
        val status = batteryIntent?.getIntExtra(BatteryManager.EXTRA_STATUS, -1) ?: -1
        val isCharging = status == BatteryManager.BATTERY_STATUS_CHARGING ||
            status == BatteryManager.BATTERY_STATUS_FULL

        val pm = context.getSystemService(Context.POWER_SERVICE) as PowerManager
        val screenOn = pm.isInteractive

        // Collect any recent mining-pool DNS blocks logged by our local DNS Shield.
        val recentPools = store.getDnsBlocks()
            .filter { it.ruleId == "LF-MNR-POOL" && System.currentTimeMillis() - it.timestampMs < 30 * 60 * 1000L }
            .map { it.domain }
            .distinct()

        // Non-rooted Android blocks reading /proc/stat across apps on Android 8+, so we report 0%
        // rather than fabricating fake CPU numbers, and rely on battery thermal + DNS pool signals.
        return NativeEngine.evaluateMinerTelemetry(
            cpuPercent = 0f,
            batteryTempC = tempC,
            isCharging = isCharging,
            screenOn = screenOn,
            matchedPoolDomains = recentPools,
            foregroundApp = null
        )
    }

    fun readBatteryTempC(): Float {
        val batteryIntent = context.registerReceiver(null, IntentFilter(Intent.ACTION_BATTERY_CHANGED))
        val tempTenths = batteryIntent?.getIntExtra(BatteryManager.EXTRA_TEMPERATURE, 0) ?: 0
        return tempTenths / 10f
    }

    private fun getInstallerPackage(pm: PackageManager, pkg: String): String? {
        return try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                pm.getInstallSourceInfo(pkg).installingPackageName
            } else {
                @Suppress("DEPRECATION")
                pm.getInstallerPackageName(pkg)
            }
        } catch (_: Exception) {
            null
        }
    }

    private fun queryDisplayName(uri: Uri): String? {
        return runCatching {
            context.contentResolver.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME), null, null, null)?.use { c ->
                if (c.moveToFirst()) c.getString(0) else null
            }
        }.getOrNull()
    }
}
