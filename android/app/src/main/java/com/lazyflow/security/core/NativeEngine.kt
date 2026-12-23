package com.lazyflow.security.core

import org.json.JSONArray
import org.json.JSONObject

object NativeEngine {
    val loaded: Boolean = try {
        System.loadLibrary("lazyflow_core")
        true
    } catch (_: UnsatisfiedLinkError) {
        false
    }

    private external fun nativeEngineInfo(): String
    private external fun nativeScanBytes(target: String, data: ByteArray, allowlisted: Boolean): String
    private external fun nativeScanFile(path: String, allowlisted: Boolean): String
    private external fun nativeAuditAppJson(jsonInput: String): String
    private external fun nativeCheckUrl(url: String): String
    private external fun nativeCheckText(text: String): String
    private external fun nativeCheckDnsHost(host: String): String
    private external fun nativeCheckAdOrSponsorHost(host: String): String
    private external fun nativeCheckPrivacyTrackerHost(host: String): String
    private external fun nativeCheckNsfwHost(host: String): String
    private external fun nativeLoadFeedDir(dir: String): String
    private external fun nativeFeedStats(): String
    private external fun nativeScanApkTrackers(apkPath: String): String
    private external fun nativeEvaluateMinerJson(jsonInput: String): String

    fun engineInfo(): EngineInfo {
        if (!loaded) return EngineInfo(name = "LazyFlow (Kotlin fallback)", mode = "library_missing")
        return try {
            val obj = JSONObject(nativeEngineInfo())
            EngineInfo(
                name = obj.optString("name", "LazyFlow Core"),
                version = obj.optString("version", "0.1.0"),
                rulesVersion = obj.optString("rules_version", "2026.12.22-base"),
                hashSignatures = obj.optInt("hash_signatures"),
                bytePatterns = obj.optInt("byte_patterns"),
                miningPools = obj.optInt("mining_pools"),
                scamDomains = obj.optInt("scam_domains"),
                adSponsorDomains = obj.optInt("ad_sponsor_domains"),
                mode = obj.optString("mode", "offline_non_destructive")
            )
        } catch (_: Exception) {
            EngineInfo()
        }
    }

    fun scanBytes(target: String, data: ByteArray, allowlisted: Boolean, displayLabel: String = target): ScanVerdict {
        if (!loaded) return ScanVerdict(target = target, summary = "Native Rust engine unavailable.", displayLabel = displayLabel)
        return parseVerdict(nativeScanBytes(target, data, allowlisted), displayLabel)
    }

    fun scanFile(path: String, allowlisted: Boolean, displayLabel: String = path): ScanVerdict {
        if (!loaded) return ScanVerdict(target = path, summary = "Native Rust engine unavailable.", displayLabel = displayLabel)
        return parseVerdict(nativeScanFile(path, allowlisted), displayLabel)
    }

    fun auditApp(
        packageName: String,
        appLabel: String,
        installerPackage: String?,
        isSystemApp: Boolean,
        isUpdatedSystemApp: Boolean,
        isDebuggable: Boolean,
        hasLauncherIcon: Boolean,
        permissions: List<String>,
        allowlisted: Boolean,
        appCategory: String? = null
    ): ScanVerdict {
        if (!loaded) return ScanVerdict(target = packageName, displayLabel = appLabel, summary = "Native engine unavailable.")
        val payload = JSONObject().apply {
            put("package_name", packageName)
            put("app_label", appLabel)
            if (installerPackage != null) put("installer_package", installerPackage) else put("installer_package", JSONObject.NULL)
            put("is_system_app", isSystemApp)
            put("is_updated_system_app", isUpdatedSystemApp)
            put("is_debuggable", isDebuggable)
            put("has_launcher_icon", hasLauncherIcon)
            put("permissions", JSONArray(permissions))
            put("allowlisted", allowlisted)
            if (appCategory != null) put("app_category", appCategory)
        }
        return parseVerdict(nativeAuditAppJson(payload.toString()), appLabel)
    }

    fun scanApkTrackers(apkPath: String): List<Pair<String, String>> {
        if (!loaded || apkPath.isBlank()) return emptyList()
        return runCatching {
            val arr = JSONArray(nativeScanApkTrackers(apkPath))
            buildList {
                for (i in 0 until arr.length()) {
                    val o = arr.getJSONObject(i)
                    add(o.optString("name") to o.optString("category"))
                }
            }
        }.getOrDefault(emptyList())
    }

    fun checkUrl(url: String): ScanVerdict {
        if (!loaded) return ScanVerdict(target = url, summary = "Native engine unavailable.")
        return parseVerdict(nativeCheckUrl(url), url)
    }

    fun checkText(text: String): ScanVerdict {
        if (!loaded) return ScanVerdict(target = "message_text", summary = "Native engine unavailable.")
        return parseVerdict(nativeCheckText(text), "Message analysis")
    }

    fun checkDnsHost(host: String): DetectionSignal? {
        if (!loaded) return null
        val raw = nativeCheckDnsHost(host)
        if (raw.isBlank()) return null
        return parseSignal(raw)
    }

    fun checkAdOrSponsorHost(host: String): DetectionSignal? {
        if (!loaded) return null
        val raw = nativeCheckAdOrSponsorHost(host)
        if (raw.isBlank()) return null
        return parseSignal(raw)
    }

    fun checkPrivacyTrackerHost(host: String): DetectionSignal? {
        if (!loaded) return null
        val raw = nativeCheckPrivacyTrackerHost(host)
        if (raw.isBlank()) return null
        return parseSignal(raw)
    }

    fun checkNsfwHost(host: String): DetectionSignal? {
        if (!loaded) return null
        val raw = nativeCheckNsfwHost(host)
        if (raw.isBlank()) return null
        return parseSignal(raw)
    }

    fun loadFeedDir(dir: String): Int {
        if (!loaded) return 0
        return runCatching {
            JSONObject(nativeLoadFeedDir(dir)).optInt("total", 0)
        }.getOrDefault(0)
    }

    fun feedStatsTotal(): Int {
        if (!loaded) return 0
        return runCatching {
            JSONObject(nativeFeedStats()).optInt("total", 0)
        }.getOrDefault(0)
    }

    private fun parseSignal(raw: String): DetectionSignal? {
        return try {
            val s = JSONObject(raw)
            DetectionSignal(
                engine = s.optString("engine"),
                ruleId = s.optString("rule_id"),
                category = s.optString("category"),
                weight = s.optDouble("weight", 0.0).toFloat(),
                evidence = s.optString("evidence"),
                mitreId = if (s.isNull("mitre_id")) null else s.optString("mitre_id")
            )
        } catch (_: Exception) {
            null
        }
    }

    fun evaluateMinerTelemetry(
        cpuPercent: Float,
        batteryTempC: Float,
        isCharging: Boolean,
        screenOn: Boolean,
        matchedPoolDomains: List<String>,
        foregroundApp: String?
    ): ScanVerdict {
        if (!loaded) return ScanVerdict(target = "device_telemetry", summary = "Native engine unavailable.")
        val payload = JSONObject().apply {
            put("cpu_percent", cpuPercent.toDouble())
            put("battery_temp_c", batteryTempC.toDouble())
            put("is_charging", isCharging)
            put("screen_on", screenOn)
            put("matched_pool_domains", JSONArray(matchedPoolDomains))
            if (foregroundApp != null) put("active_foreground_app", foregroundApp) else put("active_foreground_app", JSONObject.NULL)
        }
        return parseVerdict(nativeEvaluateMinerJson(payload.toString()), "Device Thermal & Compute")
    }

    private fun parseVerdict(raw: String, displayLabel: String): ScanVerdict {
        return try {
            val obj = JSONObject(raw)
            val signalsArr = obj.optJSONArray("signals") ?: JSONArray()
            val signals = buildList {
                for (i in 0 until signalsArr.length()) {
                    val s = signalsArr.getJSONObject(i)
                    add(
                        DetectionSignal(
                            engine = s.optString("engine"),
                            ruleId = s.optString("rule_id"),
                            category = s.optString("category"),
                            weight = s.optDouble("weight", 0.0).toFloat(),
                            evidence = s.optString("evidence"),
                            mitreId = if (s.isNull("mitre_id")) null else s.optString("mitre_id")
                        )
                    )
                }
            }
            val trustObj = obj.optJSONObject("trust")
            val trust = if (trustObj != null) {
                TrustContext(
                    isSystemApp = trustObj.optBoolean("is_system_app"),
                    isTrustedStore = trustObj.optBoolean("is_trusted_store"),
                    isAllowlisted = trustObj.optBoolean("is_allowlisted"),
                    note = trustObj.optString("note")
                )
            } else {
                TrustContext()
            }
            ScanVerdict(
                target = obj.optString("target"),
                sha256 = if (obj.isNull("sha256")) null else obj.optString("sha256"),
                level = obj.optString("level", "clean"),
                score = obj.optDouble("score", 0.0).toFloat(),
                threatType = obj.optString("threat_type", "None detected"),
                layersChecked = obj.optInt("layers_checked", 1),
                summary = obj.optString("summary", ""),
                signals = signals,
                trust = trust,
                recommendedAction = obj.optString("recommended_action", "none"),
                latencyUs = obj.optLong("latency_us", 0L),
                displayLabel = displayLabel.ifBlank { obj.optString("target") }
            )
        } catch (e: Exception) {
            ScanVerdict(target = displayLabel, summary = "Parse error: ${e.message}", displayLabel = displayLabel)
        }
    }
}
