package com.lazyflow.security.data

import android.content.Context
import com.lazyflow.security.core.DnsBlockEntry
import com.lazyflow.security.core.QuarantineEntry
import com.lazyflow.security.core.ScanEvent
import com.lazyflow.security.core.ScanSummary
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.util.UUID

class SecurityStore(private val context: Context) {
    private val prefs = context.getSharedPreferences("lazyflow_security_store", Context.MODE_PRIVATE)
    private val vaultDir = File(context.filesDir, "quarantine_vault").apply { mkdirs() }

    fun getAllowlist(): Set<String> = prefs.getStringSet("allowlist", emptySet())?.toSet() ?: emptySet()

    fun isOnboardingDone(): Boolean = prefs.getBoolean("onboarding_done", false)
    fun setOnboardingDone(done: Boolean) = prefs.edit().putBoolean("onboarding_done", done).apply()

    // Theme mode: "dynamic" (Material You wallpaper), "dark", "light", "green"
    fun getThemeMode(): String = prefs.getString("theme_mode", "dynamic") ?: "dynamic"
    fun setThemeMode(mode: String) = prefs.edit().putString("theme_mode", mode).apply()

    fun isRealtimeProtectionEnabled(): Boolean = prefs.getBoolean("realtime_enabled", true)
    fun setRealtimeProtectionEnabled(enabled: Boolean) = prefs.edit().putBoolean("realtime_enabled", enabled).apply()

    fun isAdBlockerEnabled(): Boolean = prefs.getBoolean("adblock_enabled", true)
    fun setAdBlockerEnabled(enabled: Boolean) = prefs.edit().putBoolean("adblock_enabled", enabled).apply()

    fun isSponsorBlockerEnabled(): Boolean = prefs.getBoolean("sponsorblock_enabled", true)
    fun setSponsorBlockerEnabled(enabled: Boolean) = prefs.edit().putBoolean("sponsorblock_enabled", enabled).apply()

    // Advanced Configuration: Smart DNS Rotator, Privacy Enhancer (Smart Restrict), IP Relay Config
    fun isDnsRotatorEnabled(): Boolean = prefs.getBoolean("dns_rotator_enabled", true)
    fun setDnsRotatorEnabled(enabled: Boolean) = prefs.edit().putBoolean("dns_rotator_enabled", enabled).apply()

    fun getCustomDns(): String = prefs.getString("custom_dns", "") ?: ""
    fun setCustomDns(ip: String) = prefs.edit().putString("custom_dns", ip.trim()).apply()

    // Encrypted DNS mode: "doh" (DNS-over-HTTPS), "dot" (DNS-over-TLS), "udp" (plain fast UDP)
    fun getEncryptedDnsMode(): String = prefs.getString("encrypted_dns_mode", "doh") ?: "doh"
    fun setEncryptedDnsMode(mode: String) = prefs.edit().putString("encrypted_dns_mode", mode).apply()

    // Custom domain blocklist (user-defined)
    fun getCustomBlocklist(): Set<String> =
        prefs.getStringSet("custom_blocklist", emptySet())?.toSet() ?: emptySet()
    fun addCustomBlock(domain: String) {
        val clean = normalizeDomain(domain)
        if (clean.isBlank()) return
        val next = getCustomBlocklist().toMutableSet().apply { add(clean) }
        prefs.edit().putStringSet("custom_blocklist", next).apply()
    }
    fun removeCustomBlock(domain: String) {
        val clean = normalizeDomain(domain)
        val next = getCustomBlocklist().toMutableSet().apply { remove(clean) }
        prefs.edit().putStringSet("custom_blocklist", next).apply()
    }
    fun isCustomBlocked(domain: String): Boolean {
        val host = normalizeDomain(domain)
        if (host.isBlank()) return false
        return getCustomBlocklist().any { rule -> host == rule || host.endsWith(".$rule") }
    }

    private fun normalizeDomain(raw: String): String = raw.trim().lowercase()
        .removePrefix("https://").removePrefix("http://")
        .substringBefore("/").substringBefore(":").removePrefix("www.")

    // Per-category DNS block counters (Ads, Sponsor, Tracker, NSFW, Malware, Custom)
    fun incrementDnsCategoryCount(category: String) {
        val key = "dns_cat_count_$category"
        prefs.edit().putInt(key, prefs.getInt(key, 0) + 1).apply()
    }
    fun getDnsCategoryCounts(): Map<String, Int> {
        val cats = listOf("Ads", "Sponsor", "Tracker", "NSFW", "Malware", "Custom")
        return cats.associateWith { prefs.getInt("dns_cat_count_$it", 0) }
    }
    fun resetDnsCategoryCounts() {
        val ed = prefs.edit()
        listOf("Ads", "Sponsor", "Tracker", "NSFW", "Malware", "Custom").forEach {
            ed.remove("dns_cat_count_$it")
        }
        ed.apply()
    }

    // Scheduled background scan & Downloads watcher (Batch 2)
    fun isScheduledScanEnabled(): Boolean = prefs.getBoolean("scheduled_scan_enabled", false)
    fun setScheduledScanEnabled(enabled: Boolean) = prefs.edit().putBoolean("scheduled_scan_enabled", enabled).apply()
    fun isDownloadWatcherEnabled(): Boolean = prefs.getBoolean("download_watcher_enabled", true)
    fun setDownloadWatcherEnabled(enabled: Boolean) = prefs.edit().putBoolean("download_watcher_enabled", enabled).apply()

    fun isPrivacyEnhancerEnabled(): Boolean = prefs.getBoolean("privacy_enhancer_enabled", true)
    fun setPrivacyEnhancerEnabled(enabled: Boolean) = prefs.edit().putBoolean("privacy_enhancer_enabled", enabled).apply()

    fun getIpProxyEndpoint(): String = prefs.getString("ip_proxy_endpoint", "") ?: ""
    fun setIpProxyEndpoint(endpoint: String) = prefs.edit().putString("ip_proxy_endpoint", endpoint.trim()).apply()

    // v1.6.0 Advanced protections
    fun isNsfwBlockEnabled(): Boolean = prefs.getBoolean("nsfw_block_enabled", false)
    fun setNsfwBlockEnabled(enabled: Boolean) = prefs.edit().putBoolean("nsfw_block_enabled", enabled).apply()

    fun isPingOptimizerEnabled(): Boolean = prefs.getBoolean("ping_optimizer_enabled", true)
    fun setPingOptimizerEnabled(enabled: Boolean) = prefs.edit().putBoolean("ping_optimizer_enabled", enabled).apply()

    fun isAutoRejectCookiesEnabled(): Boolean = prefs.getBoolean("auto_reject_cookies", true)
    fun setAutoRejectCookiesEnabled(enabled: Boolean) = prefs.edit().putBoolean("auto_reject_cookies", enabled).apply()

    fun isBrowserShieldEnabled(): Boolean = prefs.getBoolean("browser_shield_enabled", true)
    fun setBrowserShieldEnabled(enabled: Boolean) = prefs.edit().putBoolean("browser_shield_enabled", enabled).apply()

    fun isScreenOverlayGuardEnabled(): Boolean = prefs.getBoolean("overlay_guard_enabled", true)
    fun setScreenOverlayGuardEnabled(enabled: Boolean) = prefs.edit().putBoolean("overlay_guard_enabled", enabled).apply()

    fun getFastestDns(): String = prefs.getString("fastest_dns", "1.1.1.1") ?: "1.1.1.1"
    fun setFastestDns(ip: String) = prefs.edit().putString("fastest_dns", ip).apply()

    fun isDnsShieldDesired(): Boolean = prefs.getBoolean("dns_shield_desired", false)
    fun setDnsShieldDesired(desired: Boolean) = prefs.edit().putBoolean("dns_shield_desired", desired).apply()

    fun getLastFeedUpdateMs(): Long = prefs.getLong("last_feed_update_ms", 0L)
    fun setLastFeedUpdateMs(ms: Long) = prefs.edit().putLong("last_feed_update_ms", ms).apply()

    fun isAutoFeedUpdateEnabled(): Boolean = prefs.getBoolean("auto_feed_update", false)
    fun setAutoFeedUpdateEnabled(enabled: Boolean) = prefs.edit().putBoolean("auto_feed_update", enabled).apply()

    fun getVirusTotalApiKey(): String =
        com.lazyflow.security.core.KeystoreBox.decrypt(prefs.getString("vt_api_key", "") ?: "")
    fun setVirusTotalApiKey(key: String) =
        prefs.edit().putString("vt_api_key", com.lazyflow.security.core.KeystoreBox.encrypt(key.trim())).apply()

    fun isAppreciationPopupEnabled(): Boolean = prefs.getBoolean("appreciation_popup_enabled", true)
    fun setAppreciationPopupEnabled(enabled: Boolean) = prefs.edit().putBoolean("appreciation_popup_enabled", enabled).apply()

    fun isAutoShizukuDeepScanEnabled(): Boolean = prefs.getBoolean("auto_shizuku_deep_scan", true)
    fun setAutoShizukuDeepScanEnabled(enabled: Boolean) = prefs.edit().putBoolean("auto_shizuku_deep_scan", enabled).apply()

    // Custom Theme Maker colors (ARGB hex stored as Long)
    fun getCustomPrimaryColor(): Long = prefs.getLong("custom_primary_color", 0xFF7C9CFFL)
    fun setCustomPrimaryColor(argb: Long) = prefs.edit().putLong("custom_primary_color", argb).apply()

    fun getCustomSecondaryColor(): Long = prefs.getLong("custom_secondary_color", 0xFF5EEAD4L)
    fun setCustomSecondaryColor(argb: Long) = prefs.edit().putLong("custom_secondary_color", argb).apply()

    fun getCustomAccentColor(): Long = prefs.getLong("custom_accent_color", 0xFFC084FCL)
    fun setCustomAccentColor(argb: Long) = prefs.edit().putLong("custom_accent_color", argb).apply()

    // Multi-stop custom gradient storage (comma-separated ARGB hex strings, e.g. "FF7C9CFF,FF5EEAD4,FFC084FC")
    fun getCustomGradientStops(): List<Long> {
        val raw = prefs.getString("custom_gradient_stops", null)
        if (raw.isNullOrBlank()) return listOf(getCustomPrimaryColor(), getCustomSecondaryColor(), getCustomAccentColor())
        val parsed = raw.split(",").mapNotNull { it.trim().toLongOrNull(16) }.filter { it != 0L }
        return if (parsed.size >= 2) parsed else listOf(getCustomPrimaryColor(), getCustomSecondaryColor())
    }
    fun setCustomGradientStops(stops: List<Long>) {
        val encoded = stops.take(5).joinToString(",") { it.toString(16).uppercase() }
        prefs.edit().putString("custom_gradient_stops", encoded).apply()
    }
    fun getCustomGradientAngle(): Float = prefs.getFloat("custom_gradient_angle", 135f)
    fun setCustomGradientAngle(deg: Float) = prefs.edit().putFloat("custom_gradient_angle", deg).apply()

    fun isCustomGradientEnabled(): Boolean = prefs.getBoolean("custom_gradient_enabled", false)
    fun setCustomGradientEnabled(enabled: Boolean) = prefs.edit().putBoolean("custom_gradient_enabled", enabled).apply()

    // Privacy & Anti-Spyware Shield toggles (v3.0.0)
    fun isMicCamGuardEnabled(): Boolean = prefs.getBoolean("privacy_mic_cam_guard", true)
    fun setMicCamGuardEnabled(enabled: Boolean) = prefs.edit().putBoolean("privacy_mic_cam_guard", enabled).apply()

    fun isScreenRecordGuardEnabled(): Boolean = prefs.getBoolean("privacy_screen_record_guard", true)
    fun setScreenRecordGuardEnabled(enabled: Boolean) = prefs.edit().putBoolean("privacy_screen_record_guard", enabled).apply()

    fun isClipboardGuardEnabled(): Boolean = prefs.getBoolean("privacy_clipboard_guard", true)
    fun setClipboardGuardEnabled(enabled: Boolean) = prefs.edit().putBoolean("privacy_clipboard_guard", enabled).apply()

    fun isPrivacyVerboseAlerts(): Boolean = prefs.getBoolean("privacy_verbose_alerts", false)
    fun setPrivacyVerboseAlerts(enabled: Boolean) = prefs.edit().putBoolean("privacy_verbose_alerts", enabled).apply()

    fun isTrackerScanEnabled(): Boolean = prefs.getBoolean("privacy_tracker_scan", true)
    fun setTrackerScanEnabled(enabled: Boolean) = prefs.edit().putBoolean("privacy_tracker_scan", enabled).apply()

    fun getDnsBypassPackages(): Set<String> =
        prefs.getStringSet("dns_bypass_packages", emptySet())?.toSet() ?: emptySet()
    fun setDnsBypassPackages(pkgs: Set<String>) =
        prefs.edit().putStringSet("dns_bypass_packages", pkgs).apply()
    fun toggleDnsBypassPackage(pkg: String) {
        val next = getDnsBypassPackages().toMutableSet()
        if (!next.add(pkg)) next.remove(pkg)
        setDnsBypassPackages(next)
    }

    fun getFakeFingerprintSeed(): String {
        val existing = prefs.getString("fake_fp_seed", null)
        if (!existing.isNullOrBlank()) return existing
        val generated = "Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 Chrome/126.0.0.0 Mobile Safari/537.36"
        prefs.edit().putString("fake_fp_seed", generated).apply()
        return generated
    }

    fun regenerateFakeFingerprint(): String {
        val profiles = listOf(
            "Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 Chrome/126.0.0.0 Mobile Safari/537.36",
            "Mozilla/5.0 (Linux; Android 13; SM-S918B) AppleWebKit/537.36 Chrome/125.0.0.0 Mobile Safari/537.36",
            "Mozilla/5.0 (Android 14; Mobile; rv:128.0) Gecko/128.0 Firefox/128.0",
            "Mozilla/5.0 (Linux; Android 14; Pixel 7a) AppleWebKit/537.36 Chrome/124.0.0.0 Mobile Safari/537.36"
        )
        val picked = profiles[(System.currentTimeMillis() % profiles.size).toInt()]
        prefs.edit().putString("fake_fp_seed", picked).apply()
        return picked
    }

    fun addAllowlist(item: String) {
        val clean = normalizeDomain(item)
        if (clean.isBlank()) return
        val next = getAllowlist().toMutableSet().apply { add(clean) }
        prefs.edit().putStringSet("allowlist", next).apply()
    }

    fun removeAllowlist(item: String) {
        val clean = normalizeDomain(item)
        val next = getAllowlist().toMutableSet().apply { remove(clean) }
        prefs.edit().putStringSet("allowlist", next).apply()
    }

    fun isAllowlisted(item: String): Boolean {
        val host = normalizeDomain(item)
        if (host.isBlank()) return false
        return getAllowlist().any { rule -> host == rule || host.endsWith(".$rule") }
    }

    fun saveLastSummary(summary: ScanSummary) {
        val obj = JSONObject().apply {
            put("totalScanned", summary.totalScanned)
            put("appsScanned", summary.appsScanned)
            put("filesScanned", summary.filesScanned)
            put("findingsCount", summary.findingsCount)
            put("durationMs", summary.durationMs)
            put("timestampMs", summary.timestampMs)
        }
        prefs.edit().putString("last_summary", obj.toString()).apply()
    }

    fun getLastSummary(): ScanSummary {
        val raw = prefs.getString("last_summary", null) ?: return ScanSummary()
        return try {
            val obj = JSONObject(raw)
            ScanSummary(
                totalScanned = obj.optInt("totalScanned"),
                appsScanned = obj.optInt("appsScanned"),
                filesScanned = obj.optInt("filesScanned"),
                findingsCount = obj.optInt("findingsCount"),
                durationMs = obj.optLong("durationMs"),
                timestampMs = obj.optLong("timestampMs")
            )
        } catch (_: Exception) {
            ScanSummary()
        }
    }

    fun getEvents(): List<ScanEvent> {
        val raw = prefs.getString("events", "[]") ?: "[]"
        return try {
            val arr = JSONArray(raw)
            buildList {
                for (i in 0 until arr.length()) {
                    val o = arr.getJSONObject(i)
                    add(
                        ScanEvent(
                            id = o.optString("id"),
                            title = o.optString("title"),
                            subtitle = o.optString("subtitle"),
                            level = o.optString("level"),
                            timestampMs = o.optLong("timestampMs")
                        )
                    )
                }
            }
        } catch (_: Exception) {
            emptyList()
        }
    }

    fun logEvent(title: String, subtitle: String, level: String) {
        val current = getEvents().toMutableList()
        current.add(
            0,
            ScanEvent(
                id = UUID.randomUUID().toString(),
                title = title,
                subtitle = subtitle,
                level = level,
                timestampMs = System.currentTimeMillis()
            )
        )
        val trimmed = current.take(40)
        val arr = JSONArray()
        trimmed.forEach {
            arr.put(JSONObject().apply {
                put("id", it.id)
                put("title", it.title)
                put("subtitle", it.subtitle)
                put("level", it.level)
                put("timestampMs", it.timestampMs)
            })
        }
        prefs.edit().putString("events", arr.toString()).apply()
    }

    fun getDnsBlocks(): List<DnsBlockEntry> {
        val raw = prefs.getString("dns_blocks", "[]") ?: "[]"
        return try {
            val arr = JSONArray(raw)
            buildList {
                for (i in 0 until arr.length()) {
                    val o = arr.getJSONObject(i)
                    add(
                        DnsBlockEntry(
                            domain = o.optString("domain"),
                            ruleId = o.optString("ruleId"),
                            reason = o.optString("reason"),
                            timestampMs = o.optLong("timestampMs")
                        )
                    )
                }
            }
        } catch (_: Exception) {
            emptyList()
        }
    }

    fun logDnsBlock(domain: String, ruleId: String, reason: String) {
        val current = getDnsBlocks().toMutableList()
        current.add(0, DnsBlockEntry(domain, ruleId, reason, System.currentTimeMillis()))
        val arr = JSONArray()
        current.take(60).forEach {
            arr.put(JSONObject().apply {
                put("domain", it.domain)
                put("ruleId", it.ruleId)
                put("reason", it.reason)
                put("timestampMs", it.timestampMs)
            })
        }
        prefs.edit().putString("dns_blocks", arr.toString()).apply()
    }

    fun getQuarantine(): List<QuarantineEntry> {
        val raw = prefs.getString("quarantine", "[]") ?: "[]"
        return try {
            val arr = JSONArray(raw)
            buildList {
                for (i in 0 until arr.length()) {
                    val o = arr.getJSONObject(i)
                    add(
                        QuarantineEntry(
                            id = o.optString("id"),
                            originalName = o.optString("originalName"),
                            sha256 = o.optString("sha256"),
                            reason = o.optString("reason"),
                            score = o.optDouble("score", 0.0).toFloat(),
                            timestampMs = o.optLong("timestampMs"),
                            vaultPath = o.optString("vaultPath")
                        )
                    )
                }
            }
        } catch (_: Exception) {
            emptyList()
        }
    }

    /**
     * Safe non-destructive quarantine copy: isolates an obfuscated copy inside LazyFlow's
     * private non-executable app storage without touching the user's original file.
     */
    fun quarantineBytesCopy(name: String, bytes: ByteArray, sha256: String, reason: String, score: Float): QuarantineEntry {
        val id = UUID.randomUUID().toString()
        val dest = File(vaultDir, "$id.lfq")
        // Simple XOR isolation wrapper so the isolated bytes cannot be executed as a binary/APK.
        val key: Byte = 0x5A
        val isolated = ByteArray(bytes.size) { i -> (bytes[i].toInt() xor key.toInt()).toByte() }
        dest.writeBytes(isolated)
        dest.setExecutable(false, false)

        val entry = QuarantineEntry(
            id = id,
            originalName = name,
            sha256 = sha256,
            reason = reason,
            score = score,
            timestampMs = System.currentTimeMillis(),
            vaultPath = dest.absolutePath
        )
        val next = getQuarantine().toMutableList().apply { add(0, entry) }
        saveQuarantineList(next)
        logEvent("Isolated copy", "$name placed in private vault", "caution")
        return entry
    }

    fun deleteQuarantineEntry(id: String) {
        val list = getQuarantine()
        val target = list.firstOrNull { it.id == id }
        if (target != null) {
            runCatching { File(target.vaultPath).delete() }
        }
        saveQuarantineList(list.filterNot { it.id == id })
    }

    private fun saveQuarantineList(list: List<QuarantineEntry>) {
        val arr = JSONArray()
        list.forEach {
            arr.put(JSONObject().apply {
                put("id", it.id)
                put("originalName", it.originalName)
                put("sha256", it.sha256)
                put("reason", it.reason)
                put("score", it.score.toDouble())
                put("timestampMs", it.timestampMs)
                put("vaultPath", it.vaultPath)
            })
        }
        prefs.edit().putString("quarantine", arr.toString()).apply()
    }
}
