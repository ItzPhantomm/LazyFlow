package com.lazyflow.security.core

data class DetectionSignal(
    val engine: String,
    val ruleId: String,
    val category: String,
    val weight: Float,
    val evidence: String,
    val mitreId: String? = null
)

data class TrustContext(
    val isSystemApp: Boolean = false,
    val isTrustedStore: Boolean = false,
    val isAllowlisted: Boolean = false,
    val note: String = ""
)

data class ScanVerdict(
    val target: String,
    val sha256: String? = null,
    val level: String = "clean",
    val score: Float = 0f,
    val threatType: String = "None detected",
    val layersChecked: Int = 1,
    val summary: String = "",
    val signals: List<DetectionSignal> = emptyList(),
    val trust: TrustContext = TrustContext(),
    val recommendedAction: String = "none",
    val latencyUs: Long = 0L,
    val displayLabel: String = ""
) {
    val isRisky: Boolean get() = level == "caution" || level == "high_risk"
    val isHighRisk: Boolean get() = level == "high_risk"
}

data class EngineInfo(
    val name: String = "LazyFlow Core",
    val version: String = "0.1.0",
    val rulesVersion: String = "offline",
    val hashSignatures: Int = 0,
    val bytePatterns: Int = 0,
    val miningPools: Int = 0,
    val scamDomains: Int = 0,
    val adSponsorDomains: Int = 0,
    val mode: String = "offline_non_destructive"
)

data class QuarantineEntry(
    val id: String,
    val originalName: String,
    val sha256: String,
    val reason: String,
    val score: Float,
    val timestampMs: Long,
    val vaultPath: String
)

data class ScanEvent(
    val id: String,
    val title: String,
    val subtitle: String,
    val level: String,
    val timestampMs: Long
)

data class DnsBlockEntry(
    val domain: String,
    val ruleId: String,
    val reason: String,
    val timestampMs: Long
)

data class ScanSummary(
    val totalScanned: Int = 0,
    val appsScanned: Int = 0,
    val filesScanned: Int = 0,
    val findingsCount: Int = 0,
    val durationMs: Long = 0L,
    val timestampMs: Long = 0L
)

data class AllFilesScanReport(
    val filesScanned: Int,
    val bytesScanned: Long,
    val findings: List<ScanVerdict>,
    val durationMs: Long,
    val timestampMs: Long
)

data class DeviceHealthReport(
    val batteryLevelPct: Int,
    val batteryTempC: Float,
    val batteryHealthLabel: String,
    val batteryVoltageMv: Int,
    val isCharging: Boolean,
    val ramUsedMb: Long,
    val ramTotalMb: Long,
    val ramAvailMb: Long,
    val isLowMemory: Boolean,
    val cleanableCacheBytes: Long,
    val miningPoolHits: Int,
    val appsAudited: Int,
    val riskyAppsCount: Int,
    val durationMs: Long
)
