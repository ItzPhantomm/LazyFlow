use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VerdictLevel {
    Clean,
    Info,
    Caution,
    HighRisk,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ThreatCategory {
    MalwareSignature,
    TestFile,
    SuspiciousScript,
    PackedBinary,
    DisguisedFile,
    HighRiskApp,
    Impersonation,
    PhishingUrl,
    ScamMessage,
    Cryptominer,
    MiningPool,
    ArchiveAnomaly,
    AdwarePup,
    Spyware,
    Stalkerware,
    AccessibilityAbuse,
    PermissionAnomaly,
    TrackerSdk,
    NotificationAbuse,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DetectionSignal {
    pub engine: String,
    pub rule_id: String,
    pub category: ThreatCategory,
    pub weight: f32,
    pub evidence: String,
    pub mitre_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TrustContext {
    pub is_system_app: bool,
    pub is_trusted_store: bool,
    pub is_allowlisted: bool,
    pub note: String,
}

impl Default for TrustContext {
    fn default() -> Self {
        Self {
            is_system_app: false,
            is_trusted_store: false,
            is_allowlisted: false,
            note: String::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanVerdict {
    pub target: String,
    pub sha256: Option<String>,
    pub level: VerdictLevel,
    pub score: f32,
    pub threat_type: String,
    pub layers_checked: usize,
    pub summary: String,
    pub signals: Vec<DetectionSignal>,
    pub trust: TrustContext,
    pub recommended_action: String,
    pub latency_us: u64,
}

#[derive(Debug, Clone, Deserialize)]
pub struct AppAuditInput {
    pub package_name: String,
    pub app_label: String,
    pub installer_package: Option<String>,
    pub is_system_app: bool,
    pub is_updated_system_app: bool,
    pub is_debuggable: bool,
    pub has_launcher_icon: bool,
    pub permissions: Vec<String>,
    pub allowlisted: bool,
    #[serde(default)]
    pub app_category: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct MinerTelemetryInput {
    pub cpu_percent: f32,
    pub battery_temp_c: f32,
    pub is_charging: bool,
    pub screen_on: bool,
    pub matched_pool_domains: Vec<String>,
    pub active_foreground_app: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct EngineInfo {
    pub name: &'static str,
    pub version: &'static str,
    pub rules_version: &'static str,
    pub hash_signatures: usize,
    pub byte_patterns: usize,
    pub mining_pools: usize,
    pub scam_domains: usize,
    pub ad_sponsor_domains: usize,
    pub mode: &'static str,
}

pub fn infer_threat_type(signals: &[DetectionSignal], level: VerdictLevel) -> String {
    if level == VerdictLevel::Clean {
        return "None detected".into();
    }
    // Pick the highest-weight signal's category as the primary classification.
    let top = signals.iter().max_by(|a, b| a.weight.partial_cmp(&b.weight).unwrap_or(std::cmp::Ordering::Equal));
    match top {
        Some(s) if s.rule_id == "LF-IPL-0001" => "IP Logger / Grabber Trap".into(),
        Some(s) if s.rule_id == "LF-NSFW-0001" => "NSFW / Adult Content".into(),
        Some(s) if s.rule_id == "LF-SCM-0010" => "Typosquatting / Brand Lookalike".into(),
        Some(s) if s.rule_id == "LF-SCM-0003" || s.rule_id == "LF-SCM-0004" => "IDN / Homograph Phishing".into(),
        Some(s) if s.rule_id == "LF-SCM-0013" => "Inline Script / Data-URI Phishing".into(),
        Some(s) if s.rule_id == "LF-SCM-0014" => "Credential / Secret Harvesting".into(),
        Some(s) if s.rule_id == "LF-SCM-0015" => "Generated (DGA) Phishing Domain".into(),
        Some(s) => match s.category {
            ThreatCategory::TestFile => "Antivirus Test File (EICAR)".into(),
            ThreatCategory::MalwareSignature => "Malware / Reverse Shell".into(),
            ThreatCategory::SuspiciousScript => "Obfuscated / Suspicious Script".into(),
            ThreatCategory::PackedBinary => "Packed / Encrypted Executable".into(),
            ThreatCategory::DisguisedFile => "Disguised Executable / Spoof".into(),
            ThreatCategory::HighRiskApp => "High-Risk App Permissions".into(),
            ThreatCategory::Impersonation => "App Brand Impersonation".into(),
            ThreatCategory::PhishingUrl => "Phishing / Fraudulent URL".into(),
            ThreatCategory::ScamMessage => "Scam / Social Engineering Message".into(),
            ThreatCategory::Cryptominer => "Unauthorized Cryptominer".into(),
            ThreatCategory::MiningPool => "Cryptomining Pool Domain".into(),
            ThreatCategory::ArchiveAnomaly => "Archive Anomaly".into(),
            ThreatCategory::AdwarePup => "Ad / Tracker / Sponsor".into(),
            ThreatCategory::Spyware => "Spyware / Data Harvesting".into(),
            ThreatCategory::Stalkerware => "Stalkerware / Monitoring App".into(),
            ThreatCategory::AccessibilityAbuse => "Accessibility Service Abuse".into(),
            ThreatCategory::PermissionAnomaly => "Permission Anomaly".into(),
            ThreatCategory::TrackerSdk => "Tracking SDK (Privacy Info)".into(),
            ThreatCategory::NotificationAbuse => "Notification Listener Abuse".into(),
        },
        None => "Informational".into(),
    }
}

pub fn fuse_verdict(
    target: String,
    sha256: Option<String>,
    signals: Vec<DetectionSignal>,
    trust: TrustContext,
    exact_match: bool,
    latency_us: u64,
) -> ScanVerdict {
    if trust.is_allowlisted {
        return ScanVerdict {
            target,
            sha256,
            level: VerdictLevel::Clean,
            score: 0.0,
            threat_type: "Allowlisted".into(),
            layers_checked: 1,
            summary: "Allowlisted by user — skipped safely.".into(),
            signals: Vec::new(),
            trust,
            recommended_action: "none".into(),
            latency_us,
        };
    }

    let distinct_engines: std::collections::HashSet<&str> =
        signals.iter().map(|s| s.engine.as_str()).collect();
    let layers_checked = distinct_engines.len().max(1);

    let raw_sum: f32 = signals.iter().map(|s| s.weight).sum();
    // Apply conservative trust dampening for verified system apps / Play Store installs
    // on heuristic-only signals so legitimate apps are never falsely flagged.
    let dampening = if exact_match {
        1.0
    } else if trust.is_system_app {
        0.2
    } else if trust.is_trusted_store {
        0.55
    } else {
        1.0
    };

    let score = (raw_sum * dampening).clamp(0.0, 100.0);

    let level = if exact_match && score >= 70.0 {
        VerdictLevel::HighRisk
    } else if score >= 68.0 {
        VerdictLevel::HighRisk
    } else if score >= 34.0 {
        VerdictLevel::Caution
    } else if score >= 12.0 {
        VerdictLevel::Info
    } else {
        VerdictLevel::Clean
    };

    let threat_type = infer_threat_type(&signals, level);
    let (summary, recommended_action) = match level {
        VerdictLevel::Clean => (
            "No threats or suspicious indicators found.".into(),
            "none".into(),
        ),
        VerdictLevel::Info => (
            "Low-risk characteristics noted; no action required.".into(),
            "monitor".into(),
        ),
        VerdictLevel::Caution => (
            "Suspicious indicators detected — review before trusting.".into(),
            "review".into(),
        ),
        VerdictLevel::HighRisk => (
            "High-risk threat indicators detected — user action recommended.".into(),
            "quarantine_or_remove".into(),
        ),
    };

    ScanVerdict {
        target,
        sha256,
        level,
        score: (score * 10.0).round() / 10.0,
        threat_type,
        layers_checked,
        summary,
        signals,
        trust,
        recommended_action,
        latency_us,
    }
}
