use std::time::Instant;

use crate::types::{
    fuse_verdict, DetectionSignal, MinerTelemetryInput, ScanVerdict, ThreatCategory, TrustContext,
};

pub const MINING_POOL_DOMAINS: &[&str] = &[
    "coinhive.com",
    "coin-hive.com",
    "crypto-loot.com",
    "cryptoloot.pro",
    "webminepool.com",
    "moneroocean.stream",
    "supportxmr.com",
    "minexmr.com",
    "nanopool.org",
    "f2pool.com",
    "ethermine.org",
    "2miners.com",
    "hashvault.pro",
    "xmrpool.eu",
    "minergate.com",
    "nicehash.com",
    "authedmine.com",
    "jsecoin.com",
];

pub fn is_mining_pool_domain(domain: &str) -> bool {
    let d = domain.trim().trim_end_matches('.').to_ascii_lowercase();
    MINING_POOL_DOMAINS
        .iter()
        .any(|p| d == *p || d.ends_with(&format!(".{p}")))
}

pub fn evaluate_miner_telemetry(input: &MinerTelemetryInput) -> ScanVerdict {
    let start = Instant::now();
    let mut signals = Vec::new();
    let mut exact = false;

    for domain in &input.matched_pool_domains {
        if is_mining_pool_domain(domain) {
            exact = true;
            signals.push(DetectionSignal {
                engine: "miner.pool".into(),
                rule_id: "LF-MNR-0100".into(),
                category: ThreatCategory::MiningPool,
                weight: 72.0,
                evidence: format!("Recent DNS contact with known mining pool '{domain}'."),
                mitre_id: Some("T1496".into()),
            });
        }
    }

    // Correlate sustained CPU load & thermal stress carefully — never blame legitimate games/apps.
    if input.cpu_percent >= 80.0 && !input.screen_on {
        signals.push(DetectionSignal {
            engine: "miner.cpu".into(),
            rule_id: "LF-MNR-0101".into(),
            category: ThreatCategory::Cryptominer,
            weight: 36.0,
            evidence: format!(
                "High CPU load ({:.0}%) while screen is off (possible background compute abuse).",
                input.cpu_percent
            ),
            mitre_id: Some("T1496".into()),
        });
    } else if input.cpu_percent >= 88.0 {
        signals.push(DetectionSignal {
            engine: "miner.cpu".into(),
            rule_id: "LF-MNR-0102".into(),
            category: ThreatCategory::Cryptominer,
            weight: 16.0,
            evidence: format!(
                "High CPU load ({:.0}%) — normal for games, video editing, or compiling.",
                input.cpu_percent
            ),
            mitre_id: None,
        });
    }

    if input.battery_temp_c >= 44.0 && !input.screen_on {
        signals.push(DetectionSignal {
            engine: "miner.thermal".into(),
            rule_id: "LF-MNR-0103".into(),
            category: ThreatCategory::Cryptominer,
            weight: 28.0,
            evidence: format!(
                "Elevated battery temperature ({:.1} C) while device is idle.",
                input.battery_temp_c
            ),
            mitre_id: Some("T1496".into()),
        });
    } else if input.battery_temp_c >= 46.0 && input.is_charging {
        signals.push(DetectionSignal {
            engine: "miner.thermal".into(),
            rule_id: "LF-MNR-0104".into(),
            category: ThreatCategory::Cryptominer,
            weight: 14.0,
            evidence: format!(
                "Battery temperature is {:.1} C while charging.",
                input.battery_temp_c
            ),
            mitre_id: None,
        });
    }

    let target = input
        .active_foreground_app
        .clone()
        .unwrap_or_else(|| "device_telemetry".into());

    fuse_verdict(
        target,
        None,
        signals,
        TrustContext::default(),
        exact,
        start.elapsed().as_micros() as u64,
    )
}
