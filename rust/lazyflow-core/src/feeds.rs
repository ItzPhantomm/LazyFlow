use std::collections::HashSet;
use std::fs;
use std::path::Path;
use std::sync::{OnceLock, RwLock};

use serde::Serialize;

use crate::types::{DetectionSignal, ThreatCategory};

#[derive(Debug, Default)]
pub struct DynamicFeeds {
    pub phishing: HashSet<String>,
    pub ip_loggers: HashSet<String>,
    pub mining_pools: HashSet<String>,
    pub ads: HashSet<String>,
    pub sponsors: HashSet<String>,
    pub trackers: HashSet<String>,
    pub nsfw: HashSet<String>,
    pub loaded_from: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct FeedStats {
    pub phishing: usize,
    pub ip_loggers: usize,
    pub mining_pools: usize,
    pub ads: usize,
    pub sponsors: usize,
    pub trackers: usize,
    pub nsfw: usize,
    pub total: usize,
    pub loaded_from: String,
}

static FEEDS: OnceLock<RwLock<DynamicFeeds>> = OnceLock::new();

fn feeds_store() -> &'static RwLock<DynamicFeeds> {
    FEEDS.get_or_init(|| RwLock::new(DynamicFeeds::default()))
}

fn parse_domain_list(content: &str, cap: usize) -> HashSet<String> {
    let mut set = HashSet::new();
    for raw in content.lines() {
        if set.len() >= cap {
            break;
        }
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with('!') {
            continue;
        }
        // Support both plain domain lines and hosts-file format ("0.0.0.0 example.com")
        let candidate = if let Some((_, rest)) = line.split_once(char::is_whitespace) {
            rest.split_whitespace().next().unwrap_or("")
        } else {
            line
        };
        let d = candidate
            .trim()
            .trim_start_matches("||")
            .trim_end_matches('^')
            .trim_end_matches('.')
            .to_ascii_lowercase();
        if d.len() >= 4
            && d.contains('.')
            && !d.contains('/')
            && !d.starts_with("localhost")
            && d != "0.0.0.0"
        {
            set.insert(d);
        }
    }
    set
}

fn matches_domain_or_parent(set: &HashSet<String>, domain: &str) -> bool {
    if set.is_empty() {
        return false;
    }
    let d = domain.trim().trim_end_matches('.').to_ascii_lowercase();
    if set.contains(&d) {
        return true;
    }
    let mut rest = d.as_str();
    while let Some(pos) = rest.find('.') {
        rest = &rest[pos + 1..];
        if rest.contains('.') && set.contains(rest) {
            return true;
        }
    }
    false
}

/// Loads optional verified plain-text domain feed files from `dir`.
/// Missing files are ignored safely; built-in Rust lists always remain active as fallback.
pub fn load_feeds_from_dir(dir: &str) -> Result<FeedStats, String> {
    let base = Path::new(dir);
    if !base.is_dir() {
        return Err(format!("Feed directory does not exist: {dir}"));
    }

    let read_cat = |name: &str, cap: usize| -> HashSet<String> {
        let p = base.join(name);
        match fs::read_to_string(&p) {
            Ok(txt) => parse_domain_list(&txt, cap),
            Err(_) => HashSet::new(),
        }
    };

    let next = DynamicFeeds {
        phishing: read_cat("phishing.txt", 40_000),
        ip_loggers: read_cat("ip_loggers.txt", 10_000),
        mining_pools: read_cat("mining_pools.txt", 10_000),
        ads: read_cat("ads.txt", 60_000),
        sponsors: read_cat("sponsors.txt", 20_000),
        trackers: read_cat("trackers.txt", 30_000),
        nsfw: read_cat("nsfw.txt", 30_000),
        loaded_from: Some(dir.to_string()),
    };

    let mut guard = feeds_store()
        .write()
        .map_err(|_| "Feed lock poisoned".to_string())?;
    *guard = next;
    Ok(stats_from(&guard))
}

pub fn feed_stats() -> FeedStats {
    match feeds_store().read() {
        Ok(guard) => stats_from(&guard),
        Err(_) => FeedStats {
            phishing: 0,
            ip_loggers: 0,
            mining_pools: 0,
            ads: 0,
            sponsors: 0,
            trackers: 0,
            nsfw: 0,
            total: 0,
            loaded_from: "unavailable".into(),
        },
    }
}

fn stats_from(f: &DynamicFeeds) -> FeedStats {
    let total = f.phishing.len()
        + f.ip_loggers.len()
        + f.mining_pools.len()
        + f.ads.len()
        + f.sponsors.len()
        + f.trackers.len()
        + f.nsfw.len();
    FeedStats {
        phishing: f.phishing.len(),
        ip_loggers: f.ip_loggers.len(),
        mining_pools: f.mining_pools.len(),
        ads: f.ads.len(),
        sponsors: f.sponsors.len(),
        trackers: f.trackers.len(),
        nsfw: f.nsfw.len(),
        total,
        loaded_from: f.loaded_from.clone().unwrap_or_else(|| "built-in".into()),
    }
}

pub fn check_threat_feeds(domain: &str) -> Option<DetectionSignal> {
    let guard = feeds_store().read().ok()?;
    if matches_domain_or_parent(&guard.ip_loggers, domain) {
        return Some(DetectionSignal {
            engine: "feed.iplogger".into(),
            rule_id: "LF-IPL-0001".into(),
            category: ThreatCategory::PhishingUrl,
            weight: 94.0,
            evidence: format!("Live feed blocked IP-logger domain '{domain}'."),
            mitre_id: Some("T1592".into()),
        });
    }
    if matches_domain_or_parent(&guard.phishing, domain) {
        return Some(DetectionSignal {
            engine: "feed.phishing".into(),
            rule_id: "LF-SCM-0001".into(),
            category: ThreatCategory::PhishingUrl,
            weight: 88.0,
            evidence: format!("Live feed blocked phishing/malware domain '{domain}'."),
            mitre_id: Some("T1566.002".into()),
        });
    }
    if matches_domain_or_parent(&guard.mining_pools, domain) {
        return Some(DetectionSignal {
            engine: "feed.miner".into(),
            rule_id: "LF-MNR-POOL".into(),
            category: ThreatCategory::MiningPool,
            weight: 78.0,
            evidence: format!("Live feed blocked cryptomining pool '{domain}'."),
            mitre_id: Some("T1496".into()),
        });
    }
    None
}

pub fn check_ad_sponsor_feeds(domain: &str) -> Option<DetectionSignal> {
    let guard = feeds_store().read().ok()?;
    if matches_domain_or_parent(&guard.ads, domain) {
        return Some(DetectionSignal {
            engine: "feed.adblock".into(),
            rule_id: "LF-AD-0001".into(),
            category: ThreatCategory::AdwarePup,
            weight: 10.0,
            evidence: format!("Live feed blocked ad domain '{domain}'."),
            mitre_id: None,
        });
    }
    if matches_domain_or_parent(&guard.sponsors, domain) {
        return Some(DetectionSignal {
            engine: "feed.sponsor".into(),
            rule_id: "LF-SPN-0001".into(),
            category: ThreatCategory::AdwarePup,
            weight: 10.0,
            evidence: format!("Live feed blocked sponsor domain '{domain}'."),
            mitre_id: None,
        });
    }
    None
}

pub fn check_tracker_feeds(domain: &str) -> Option<DetectionSignal> {
    let guard = feeds_store().read().ok()?;
    if matches_domain_or_parent(&guard.trackers, domain) {
        return Some(DetectionSignal {
            engine: "feed.privacy".into(),
            rule_id: "LF-TRK-0001".into(),
            category: ThreatCategory::AdwarePup,
            weight: 10.0,
            evidence: format!("Live feed blocked telemetry tracker '{domain}'."),
            mitre_id: None,
        });
    }
    None
}

pub fn check_nsfw_feeds(domain: &str) -> Option<DetectionSignal> {
    let guard = feeds_store().read().ok()?;
    if matches_domain_or_parent(&guard.nsfw, domain) {
        return Some(DetectionSignal {
            engine: "feed.nsfw".into(),
            rule_id: "LF-NSFW-0001".into(),
            category: ThreatCategory::AdwarePup,
            weight: 10.0,
            evidence: format!("Live feed blocked adult/NSFW domain '{domain}'."),
            mitre_id: None,
        });
    }
    None
}
