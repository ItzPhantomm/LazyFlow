use std::collections::HashSet;
use std::fs;
use std::path::Path;
use std::sync::{OnceLock, RwLock};

use serde::Serialize;

use crate::types::{DetectionSignal, ThreatCategory};

/// Compact 64 KB Bloom pre-filter for O(1) L1-cache negative domain lookups.
#[derive(Debug)]
struct DomainBloom {
    bits: Vec<u64>,
}

impl Default for DomainBloom {
    fn default() -> Self {
        Self { bits: Vec::new() }
    }
}

impl DomainBloom {
    const WORDS: usize = 8192; // 8192 * 8 = 64 KB = 524,288 bits

    fn from_sets(sets: &[&HashSet<String>]) -> Self {
        let total: usize = sets.iter().map(|s| s.len()).sum();
        if total == 0 {
            return Self::default();
        }
        let mut bits = vec![0u64; Self::WORDS];
        let mask = (Self::WORDS * 64 - 1) as u64;
        for set in sets {
            for item in *set {
                let (h1, h2) = Self::hashes(item);
                let i1 = (h1 & mask) as usize;
                let i2 = (h2 & mask) as usize;
                let i3 = ((h1.wrapping_add(h2.wrapping_mul(31))) & mask) as usize;
                bits[i1 >> 6] |= 1u64 << (i1 & 63);
                bits[i2 >> 6] |= 1u64 << (i2 & 63);
                bits[i3 >> 6] |= 1u64 << (i3 & 63);
            }
        }
        Self { bits }
    }

    fn may_contain(&self, domain: &str) -> bool {
        if self.bits.is_empty() {
            return false;
        }
        let mask = (Self::WORDS * 64 - 1) as u64;
        let (h1, h2) = Self::hashes(domain);
        let i1 = (h1 & mask) as usize;
        let i2 = (h2 & mask) as usize;
        let i3 = ((h1.wrapping_add(h2.wrapping_mul(31))) & mask) as usize;
        (self.bits[i1 >> 6] & (1u64 << (i1 & 63))) != 0
            && (self.bits[i2 >> 6] & (1u64 << (i2 & 63))) != 0
            && (self.bits[i3 >> 6] & (1u64 << (i3 & 63))) != 0
    }

    fn hashes(s: &str) -> (u64, u64) {
        let mut h1: u64 = 0xcbf29ce484222325;
        let mut h2: u64 = 0x9e3779b97f4a7c15;
        for b in s.bytes() {
            h1 ^= b as u64;
            h1 = h1.wrapping_mul(0x100000001b3);
            h2 = h2.rotate_left(5) ^ (b as u64).wrapping_mul(0x517cc1b727220a95);
        }
        (h1, h2)
    }
}

#[derive(Debug, Default)]
pub struct DynamicFeeds {
    pub phishing: HashSet<String>,
    pub ip_loggers: HashSet<String>,
    pub mining_pools: HashSet<String>,
    pub ads: HashSet<String>,
    pub sponsors: HashSet<String>,
    pub trackers: HashSet<String>,
    pub nsfw: HashSet<String>,
    bloom: DomainBloom,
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

    let phishing = read_cat("phishing.txt", 40_000);
    let ip_loggers = read_cat("ip_loggers.txt", 10_000);
    let mining_pools = read_cat("mining_pools.txt", 10_000);
    let ads = read_cat("ads.txt", 60_000);
    let sponsors = read_cat("sponsors.txt", 20_000);
    let trackers = read_cat("trackers.txt", 30_000);
    let nsfw = read_cat("nsfw.txt", 30_000);
    let bloom = DomainBloom::from_sets(&[
        &phishing, &ip_loggers, &mining_pools, &ads, &sponsors, &trackers, &nsfw,
    ]);

    let next = DynamicFeeds {
        phishing,
        ip_loggers,
        mining_pools,
        ads,
        sponsors,
        trackers,
        nsfw,
        bloom,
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

fn domain_may_exist_in_bloom(bloom: &DomainBloom, domain: &str) -> bool {
    if bloom.bits.is_empty() {
        return false;
    }
    let d = domain.trim().trim_end_matches('.').to_ascii_lowercase();
    if bloom.may_contain(&d) {
        return true;
    }
    let mut rest = d.as_str();
    while let Some(pos) = rest.find('.') {
        rest = &rest[pos + 1..];
        if rest.contains('.') && bloom.may_contain(rest) {
            return true;
        }
    }
    false
}

pub fn check_threat_feeds(domain: &str) -> Option<DetectionSignal> {
    let guard = feeds_store().read().ok()?;
    if !domain_may_exist_in_bloom(&guard.bloom, domain) {
        return None;
    }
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
    if !domain_may_exist_in_bloom(&guard.bloom, domain) {
        return None;
    }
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
    if !domain_may_exist_in_bloom(&guard.bloom, domain) {
        return None;
    }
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
    if !domain_may_exist_in_bloom(&guard.bloom, domain) {
        return None;
    }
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bloom_filter_finds_inserted_and_parent_domains() {
        let mut set = HashSet::new();
        set.insert("bad-tracker.example".to_string());
        let bloom = DomainBloom::from_sets(&[&set]);
        assert!(domain_may_exist_in_bloom(&bloom, "bad-tracker.example"));
        assert!(domain_may_exist_in_bloom(&bloom, "sub.bad-tracker.example"));
    }
}
