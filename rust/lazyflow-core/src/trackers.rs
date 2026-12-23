use serde::{Deserialize, Serialize};
use std::io::{Cursor, Read};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TrackerHit {
    pub name: String,
    pub category: String,
    pub signature: String,
}

struct TrackerSig {
    name: &'static str,
    category: &'static str,
    marker: &'static str,
}

/// Curated offline tracker SDK signature list (inspired by Exodus Privacy).
/// Reported strictly as Privacy Info — never escalated to "malware".
const TRACKER_SIGS: &[TrackerSig] = &[
    TrackerSig { name: "Google Firebase Analytics", category: "Analytics", marker: "Lcom/google/firebase/analytics/" },
    TrackerSig { name: "Google AdMob", category: "Ads", marker: "Lcom/google/android/gms/ads/" },
    TrackerSig { name: "Google Crashlytics", category: "Crash Reporting", marker: "Lcom/google/firebase/crashlytics/" },
    TrackerSig { name: "Meta / Facebook Analytics", category: "Analytics", marker: "Lcom/facebook/appevents/" },
    TrackerSig { name: "Meta Audience Network", category: "Ads", marker: "Lcom/facebook/ads/" },
    TrackerSig { name: "Adjust", category: "Attribution", marker: "Lcom/adjust/sdk/" },
    TrackerSig { name: "AppsFlyer", category: "Attribution", marker: "Lcom/appsflyer/" },
    TrackerSig { name: "Branch", category: "Attribution", marker: "Lio/branch/referral/" },
    TrackerSig { name: "Kochava", category: "Attribution", marker: "Lcom/kochava/" },
    TrackerSig { name: "Singular", category: "Attribution", marker: "Lcom/singular/sdk/" },
    TrackerSig { name: "Unity Ads", category: "Ads", marker: "Lcom/unity3d/ads/" },
    TrackerSig { name: "ironSource", category: "Ads", marker: "Lcom/ironsource/mediationsdk/" },
    TrackerSig { name: "AppLovin", category: "Ads", marker: "Lcom/applovin/sdk/" },
    TrackerSig { name: "Pangle (ByteDance)", category: "Ads", marker: "Lcom/bytedance/sdk/openadsdk/" },
    TrackerSig { name: "Mintegral", category: "Ads", marker: "Lcom/mbridge/msdk/" },
    TrackerSig { name: "Vungle / Liftoff", category: "Ads", marker: "Lcom/vungle/" },
    TrackerSig { name: "Chartboost", category: "Ads", marker: "Lcom/chartboost/sdk/" },
    TrackerSig { name: "InMobi", category: "Ads", marker: "Lcom/inmobi/" },
    TrackerSig { name: "AdColony", category: "Ads", marker: "Lcom/adcolony/sdk/" },
    TrackerSig { name: "OneSignal", category: "Profiling", marker: "Lcom/onesignal/" },
    TrackerSig { name: "Braze", category: "Profiling", marker: "Lcom/braze/" },
    TrackerSig { name: "CleverTap", category: "Profiling", marker: "Lcom/clevertap/android/sdk/" },
    TrackerSig { name: "Mixpanel", category: "Analytics", marker: "Lcom/mixpanel/android/" },
    TrackerSig { name: "Amplitude", category: "Analytics", marker: "Lcom/amplitude/api/" },
    TrackerSig { name: "Flurry", category: "Analytics", marker: "Lcom/flurry/android/" },
    TrackerSig { name: "Segment", category: "Analytics", marker: "Lcom/segment/analytics/" },
    TrackerSig { name: "Sentry", category: "Crash Reporting", marker: "Lio/sentry/android/" },
    TrackerSig { name: "Bugsnag", category: "Crash Reporting", marker: "Lcom/bugsnag/android/" },
    TrackerSig { name: "Yandex AppMetrica", category: "Analytics", marker: "Lio/appmetrica/analytics/" },
    TrackerSig { name: "Umeng", category: "Analytics", marker: "Lcom/umeng/analytics/" },
    TrackerSig { name: "Countly", category: "Analytics", marker: "Lly/count/android/sdk/" },
    TrackerSig { name: "Heap", category: "Analytics", marker: "Lcom/heapanalytics/" },
    TrackerSig { name: "FingerprintJS", category: "Fingerprinting", marker: "Lcom/fingerprintjs/" },
    TrackerSig { name: "MoEngage", category: "Profiling", marker: "Lcom/moengage/" },
    TrackerSig { name: "Airship", category: "Profiling", marker: "Lcom/urbanairship/" },
];

const MAX_DEX_ENTRIES: usize = 12;
const MAX_DEX_BYTES: u64 = 10 * 1024 * 1024; // 10 MB per DEX safety cap

pub fn scan_apk_bytes_for_trackers(bytes: &[u8]) -> Vec<TrackerHit> {
    let cursor = Cursor::new(bytes);
    let mut zip = match zip::ZipArchive::new(cursor) {
        Ok(z) => z,
        Err(_) => return scan_raw_bytes_for_trackers(bytes),
    };

    let mut found = Vec::new();
    let mut seen = std::collections::HashSet::new();
    let mut dex_count = 0usize;

    for i in 0..zip.len() {
        if dex_count >= MAX_DEX_ENTRIES {
            break;
        }
        let mut entry = match zip.by_index(i) {
            Ok(e) => e,
            Err(_) => continue,
        };
        let name = entry.name().to_ascii_lowercase();
        if !name.starts_with("classes") || !name.ends_with(".dex") {
            continue;
        }
        dex_count += 1;

        let mut buf = Vec::new();
        if entry.by_ref().take(MAX_DEX_BYTES).read_to_end(&mut buf).is_err() {
            continue;
        }
        for sig in TRACKER_SIGS {
            if seen.contains(sig.name) {
                continue;
            }
            if contains_bytes(&buf, sig.marker.as_bytes()) {
                seen.insert(sig.name);
                found.push(TrackerHit {
                    name: sig.name.to_string(),
                    category: sig.category.to_string(),
                    signature: sig.marker.to_string(),
                });
            }
        }
    }

    found.sort_by(|a, b| a.category.cmp(&b.category).then(a.name.cmp(&b.name)));
    found
}

pub fn scan_apk_path_for_trackers(path: &str) -> Vec<TrackerHit> {
    match std::fs::read(path) {
        Ok(bytes) => scan_apk_bytes_for_trackers(&bytes),
        Err(_) => Vec::new(),
    }
}

fn scan_raw_bytes_for_trackers(bytes: &[u8]) -> Vec<TrackerHit> {
    let mut found = Vec::new();
    for sig in TRACKER_SIGS {
        if contains_bytes(bytes, sig.marker.as_bytes()) {
            found.push(TrackerHit {
                name: sig.name.to_string(),
                category: sig.category.to_string(),
                signature: sig.marker.to_string(),
            });
        }
    }
    found
}

fn contains_bytes(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || needle.len() > haystack.len() {
        return false;
    }
    haystack.windows(needle.len()).any(|w| w == needle)
}
