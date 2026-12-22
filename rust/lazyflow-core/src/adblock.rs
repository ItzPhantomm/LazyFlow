use crate::types::{DetectionSignal, ThreatCategory};

/// Common mobile ad-network and tracker domains for optional local DNS blocking.
pub const AD_DOMAINS: &[&str] = &[
    "doubleclick.net",
    "googlesyndication.com",
    "googleadservices.com",
    "adservice.google.com",
    "pagead2.googlesyndication.com",
    "ads.pubmatic.com",
    "adnxs.com",
    "criteo.com",
    "criteo.net",
    "outbrain.com",
    "taboola.com",
    "applovin.com",
    "applvn.com",
    "unityads.unity3d.com",
    "ironsrc.com",
    "vungle.com",
    "mopub.com",
    "chartboost.com",
    "inmobi.com",
    "adsrvr.org",
    "rubiconproject.com",
    "openx.net",
    "adcolony.com",
    "smaato.net",
    "mintegral.net",
    "bytedance.com.ads",
    "analytics.tiktok.com",
    "ads-api.tiktok.com",
    "pixel.advertising.com",
];

/// Common sponsor-redirect, popunder, and affiliate-tracking domains.
pub const SPONSOR_DOMAINS: &[&str] = &[
    "sponsor.ajay.app",
    "sponsored.link",
    "popads.net",
    "popcash.net",
    "propellerads.com",
    "adsterra.com",
    "exoclick.com",
    "clickadu.com",
    "mgid.com",
    "revcontent.com",
    "zemanta.com",
    "smartadserver.com",
    "anrdoezrs.net",
    "jdoqocy.com",
    "dpbolvw.net",
    "kqzyfj.com",
    "tkqlhce.com",
    "go.redirectingat.com",
    "click.linksynergy.com",
];

/// Privacy/telemetry tracker domains blocked when Privacy Enhancer (Smart Restrict) is ON.
/// Carefully excludes essential Google/browser auth & core APIs so apps keep working normally.
pub const PRIVACY_TRACKER_DOMAINS: &[&str] = &[
    "app-measurement.com",
    "analytics.google.com",
    "mixpanel.com",
    "api.mixpanel.com",
    "amplitude.com",
    "api.amplitude.com",
    "appsflyer.com",
    "adjust.com",
    "branch.io",
    "bnc.lt",
    "segment.io",
    "segment.com",
    "scorecardresearch.com",
    "quantserve.com",
    "hotjar.com",
    "fullstory.com",
    "clarity.ms",
    "bugsnag.com",
    "flurry.com",
    "kochava.com",
    "singular.net",
    "telemetry.mozilla.org",
    "browser.events.data.microsoft.com",
    "metrics.icloud.com",
    "graph.facebook.com",
    "pixel.facebook.com",
    // Cookie-sync & consent-tracking networks (for Auto-Reject Cookie DNS mode)
    "consensu.org",
    "quantcast.mgr.consensu.org",
    "cookiebot.com",
    "onetrust.com",
    "cdn.cookielaw.org",
    "sync.srv.stackadapt.com",
    "ib.adnxs.com",
    "pixel.rubiconproject.com",
];

/// Optional NSFW / adult content domains blocked when NSFW Protection is ON.
pub const NSFW_DOMAINS: &[&str] = &[
    "pornhub.com",
    "xvideos.com",
    "xnxx.com",
    "xhamster.com",
    "redtube.com",
    "youporn.com",
    "tube8.com",
    "spankbang.com",
    "chaturbate.com",
    "onlyfans.com",
    "brazzers.com",
    "stripchat.com",
    "cam4.com",
    "bongacams.com",
    "livejasmin.com",
    "rule34.xxx",
    "nhentai.net",
    "e-hentai.org",
    "xvideos2.com",
    "pornhubpremium.com",
    "eporner.com",
    "hqporner.com",
    "tnaflix.com",
    "hentaihaven.xxx",
    "hanime.tv",
    "fansly.com",
];

pub const NSFW_KEYWORDS: &[&str] = &[
    "pornhub", "xvideos", "xnxx", "xhamster", "redtube", "youporn",
    "chaturbate", "onlyfans", "brazzers", "stripchat", "hentai",
    "rule34", "nsfw", "xxx", "porn", "nude", "sex video",
];

pub fn check_nsfw_domain(domain: &str) -> Option<DetectionSignal> {
    let d = domain.trim().trim_end_matches('.').to_ascii_lowercase();
    if d.is_empty() {
        return None;
    }
    if let Some(feed_hit) = crate::feeds::check_nsfw_feeds(&d) {
        return Some(feed_hit);
    }
    for nsfw in NSFW_DOMAINS {
        if d == *nsfw || d.ends_with(&format!(".{nsfw}")) {
            return Some(DetectionSignal {
                engine: "dns.nsfw".into(),
                rule_id: "LF-NSFW-0001".into(),
                category: ThreatCategory::AdwarePup,
                weight: 10.0,
                evidence: format!("Blocked adult/NSFW domain '{d}'."),
                mitre_id: None,
            });
        }
    }
    for kw in NSFW_KEYWORDS {
        if d.contains(kw) {
            return Some(DetectionSignal {
                engine: "guard.nsfw".into(),
                rule_id: "LF-NSFW-0001".into(),
                category: ThreatCategory::AdwarePup,
                weight: 10.0,
                evidence: format!("Blocked adult/NSFW query or domain matching '{kw}'."),
                mitre_id: None,
            });
        }
    }
    None
}

pub fn check_privacy_tracker_domain(domain: &str) -> Option<DetectionSignal> {
    let d = domain.trim().trim_end_matches('.').to_ascii_lowercase();
    if d.is_empty() {
        return None;
    }
    if let Some(feed_hit) = crate::feeds::check_tracker_feeds(&d) {
        return Some(feed_hit);
    }
    for trk in PRIVACY_TRACKER_DOMAINS {
        if d == *trk || d.ends_with(&format!(".{trk}")) {
            return Some(DetectionSignal {
                engine: "dns.privacy".into(),
                rule_id: "LF-TRK-0001".into(),
                category: ThreatCategory::AdwarePup,
                weight: 10.0,
                evidence: format!("Blocked telemetry/tracker domain '{d}' (Smart Restrict)."),
                mitre_id: None,
            });
        }
    }
    None
}

pub fn check_ad_or_sponsor_domain(domain: &str) -> Option<DetectionSignal> {
    let d = domain.trim().trim_end_matches('.').to_ascii_lowercase();
    if d.is_empty() {
        return None;
    }
    if let Some(feed_hit) = crate::feeds::check_ad_sponsor_feeds(&d) {
        return Some(feed_hit);
    }
    for ad in AD_DOMAINS {
        if d == *ad || d.ends_with(&format!(".{ad}")) {
            return Some(DetectionSignal {
                engine: "dns.adblock".into(),
                rule_id: "LF-AD-0001".into(),
                category: ThreatCategory::AdwarePup,
                weight: 10.0,
                evidence: format!("Blocked ad/tracker domain '{d}'."),
                mitre_id: None,
            });
        }
    }
    for sp in SPONSOR_DOMAINS {
        if d == *sp || d.ends_with(&format!(".{sp}")) {
            return Some(DetectionSignal {
                engine: "dns.sponsor".into(),
                rule_id: "LF-SPN-0001".into(),
                category: ThreatCategory::AdwarePup,
                weight: 10.0,
                evidence: format!("Blocked sponsor/popunder domain '{d}'."),
                mitre_id: None,
            });
        }
    }
    None
}
