use std::time::Instant;

use crate::miner::is_mining_pool_domain;
use crate::types::{fuse_verdict, DetectionSignal, ScanVerdict, ThreatCategory, TrustContext};

/// Known phishing/scam, credential-trap, and IP-logger / grabber domains.
pub const IP_LOGGER_DOMAINS: &[&str] = &[
    "grabify.link",
    "iplogger.org",
    "iplogger.com",
    "iplogger.ru",
    "2no.co",
    "yip.su",
    "blasze.com",
    "blasze.tk",
    "ps3cfw.com",
    "leancoding.co",
    "stopify.co",
    "bmwforum.co",
    "lovebird.guru",
    "trulove.guru",
    "dateing.club",
    "shrekis.life",
    "headshot.monster",
    "gaming-at-my.best",
    "progaming.monster",
    "yourmy.monster",
    "screenshare.host",
    "imageshare.best",
    "screenshot.best",
    "gamingfun.me",
    "catsnthing.com",
    "catsnthings.fun",
    "curiouscat.club",
    "joinmy.site",
    "fortnitechat.site",
    "fortnight.space",
    "freegiftcards.co",
    "ezstat.ru",
    "iplis.ru",
    "02ip.ru",
    "wl.gl",
    "ed.tc",
    "iplogger.co",
    "iplogger.net",
    "ipgrabber.ru",
    "ipgrab.org",
    "grabify.icu",
    "grabify.org",
    "maper.info",
    "tracking-link.ru",
];

pub const SCAM_DOMAINS: &[&str] = &[
    "testsafebrowsing.appspot.com",
    "secure-login-verify-update.example",
    "claim-free-crypto-airdrop.example",
    "wallet-connect-restore.xyz",
    "paypal-security-check.top",
    "binance-bonus-claim.click",
    "appleid-locked-verify.support",
    "discord-nitro-free.click",
    "steamcommunlty.com",
    "paypa1-verify.com",
    "metamask-restore.support",
    "coinbase-verify-id.xyz",
    "google-security-alert.top",
    "microsoft-login-check.click",
    "account-verify-now.xyz",
    "free-robux-claim.top",
    "telegram-verify-login.xyz",
    "whatsapp-web-verify.top",
];

const LURE_TOKENS: &[(&str, f32)] = &[
    ("verify-account", 24.0),
    ("login-verify", 26.0),
    ("wallet-sync", 32.0),
    ("seed-phrase", 45.0),
    ("recovery-phrase", 45.0),
    ("claim-airdrop", 32.0),
    ("free-crypto", 30.0),
    ("account-suspended", 28.0),
    ("urgent-update", 20.0),
    ("security-alert", 18.0),
    ("unlock-account", 25.0),
];

const RISKY_TLDS: &[&str] = &[".zip", ".mov", ".top", ".xyz", ".click", ".loan", ".gq", ".tk", ".cf"];

const BRAND_TARGETS: &[&str] = &[
    "paypal", "google", "apple", "microsoft", "amazon", "binance",
    "coinbase", "metamask", "netflix", "whatsapp", "telegram", "chase",
    "discord", "github", "instagram", "facebook", "robinhood", "ledger",
];

const URL_SHORTENERS: &[&str] = &[
    "bit.ly", "tinyurl.com", "t.co", "rb.gy", "cutt.ly", "is.gd", "shorturl.at",
];

fn normalize_leetspeak(s: &str) -> String {
    s.chars()
        .map(|c| match c {
            '0' => 'o',
            '1' => 'l',
            '3' => 'e',
            '4' => 'a',
            '5' => 's',
            '7' => 't',
            _ => c,
        })
        .collect()
}

fn levenshtein(a: &str, b: &str) -> usize {
    let ab: Vec<char> = a.chars().collect();
    let bb: Vec<char> = b.chars().collect();
    let mut prev: Vec<usize> = (0..=bb.len()).collect();
    let mut curr = vec![0usize; bb.len() + 1];
    for i in 1..=ab.len() {
        curr[0] = i;
        for j in 1..=bb.len() {
            let cost = if ab[i - 1] == bb[j - 1] { 0 } else { 1 };
            curr[j] = (prev[j] + 1).min(curr[j - 1] + 1).min(prev[j - 1] + cost);
        }
        std::mem::swap(&mut prev, &mut curr);
    }
    prev[bb.len()]
}

fn extract_host(raw_url: &str) -> String {
    let trimmed = raw_url.trim();
    let without_scheme = trimmed
        .split_once("://")
        .map(|(_, rest)| rest)
        .unwrap_or(trimmed);
    let authority = without_scheme
        .split('/')
        .next()
        .unwrap_or(without_scheme)
        .split('?')
        .next()
        .unwrap_or(without_scheme);
    // Strip userinfo if present (host comes after '@').
    let host_port = authority
        .rsplit_once('@')
        .map(|(_, h)| h)
        .unwrap_or(authority);
    host_port
        .split(':')
        .next()
        .unwrap_or(host_port)
        .to_ascii_lowercase()
}

pub fn check_domain_blocklist(domain: &str) -> Option<DetectionSignal> {
    let d = domain.trim().trim_end_matches('.').to_ascii_lowercase();
    if d.is_empty() {
        return None;
    }
    if let Some(feed_hit) = crate::feeds::check_threat_feeds(&d) {
        return Some(feed_hit);
    }
    if is_mining_pool_domain(&d) {
        return Some(DetectionSignal {
            engine: "dns.blocklist".into(),
            rule_id: "LF-MNR-POOL".into(),
            category: ThreatCategory::MiningPool,
            weight: 78.0,
            evidence: format!("Domain '{d}' matches a known cryptomining pool."),
            mitre_id: Some("T1496".into()),
        });
    }
    for logger in IP_LOGGER_DOMAINS {
        if d == *logger || d.ends_with(&format!(".{logger}")) {
            return Some(DetectionSignal {
                engine: "scam.iplogger".into(),
                rule_id: "LF-IPL-0001".into(),
                category: ThreatCategory::PhishingUrl,
                weight: 94.0,
                evidence: format!("Blocked known IP-logger / grabber domain '{d}' before your IP could be exposed."),
                mitre_id: Some("T1592".into()),
            });
        }
    }
    for bad in SCAM_DOMAINS {
        if d == *bad || d.ends_with(&format!(".{bad}")) {
            return Some(DetectionSignal {
                engine: "scam.blocklist".into(),
                rule_id: "LF-SCM-0001".into(),
                category: ThreatCategory::PhishingUrl,
                weight: 88.0,
                evidence: format!("Domain '{d}' is listed in local phishing/scam blocklist."),
                mitre_id: Some("T1566.002".into()),
            });
        }
    }
    None
}

pub fn analyze_url(raw_url: &str) -> ScanVerdict {
    let start = Instant::now();
    let lower = raw_url.trim().to_ascii_lowercase();
    let host = extract_host(raw_url);
    let mut signals = Vec::new();
    let mut exact = false;

    if lower.starts_with("data:text/html") || lower.starts_with("javascript:") {
        signals.push(DetectionSignal {
            engine: "scam.scheme".into(),
            rule_id: "LF-SCM-0013".into(),
            category: ThreatCategory::PhishingUrl,
            weight: 64.0,
            evidence: "Uses dangerous executable/inline scheme (data:text/html or javascript:).".into(),
            mitre_id: Some("T1566.002".into()),
        });
    }

    if let Some(hit) = check_domain_blocklist(&host) {
        exact = true;
        signals.push(hit);
    }

    // Keyword-level IP logger catch (catches custom/fresh grabify/iplogger subdomains & mirrors).
    if host.contains("iplogger") || host.contains("grabify") || host.contains("ipgrabber") || lower.contains("/iplogger") {
        if !signals.iter().any(|s| s.rule_id == "LF-IPL-0001") {
            exact = true;
            signals.push(DetectionSignal {
                engine: "scam.iplogger".into(),
                rule_id: "LF-IPL-0001".into(),
                category: ThreatCategory::PhishingUrl,
                weight: 92.0,
                evidence: format!("URL matches known IP-logger/grabber signature ('{host}')."),
                mitre_id: Some("T1592".into()),
            });
        }
    }

    // '@' authority obfuscation trick: https://paypal.com@evil.example
    if lower.contains('@') && lower.split('/').nth(2).map(|a| a.contains('@')).unwrap_or(false) {
        signals.push(DetectionSignal {
            engine: "scam.url".into(),
            rule_id: "LF-SCM-0002".into(),
            category: ThreatCategory::PhishingUrl,
            weight: 48.0,
            evidence: "URL uses '@' authority trick to disguise the real destination host.".into(),
            mitre_id: Some("T1566.002".into()),
        });
    }

    // Punycode / IDN homograph check.
    if host.contains("xn--") {
        signals.push(DetectionSignal {
            engine: "scam.idn".into(),
            rule_id: "LF-SCM-0003".into(),
            category: ThreatCategory::PhishingUrl,
            weight: 38.0,
            evidence: "Internationalized Punycode domain (xn--) — verify for homograph lookalike letters.".into(),
            mitre_id: Some("T1036".into()),
        });
    }

    // Mixed non-ASCII lookalike characters (Cyrillic/Greek mixed with Latin).
    let has_ascii_alpha = host.chars().any(|c| c.is_ascii_alphabetic());
    let has_non_ascii_alpha = host.chars().any(|c| !c.is_ascii() && c.is_alphabetic());
    if has_ascii_alpha && has_non_ascii_alpha {
        signals.push(DetectionSignal {
            engine: "scam.idn".into(),
            rule_id: "LF-SCM-0004".into(),
            category: ThreatCategory::PhishingUrl,
            weight: 56.0,
            evidence: "Domain mixes Latin and non-Latin characters (strong homograph phishing indicator).".into(),
            mitre_id: Some("T1036".into()),
        });
    }

    // Raw IP literal host.
    if !host.is_empty() && host.chars().all(|c| c.is_ascii_digit() || c == '.') {
        signals.push(DetectionSignal {
            engine: "scam.url".into(),
            rule_id: "LF-SCM-0005".into(),
            category: ThreatCategory::PhishingUrl,
            weight: 26.0,
            evidence: "URL connects directly to an IP address instead of a named domain.".into(),
            mitre_id: None,
        });
    }

    // Excessive subdomains (e.g., login.paypal.com.security-check.xyz).
    let dots = host.matches('.').count();
    if dots >= 4 {
        signals.push(DetectionSignal {
            engine: "scam.url".into(),
            rule_id: "LF-SCM-0006".into(),
            category: ThreatCategory::PhishingUrl,
            weight: 22.0,
            evidence: format!("Unusually deep subdomain nesting ({} labels).", dots + 1),
            mitre_id: None,
        });
    }

    // Brand name appearing in subdomain/path of a non-official host.
    for brand in BRAND_TARGETS {
        let is_official = host == format!("{brand}.com")
            || host.ends_with(&format!(".{brand}.com"))
            || host == format!("{brand}.org")
            || host.ends_with(&format!(".{brand}.org"))
            || host == format!("{brand}.io")
            || host.ends_with(&format!(".{brand}.io"));
        if !is_official && (host.contains(brand) || lower.contains(&format!("/{brand}"))) {
            signals.push(DetectionSignal {
                engine: "scam.brand".into(),
                rule_id: "LF-SCM-0007".into(),
                category: ThreatCategory::PhishingUrl,
                weight: 28.0,
                evidence: format!("References brand '{brand}' on non-official host '{host}'."),
                mitre_id: Some("T1566.002".into()),
            });
            break;
        }
    }

    // Advanced typosquatting / leetspeak detector on registrable domain label (e.g. paypa1.com, g00gle.com).
    let labels: Vec<&str> = host.split('.').collect();
    if labels.len() >= 2 {
        let sld = labels[labels.len() - 2];
        let norm_sld = normalize_leetspeak(sld);
        for brand in BRAND_TARGETS {
            if sld.len() >= 4 && sld != *brand {
                let dist = levenshtein(&norm_sld, brand);
                let exact_leet = norm_sld == *brand;
                if exact_leet || (dist == 1 && brand.len() >= 5) {
                    signals.push(DetectionSignal {
                        engine: "scam.typosquat".into(),
                        rule_id: "LF-SCM-0010".into(),
                        category: ThreatCategory::PhishingUrl,
                        weight: if exact_leet { 52.0 } else { 38.0 },
                        evidence: format!("Domain label '{sld}' closely impersonates '{brand}' (typosquatting/lookalike)."),
                        mitre_id: Some("T1566.002".into()),
                    });
                    break;
                }
            }
        }
    }

    // URL shortener hides final destination (supporting warning only).
    if URL_SHORTENERS.iter().any(|s| host == *s) {
        signals.push(DetectionSignal {
            engine: "scam.shortener".into(),
            rule_id: "LF-SCM-0011".into(),
            category: ThreatCategory::PhishingUrl,
            weight: 14.0,
            evidence: format!("Shortened link ({host}) hides its real destination domain."),
            mitre_id: None,
        });
    }

    // Suspicious obfuscated query payload (long percent-encoded or base64-like redirect param).
    if lower.contains("redirect=http") || lower.contains("url=aHR0c") || lower.contains("next=http") {
        signals.push(DetectionSignal {
            engine: "scam.redirect".into(),
            rule_id: "LF-SCM-0012".into(),
            category: ThreatCategory::PhishingUrl,
            weight: 22.0,
            evidence: "URL carries an embedded redirect target (open-redirect phishing pattern).".into(),
            mitre_id: Some("T1566.002".into()),
        });
    }

    // Risky TLD supporting signal (never sole verdict).
    if RISKY_TLDS.iter().any(|tld| host.ends_with(tld)) {
        signals.push(DetectionSignal {
            engine: "scam.tld".into(),
            rule_id: "LF-SCM-0008".into(),
            category: ThreatCategory::PhishingUrl,
            weight: 16.0,
            evidence: "Uses a TLD frequently abused for disposable phishing sites.".into(),
            mitre_id: None,
        });
    }

    // Phishing lure keywords.
    for (tok, w) in LURE_TOKENS {
        if lower.contains(tok) {
            signals.push(DetectionSignal {
                engine: "scam.lexical".into(),
                rule_id: "LF-SCM-0009".into(),
                category: ThreatCategory::PhishingUrl,
                weight: *w,
                evidence: format!("Contains phishing lure token '{tok}'."),
                mitre_id: None,
            });
        }
    }

    // Suspicious credential-harvesting query parameters.
    let harvest_params = ["seed=", "mnemonic=", "recovery_phrase=", "private_key=", "cvv=", "otp="];
    if harvest_params.iter().any(|p| lower.contains(p)) {
        signals.push(DetectionSignal {
            engine: "scam.query".into(),
            rule_id: "LF-SCM-0014".into(),
            category: ThreatCategory::PhishingUrl,
            weight: 44.0,
            evidence: "URL query string references sensitive secrets/credentials (seed, key, CVV, or OTP).".into(),
            mitre_id: Some("T1552".into()),
        });
    }

    // DGA / randomly generated long domain label entropy check.
    if let Some(first_label) = host.split('.').next() {
        if first_label.len() >= 14 {
            let ent = crate::heuristics::shannon_entropy(first_label.as_bytes());
            if ent >= 3.55 {
                signals.push(DetectionSignal {
                    engine: "scam.dga".into(),
                    rule_id: "LF-SCM-0015".into(),
                    category: ThreatCategory::PhishingUrl,
                    weight: 26.0,
                    evidence: format!("High hostname randomness ({ent:.2}) resembles a generated phishing/C2 domain."),
                    mitre_id: Some("T1568.002".into()),
                });
            }
        }
    }

    fuse_verdict(
        raw_url.trim().to_string(),
        None,
        signals,
        TrustContext::default(),
        exact,
        start.elapsed().as_micros() as u64,
    )
}

pub fn analyze_scam_text(text: &str) -> ScanVerdict {
    let start = Instant::now();
    let lower = text.to_ascii_lowercase();
    let mut signals = Vec::new();

    let patterns: &[(&str, &str, f32, &str)] = &[
        ("seed phrase", "LF-TXT-0001", 55.0, "Asks for a crypto wallet seed phrase (high-confidence scam)."),
        ("recovery phrase", "LF-TXT-0002", 55.0, "Asks for a wallet recovery phrase."),
        ("send me your otp", "LF-TXT-0003", 50.0, "Requests a one-time passcode (OTP)."),
        ("share the code", "LF-TXT-0004", 32.0, "Requests sharing a verification code."),
        ("account suspended", "LF-TXT-0005", 28.0, "Uses account-suspension urgency lure."),
        ("account will be locked", "LF-TXT-0006", 30.0, "Uses account-lock fear/urgency tactic."),
        ("double your bitcoin", "LF-TXT-0007", 65.0, "Classic crypto-doubler advance-fee scam."),
        ("double your crypto", "LF-TXT-0008", 65.0, "Classic crypto-doubler scam."),
        ("guaranteed profit", "LF-TXT-0009", 28.0, "Promises guaranteed financial returns."),
        ("gift card", "LF-TXT-0010", 24.0, "Mentions gift card payment (common scam rail)."),
        ("package could not be delivered", "LF-TXT-0011", 26.0, "Common fake parcel-delivery smishing lure."),
        ("act immediately", "LF-TXT-0012", 18.0, "High-pressure urgency language."),
    ];

    for (needle, rule_id, weight, desc) in patterns {
        if lower.contains(needle) {
            signals.push(DetectionSignal {
                engine: "scam.text".into(),
                rule_id: (*rule_id).into(),
                category: ThreatCategory::ScamMessage,
                weight: *weight,
                evidence: (*desc).into(),
                mitre_id: Some("T1566".into()),
            });
        }
    }

    // Embedded URL quick scan inside message text.
    for word in text.split_whitespace() {
        let cleaned = word.trim_matches(|c: char| matches!(c, '(' | ')' | ',' | '.' | ';' | '\'' | '"'));
        if cleaned.starts_with("http://") || cleaned.starts_with("https://") {
            let v = analyze_url(cleaned);
            if v.score >= 34.0 {
                signals.push(DetectionSignal {
                    engine: "scam.embedded_url".into(),
                    rule_id: "LF-TXT-0020".into(),
                    category: ThreatCategory::PhishingUrl,
                    weight: (v.score * 0.6).min(45.0),
                    evidence: format!("Contains suspicious link: {cleaned} (score {:.0}).", v.score),
                    mitre_id: Some("T1566.002".into()),
                });
            }
        }
    }

    fuse_verdict(
        "message_text".into(),
        None,
        signals,
        TrustContext::default(),
        false,
        start.elapsed().as_micros() as u64,
    )
}
