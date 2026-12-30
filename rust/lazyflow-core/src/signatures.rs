use sha2::{Digest, Sha256};

use crate::types::{DetectionSignal, ThreatCategory};

/// Standard EICAR antivirus test string SHA-256 (harmless industry test file).
pub const EICAR_SHA256: &str = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f";

/// Known malicious test SHA-256 hashes (kept minimal and safe — never real malware payloads).
pub const KNOWN_BAD_HASHES: &[(&str, &str, ThreatCategory, f32)] = &[
    (
        EICAR_SHA256,
        "EICAR standard antivirus test file",
        ThreatCategory::TestFile,
        95.0,
    ),
];

/// Fast byte/string signatures for suspicious scripts, droppers, and in-file miners.
pub const BYTE_PATTERNS: &[(&str, &str, &str, ThreatCategory, f32, Option<&str>)] = &[
    (
        "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*",
        "LF-SIG-0001",
        "EICAR standard antivirus test signature",
        ThreatCategory::TestFile,
        95.0,
        None,
    ),
    (
        "stratum+tcp://",
        "LF-MNR-0001",
        "Stratum plaintext mining pool URI",
        ThreatCategory::Cryptominer,
        55.0,
        Some("T1496"),
    ),
    (
        "stratum+ssl://",
        "LF-MNR-0002",
        "Stratum TLS mining pool URI",
        ThreatCategory::Cryptominer,
        50.0,
        Some("T1496"),
    ),
    (
        "mining.subscribe",
        "LF-MNR-0003",
        "Stratum JSON-RPC mining.subscribe call",
        ThreatCategory::Cryptominer,
        50.0,
        Some("T1496"),
    ),
    (
        "mining.authorize",
        "LF-MNR-0004",
        "Stratum JSON-RPC mining.authorize call",
        ThreatCategory::Cryptominer,
        45.0,
        Some("T1496"),
    ),
    (
        "--donate-level",
        "LF-MNR-0005",
        "XMRig-style miner CLI flag (--donate-level)",
        ThreatCategory::Cryptominer,
        45.0,
        Some("T1496"),
    ),
    (
        "CoinHive.Anonymous",
        "LF-MNR-0006",
        "Browser cryptojacking library (CoinHive)",
        ThreatCategory::Cryptominer,
        65.0,
        Some("T1496"),
    ),
    (
        "base64 -d | sh",
        "LF-SCR-0001",
        "Obfuscated shell execution pipeline",
        ThreatCategory::SuspiciousScript,
        45.0,
        Some("T1059.004"),
    ),
    (
        "base64 -d | bash",
        "LF-SCR-0002",
        "Obfuscated bash execution pipeline",
        ThreatCategory::SuspiciousScript,
        45.0,
        Some("T1059.004"),
    ),
    (
        "| sh -s",
        "LF-SCR-0003",
        "Remote script pipe directly into shell",
        ThreatCategory::SuspiciousScript,
        35.0,
        Some("T1059.004"),
    ),
    (
        "powershell -enc",
        "LF-SCR-0004",
        "Encoded PowerShell execution flag",
        ThreatCategory::SuspiciousScript,
        45.0,
        Some("T1059.001"),
    ),
    (
        "powershell -encodedcommand",
        "LF-SCR-0005",
        "Encoded PowerShell execution flag",
        ThreatCategory::SuspiciousScript,
        45.0,
        Some("T1059.001"),
    ),
    (
        "eval(atob(",
        "LF-SCR-0006",
        "Obfuscated JavaScript eval(atob(...)) loader",
        ThreatCategory::SuspiciousScript,
        38.0,
        Some("T1027"),
    ),
    (
        "/dev/shm/.",
        "LF-MAL-0001",
        "Hidden payload path in shared memory (/dev/shm)",
        ThreatCategory::MalwareSignature,
        40.0,
        Some("T1036"),
    ),
    (
        "/dev/tcp/",
        "LF-MAL-0002",
        "Bash reverse-shell network redirection (/dev/tcp/)",
        ThreatCategory::MalwareSignature,
        62.0,
        Some("T1059.004"),
    ),
    (
        "memfd_create",
        "LF-MAL-0003",
        "Fileless in-memory execution API (memfd_create)",
        ThreatCategory::MalwareSignature,
        36.0,
        Some("T1620"),
    ),
    (
        "ld_preload=",
        "LF-MAL-0004",
        "Dynamic linker hijacking indicator (LD_PRELOAD)",
        ThreatCategory::MalwareSignature,
        42.0,
        Some("T1574.006"),
    ),
    (
        "curl ",
        "LF-SCR-0007",
        "Shell downloader reference — verify source if inside unknown script",
        ThreatCategory::SuspiciousScript,
        10.0,
        Some("T1105"),
    ),
    (
        "wget ",
        "LF-SCR-0008",
        "Shell downloader reference — verify source if inside unknown script",
        ThreatCategory::SuspiciousScript,
        10.0,
        Some("T1105"),
    ),
    (
        "nc -e /bin/",
        "LF-MAL-0005",
        "Netcat reverse shell execution flag",
        ThreatCategory::MalwareSignature,
        70.0,
        Some("T1059"),
    ),
    (
        "chmod +x /tmp/",
        "LF-SCR-0009",
        "Makes temporary file executable (common dropper pattern)",
        ThreatCategory::SuspiciousScript,
        36.0,
        Some("T1222"),
    ),
    (
        "eval(string.fromcharcode",
        "LF-SCR-0010",
        "Obfuscated JS char-code payload execution",
        ThreatCategory::SuspiciousScript,
        44.0,
        Some("T1027"),
    ),
    (
        "downloadstring(",
        "LF-SCR-0011",
        "PowerShell in-memory download cradle",
        ThreatCategory::SuspiciousScript,
        46.0,
        Some("T1059.001"),
    ),
    (
        "dexclassloader",
        "LF-AND-0001",
        "Dynamic Android DEX code loading indicator",
        ThreatCategory::SuspiciousScript,
        18.0,
        Some("T1407"),
    ),
    (
        "randomx",
        "LF-MNR-0007",
        "RandomX CPU mining algorithm reference",
        ThreatCategory::Cryptominer,
        30.0,
        Some("T1496"),
    ),
    (
        "cryptonight",
        "LF-MNR-0008",
        "CryptoNight mining algorithm reference",
        ThreatCategory::Cryptominer,
        34.0,
        Some("T1496"),
    ),
];

pub fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex::encode(hasher.finalize())
}

pub fn check_hash(sha256: &str) -> Option<DetectionSignal> {
    for (hash, desc, category, weight) in KNOWN_BAD_HASHES {
        if sha256.eq_ignore_ascii_case(hash) {
            return Some(DetectionSignal {
                engine: "sig.sha256".into(),
                rule_id: "LF-HASH-0001".into(),
                category: *category,
                weight: *weight,
                evidence: desc.to_string(),
                mitre_id: None,
            });
        }
    }
    None
}

fn contains_ascii_ci(haystack: &[u8], needle_lower: &[u8]) -> bool {
    let nlen = needle_lower.len();
    if nlen == 0 || haystack.len() < nlen {
        return false;
    }
    let first = needle_lower[0];
    let limit = haystack.len() - nlen;
    let mut i = 0;
    while i <= limit {
        if haystack[i].to_ascii_lowercase() == first {
            let mut matched = true;
            for j in 1..nlen {
                if haystack[i + j].to_ascii_lowercase() != needle_lower[j] {
                    matched = false;
                    break;
                }
            }
            if matched {
                return true;
            }
        }
        i += 1;
    }
    false
}

pub fn scan_byte_patterns(bytes: &[u8]) -> Vec<DetectionSignal> {
    if bytes.is_empty() {
        return Vec::new();
    }
    // Zero-allocation ASCII case-insensitive scan capped to 2 MB per call.
    let cap = bytes.len().min(2 * 1024 * 1024);
    let view = &bytes[..cap];

    let mut signals = Vec::new();
    for (needle, rule_id, desc, category, weight, mitre) in BYTE_PATTERNS {
        let needle_lower = needle.to_ascii_lowercase();
        if contains_ascii_ci(view, needle_lower.as_bytes()) {
            signals.push(DetectionSignal {
                engine: "sig.pattern".into(),
                rule_id: (*rule_id).into(),
                category: *category,
                weight: *weight,
                evidence: (*desc).into(),
                mitre_id: mitre.map(|m| m.into()),
            });
        }
    }
    signals
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn zero_alloc_ci_matches_mixed_case_miner() {
        let sample = b"connect to StRaTuM+TCP://pool.example.org:3333";
        let sigs = scan_byte_patterns(sample);
        assert!(sigs.iter().any(|s| s.rule_id == "LF-MNR-0001"));
    }
}
