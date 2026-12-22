use std::io::{Cursor, Read};

use zip::ZipArchive;

use crate::heuristics;
use crate::signatures;
use crate::types::{DetectionSignal, ThreatCategory};

const MAX_ENTRIES_SCANNED: usize = 64;
const MAX_TOTAL_UNCOMPRESSED: u64 = 16 * 1024 * 1024; // 16 MB per archive safety cap
const MAX_ENTRY_BYTES: u64 = 4 * 1024 * 1024; // 4 MB per single entry
const MAX_COMPRESSION_RATIO: f64 = 25.0; // Zip-bomb defense

pub fn is_zip_or_apk(target: &str, bytes: &[u8]) -> bool {
    let lower = target.to_ascii_lowercase();
    lower.ends_with(".apk")
        || lower.ends_with(".zip")
        || lower.ends_with(".jar")
        || (bytes.len() >= 4 && bytes.starts_with(b"PK\x03\x04"))
}

/// Bounded deep entry scanner for APKs and ZIP archives.
/// Inspects high-value entries (`classes*.dex`, `lib/*.so`, `assets/*`, scripts, executables)
/// while enforcing strict zip-bomb caps so malformed archives can never OOM or hang.
pub fn scan_archive_bytes(target: &str, bytes: &[u8]) -> Vec<DetectionSignal> {
    let mut signals = Vec::new();
    let cursor = Cursor::new(bytes);
    let mut archive = match ZipArchive::new(cursor) {
        Ok(a) => a,
        Err(_) => return signals,
    };

    let mut total_uncompressed: u64 = 0;
    let mut scanned_entries: usize = 0;

    for i in 0..archive.len() {
        if scanned_entries >= MAX_ENTRIES_SCANNED || total_uncompressed >= MAX_TOTAL_UNCOMPRESSED {
            break;
        }
        let mut entry = match archive.by_index(i) {
            Ok(e) => e,
            Err(_) => continue,
        };
        if entry.is_dir() {
            continue;
        }

        let name = entry.name().to_string();
        let lower = name.to_ascii_lowercase();
        let compressed = entry.compressed_size().max(1);
        let declared_size = entry.size();

        // Zip-bomb heuristic check before reading bytes.
        let ratio = declared_size as f64 / compressed as f64;
        if declared_size > 512 * 1024 && ratio > MAX_COMPRESSION_RATIO {
            signals.push(DetectionSignal {
                engine: "archive.bomb".into(),
                rule_id: "LF-ARC-0001".into(),
                category: ThreatCategory::ArchiveAnomaly,
                weight: 52.0,
                evidence: format!(
                    "Archive entry '{name}' has extreme compression ratio ({ratio:.0}:1) — possible zip bomb."
                ),
                mitre_id: Some("T1499".into()),
            });
            break;
        }

        // Focus deep inspection on executable, script, DEX, asset, and disguised entries.
        let interesting = lower.ends_with(".dex")
            || lower.ends_with(".so")
            || lower.ends_with(".sh")
            || lower.ends_with(".js")
            || lower.ends_with(".ps1")
            || lower.ends_with(".apk")
            || lower.ends_with(".elf")
            || lower.ends_with(".exe")
            || lower.ends_with(".com")
            || lower.starts_with("assets/")
            || lower.contains("eicar");

        if !interesting {
            continue;
        }

        let read_cap = MAX_ENTRY_BYTES.min(MAX_TOTAL_UNCOMPRESSED - total_uncompressed);
        let mut buf = Vec::new();
        if entry.by_ref().take(read_cap).read_to_end(&mut buf).is_err() {
            continue;
        }
        total_uncompressed += buf.len() as u64;
        scanned_entries += 1;

        let entry_sha = signatures::sha256_hex(&buf);
        if let Some(mut hit) = signatures::check_hash(&entry_sha) {
            hit.evidence = format!("[inside {target} -> {name}] {}", hit.evidence);
            signals.push(hit);
        }

        for mut s in signatures::scan_byte_patterns(&buf) {
            s.evidence = format!("[inside {name}] {}", s.evidence);
            if !signals.iter().any(|existing| existing.rule_id == s.rule_id) {
                signals.push(s);
            }
        }

        for mut h in heuristics::analyze_file_heuristics(&name, &buf) {
            h.evidence = format!("[inside {name}] {}", h.evidence);
            if !signals.iter().any(|existing| existing.rule_id == h.rule_id) {
                signals.push(h);
            }
        }
    }

    signals
}
