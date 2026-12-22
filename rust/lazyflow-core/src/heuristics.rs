use crate::types::{DetectionSignal, ThreatCategory};

pub fn shannon_entropy(bytes: &[u8]) -> f32 {
    if bytes.is_empty() {
        return 0.0;
    }
    let sample = &bytes[..bytes.len().min(256 * 1024)];
    let mut counts = [0u32; 256];
    for &b in sample {
        counts[b as usize] += 1;
    }
    let len = sample.len() as f32;
    let mut entropy = 0.0f32;
    for &c in &counts {
        if c > 0 {
            let p = (c as f32) / len;
            entropy -= p * p.log2();
        }
    }
    entropy
}

pub fn detect_magic(bytes: &[u8]) -> Option<&'static str> {
    if bytes.len() >= 4 {
        if bytes.starts_with(b"\x7fELF") {
            return Some("elf");
        }
        if bytes.starts_with(b"MZ") {
            return Some("pe");
        }
        if bytes.starts_with(b"dex\n") {
            return Some("dex");
        }
        if bytes.starts_with(b"PK\x03\x04") {
            return Some("zip");
        }
        if bytes.starts_with(b"%PDF-") {
            return Some("pdf");
        }
    }
    None
}

pub fn analyze_file_heuristics(path: &str, bytes: &[u8]) -> Vec<DetectionSignal> {
    let mut signals = Vec::new();
    let lower_path = path.to_ascii_lowercase();

    // 1. Double-extension disguise (e.g. "invoice.pdf.apk", "photo.jpg.exe").
    let doc_exts = [".pdf", ".jpg", ".jpeg", ".png", ".doc", ".docx", ".txt", ".mp4"];
    let exec_exts = [".apk", ".exe", ".sh", ".bat", ".cmd", ".scr", ".dex", ".elf", ".so"];
    for exec_ext in exec_exts {
        if lower_path.ends_with(exec_ext) {
            let stem = &lower_path[..lower_path.len() - exec_ext.len()];
            if doc_exts.iter().any(|d| stem.ends_with(d)) {
                signals.push(DetectionSignal {
                    engine: "heur.filename".into(),
                    rule_id: "LF-HEU-0001".into(),
                    category: ThreatCategory::DisguisedFile,
                    weight: 42.0,
                    evidence: format!("Double extension masquerading executable ({exec_ext}) as document/media."),
                    mitre_id: Some("T1036.007".into()),
                });
                break;
            }
        }
    }

    // 2. Executable magic bytes disguised as inert document/image extension.
    if let Some(magic) = detect_magic(bytes) {
        let claims_inert = doc_exts.iter().any(|d| lower_path.ends_with(d))
            && !d_is_pdf(magic, &lower_path);
        if claims_inert && (magic == "elf" || magic == "pe" || magic == "dex") {
            signals.push(DetectionSignal {
                engine: "heur.magic".into(),
                rule_id: "LF-HEU-0002".into(),
                category: ThreatCategory::DisguisedFile,
                weight: 55.0,
                evidence: format!("File header is executable ({magic}) despite non-executable extension."),
                mitre_id: Some("T1036".into()),
            });
        }
    }

    // 3. High entropy on executable-like files (packed/encrypted payload indicator).
    // Never flag legitimate compressed formats (.zip, .apk, .jpg, .png, .mp4, .pdf).
    if let Some(magic) = detect_magic(bytes) {
        if (magic == "elf" || magic == "pe" || magic == "dex") && bytes.len() >= 4096 {
            let ent = shannon_entropy(bytes);
            if ent >= 7.65 {
                signals.push(DetectionSignal {
                    engine: "heur.entropy".into(),
                    rule_id: "LF-HEU-0003".into(),
                    category: ThreatCategory::PackedBinary,
                    weight: 28.0,
                    evidence: format!("Very high binary entropy ({ent:.2}/8.0) suggests packing or encryption."),
                    mitre_id: Some("T1027.002".into()),
                });
            }
        }
    }

    signals
}

fn d_is_pdf(magic: &str, lower_path: &str) -> bool {
    magic == "pdf" && lower_path.ends_with(".pdf")
}
