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

    // 4. Native ELF (.so) binary inspection for high-risk runtime primitives.
    if detect_magic(bytes) == Some("elf") && bytes.len() >= 1024 {
        let cap = bytes.len().min(512 * 1024);
        let slice = &bytes[..cap];
        let has_proc_mem = contains_ascii(slice, b"/proc/self/mem");
        let has_tracer_pid = contains_ascii(slice, b"TracerPid");
        let has_ptrace = contains_ascii(slice, b"ptrace");
        let has_memfd = contains_ascii(slice, b"memfd_create");

        if has_proc_mem && has_ptrace {
            signals.push(DetectionSignal {
                engine: "heur.elf".into(),
                rule_id: "LF-ELF-0001".into(),
                category: ThreatCategory::MalwareSignature,
                weight: 42.0,
                evidence: "Native ELF combines ptrace and /proc/self/mem (runtime code patching / injection).".into(),
                mitre_id: Some("T1055".into()),
            });
        } else if has_tracer_pid && has_ptrace {
            signals.push(DetectionSignal {
                engine: "heur.elf".into(),
                rule_id: "LF-ELF-0002".into(),
                category: ThreatCategory::PackedBinary,
                weight: 18.0,
                evidence: "Native ELF checks TracerPid with ptrace (anti-debug / protector indicator).".into(),
                mitre_id: Some("T1622".into()),
            });
        }
        if has_memfd && (has_proc_mem || has_ptrace) {
            signals.push(DetectionSignal {
                engine: "heur.elf".into(),
                rule_id: "LF-ELF-0003".into(),
                category: ThreatCategory::MalwareSignature,
                weight: 38.0,
                evidence: "Native ELF uses memfd_create alongside process tampering indicators.".into(),
                mitre_id: Some("T1620".into()),
            });
        }
    }

    signals
}

fn contains_ascii(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || haystack.len() < needle.len() {
        return false;
    }
    haystack.windows(needle.len()).any(|w| w == needle)
}

fn d_is_pdf(magic: &str, lower_path: &str) -> bool {
    magic == "pdf" && lower_path.ends_with(".pdf")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flags_elf_ptrace_proc_mem_combo() {
        let mut fake_elf = b"\x7fELF\x02\x01\x01\x00".to_vec();
        fake_elf.extend_from_slice(&vec![0u8; 1024]);
        fake_elf.extend_from_slice(b"ptrace");
        fake_elf.extend_from_slice(b"/proc/self/mem");
        let sigs = analyze_file_heuristics("libevil.so", &fake_elf);
        assert!(sigs.iter().any(|s| s.rule_id == "LF-ELF-0001"));
    }

    #[test]
    fn does_not_flag_plain_elf_without_combo() {
        let mut plain_elf = b"\x7fELF\x02\x01\x01\x00".to_vec();
        plain_elf.extend_from_slice(&vec![0u8; 1024]);
        let sigs = analyze_file_heuristics("libclean.so", &plain_elf);
        assert!(!sigs.iter().any(|s| s.rule_id.starts_with("LF-ELF-")));
    }
}
