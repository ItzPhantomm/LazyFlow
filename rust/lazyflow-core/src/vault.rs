use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::aead::{Aead, KeyInit};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use hmac::{Hmac, Mac};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha1::{Digest, Sha1};
use std::collections::HashMap;
use zeroize::Zeroize;

type HmacSha1 = Hmac<Sha1>;

const MAGIC: &[u8; 4] = b"LFV1";
const VERSION: u8 = 1;
const ARGON_MEM_KIB: u32 = 32 * 1024; // 32 MiB — strong yet snappy on Android 13 phones
const ARGON_ITERS: u32 = 3;
const ARGON_PARALLELISM: u32 = 1;

const PASSPHRASE_WORDS: &[&str] = &[
    "amber", "anchor", "atlas", "badge", "basin", "beacon", "birch", "blade",
    "breeze", "bridge", "brook", "canyon", "cedar", "cipher", "cloud", "clover",
    "cobalt", "comet", "compass", "coral", "crest", "crystal", "delta", "drift",
    "echo", "ember", "falcon", "fjord", "flame", "flint", "forest", "forge",
    "frost", "garden", "glacier", "granite", "grove", "harbor", "haven", "horizon",
    "indigo", "island", "ivory", "jasper", "kernel", "lantern", "larch", "ledger",
    "lumen", "maple", "meadow", "meteor", "mirror", "moss", "nebula", "nova",
    "oasis", "obsidian", "ocean", "onyx", "orbit", "osprey", "oxide", "paddle",
    "pebble", "phoenix", "pine", "planet", "prism", "pulse", "quartz", "raven",
    "reef", "ridge", "ripple", "river", "robin", "saddle", "sage", "sierra",
    "signal", "silver", "slate", "solar", "spark", "spruce", "star", "stone",
    "storm", "stream", "summit", "surge", "swift", "timber", "torch", "trail",
    "valley", "vector", "velvet", "vertex", "willow", "winter", "zephyr", "zenith",
];

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaultEntry {
    pub id: String,
    pub title: String,
    pub url: String,
    #[serde(default)]
    pub package_name: String,
    pub username: String,
    pub password: String,
    #[serde(default)]
    pub totp_secret: String,
    #[serde(default)]
    pub notes: String,
    #[serde(default)]
    pub entry_type: String, // "password" | "passkey" | "note"
    #[serde(default)]
    pub passkey_rp_id: String,
    #[serde(default)]
    pub passkey_cred_id: String,
    #[serde(default)]
    pub favorite: bool,
    #[serde(default)]
    pub created_at: u64,
    #[serde(default)]
    pub updated_at: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct VaultData {
    #[serde(default)]
    pub entries: Vec<VaultEntry>,
}

#[derive(Debug, Clone, Serialize)]
pub struct CheckupFinding {
    pub entry_id: String,
    pub title: String,
    pub issue: String,    // "weak" | "reused" | "no_2fa"
    pub severity: String, // "high" | "medium" | "low"
    pub detail: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct VaultCheckupReport {
    pub total_entries: usize,
    pub score: u32,
    pub weak_count: usize,
    pub reused_count: usize,
    pub missing_2fa_count: usize,
    pub passkey_count: usize,
    pub findings: Vec<CheckupFinding>,
}

#[derive(Debug, Clone, Serialize)]
pub struct TotpCode {
    pub code: String,
    pub remaining_secs: u64,
    pub period: u64,
}

fn derive_key(passphrase: &str, salt: &[u8], mem_kib: u32, iters: u32, par: u32) -> Result<[u8; 32], String> {
    let params = Params::new(mem_kib, iters, par, Some(32))
        .map_err(|e| format!("Invalid Argon2 params: {e}"))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut key = [0u8; 32];
    argon2
        .hash_password_into(passphrase.as_bytes(), salt, &mut key)
        .map_err(|e| format!("Key derivation failed: {e}"))?;
    Ok(key)
}

/// Encrypts a JSON `VaultData` payload into our versioned `LFV1` binary envelope
/// using Argon2id + XChaCha20-Poly1305 AEAD. Zeroizes derived key material immediately.
pub fn seal_vault(vault_json: &str, passphrase: &str) -> Result<Vec<u8>, String> {
    if passphrase.len() < 4 {
        return Err("Master passphrase must be at least 4 characters.".into());
    }
    let mut salt = [0u8; 16];
    let mut nonce_bytes = [0u8; 24];
    rand::thread_rng().fill_bytes(&mut salt);
    rand::thread_rng().fill_bytes(&mut nonce_bytes);

    let mut key = derive_key(passphrase, &salt, ARGON_MEM_KIB, ARGON_ITERS, ARGON_PARALLELISM)?;
    let cipher = XChaCha20Poly1305::new((&key).into());
    key.zeroize();

    let nonce = XNonce::from_slice(&nonce_bytes);
    let ciphertext = cipher
        .encrypt(nonce, vault_json.as_bytes())
        .map_err(|_| "Encryption failed".to_string())?;

    let mut out = Vec::with_capacity(4 + 1 + 16 + 12 + 24 + ciphertext.len());
    out.extend_from_slice(MAGIC);
    out.push(VERSION);
    out.extend_from_slice(&salt);
    out.extend_from_slice(&ARGON_MEM_KIB.to_le_bytes());
    out.extend_from_slice(&ARGON_ITERS.to_le_bytes());
    out.extend_from_slice(&ARGON_PARALLELISM.to_le_bytes());
    out.extend_from_slice(&nonce_bytes);
    out.extend_from_slice(&ciphertext);
    Ok(out)
}

/// Decrypts an `LFV1` envelope and returns the authenticated plaintext JSON.
/// Fails cleanly on wrong passphrase or any single-bit ciphertext tampering.
pub fn unlock_vault(envelope: &[u8], passphrase: &str) -> Result<String, String> {
    const HEADER_LEN: usize = 4 + 1 + 16 + 12 + 24;
    if envelope.len() < HEADER_LEN + 16 {
        return Err("Vault file is corrupted or too short.".into());
    }
    if &envelope[0..4] != MAGIC {
        return Err("Invalid vault format header.".into());
    }
    let ver = envelope[4];
    if ver != VERSION {
        return Err(format!("Unsupported vault version: {ver}"));
    }
    let salt = &envelope[5..21];
    let mem_kib = u32::from_le_bytes(envelope[21..25].try_into().unwrap());
    let iters = u32::from_le_bytes(envelope[25..29].try_into().unwrap());
    let par = u32::from_le_bytes(envelope[29..33].try_into().unwrap());
    let nonce_bytes = &envelope[33..57];
    let ciphertext = &envelope[57..];

    if mem_kib == 0 || mem_kib > 262_144 || iters == 0 || iters > 20 || par == 0 || par > 8 {
        return Err("Vault KDF parameters out of safe bounds.".into());
    }

    let mut key = derive_key(passphrase, salt, mem_kib, iters, par)?;
    let cipher = XChaCha20Poly1305::new((&key).into());
    key.zeroize();

    let plaintext = cipher
        .decrypt(XNonce::from_slice(nonce_bytes), ciphertext)
        .map_err(|_| "Incorrect master passphrase or tampered vault.".to_string())?;

    String::from_utf8(plaintext).map_err(|_| "Vault payload is not valid UTF-8.".into())
}

pub fn generate_password(
    length: usize,
    use_upper: bool,
    use_lower: bool,
    use_digits: bool,
    use_symbols: bool,
) -> String {
    let mut charset = String::new();
    let mut required = Vec::new();
    let upper = "ABCDEFGHJKLMNPQRSTUVWXYZ";
    let lower = "abcdefghijkmnopqrstuvwxyz";
    let digits = "23456789";
    let symbols = "!@#$%^&*()-_=+[]{}?";

    if use_upper { charset.push_str(upper); required.push(upper); }
    if use_lower { charset.push_str(lower); required.push(lower); }
    if use_digits { charset.push_str(digits); required.push(digits); }
    if use_symbols { charset.push_str(symbols); required.push(symbols); }
    if charset.is_empty() {
        charset.push_str(lower);
        charset.push_str(digits);
    }

    let target_len = length.clamp(8, 64);
    let chars: Vec<char> = charset.chars().collect();
    let mut rng = rand::thread_rng();
    let mut out: Vec<char> = Vec::with_capacity(target_len);

    // Guarantee at least one character from each enabled class.
    for pool in required {
        if out.len() < target_len {
            let p: Vec<char> = pool.chars().collect();
            let idx = (rng.next_u32() as usize) % p.len();
            out.push(p[idx]);
        }
    }
    while out.len() < target_len {
        let idx = (rng.next_u32() as usize) % chars.len();
        out.push(chars[idx]);
    }
    // Fisher-Yates shuffle
    for i in (1..out.len()).rev() {
        let j = (rng.next_u32() as usize) % (i + 1);
        out.swap(i, j);
    }
    out.into_iter().collect()
}

pub fn generate_passphrase(words: usize, separator: &str) -> String {
    let count = words.clamp(3, 10);
    let sep = if separator.is_empty() { "-" } else { separator };
    let mut rng = rand::thread_rng();
    let picked: Vec<&str> = (0..count)
        .map(|_| PASSPHRASE_WORDS[(rng.next_u32() as usize) % PASSPHRASE_WORDS.len()])
        .collect();
    picked.join(sep)
}

/// Computes RFC 6238 TOTP (6 digits, 30s step, HMAC-SHA1).
pub fn compute_totp(secret_b32: &str, unix_secs: u64) -> Result<TotpCode, String> {
    let clean: String = secret_b32
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '-')
        .map(|c| c.to_ascii_uppercase())
        .collect();
    let key = base32::decode(base32::Alphabet::Rfc4648 { padding: false }, &clean)
        .ok_or_else(|| "Invalid Base32 TOTP secret.".to_string())?;
    let period = 30u64;
    let counter = unix_secs / period;
    let remaining = period - (unix_secs % period);

    let mut mac = <HmacSha1 as Mac>::new_from_slice(&key)
        .map_err(|_| "HMAC initialization failed".to_string())?;
    mac.update(&counter.to_be_bytes());
    let digest = mac.finalize().into_bytes();
    let offset = (digest[19] & 0x0f) as usize;
    let bin = ((digest[offset] as u32 & 0x7f) << 24)
        | ((digest[offset + 1] as u32 & 0xff) << 16)
        | ((digest[offset + 2] as u32 & 0xff) << 8)
        | (digest[offset + 3] as u32 & 0xff);
    let code = format!("{:06}", bin % 1_000_000);
    Ok(TotpCode {
        code,
        remaining_secs: remaining,
        period,
    })
}

pub fn password_strength_score(pw: &str) -> u32 {
    if pw.is_empty() {
        return 0;
    }
    let len = pw.chars().count();
    let mut classes = 0u32;
    if pw.chars().any(|c| c.is_ascii_lowercase()) { classes += 1; }
    if pw.chars().any(|c| c.is_ascii_uppercase()) { classes += 1; }
    if pw.chars().any(|c| c.is_ascii_digit()) { classes += 1; }
    if pw.chars().any(|c| !c.is_ascii_alphanumeric()) { classes += 1; }

    let mut score = (len.min(20) * 4) as u32 + classes * 7;
    let lower = pw.to_ascii_lowercase();
    let weak_patterns = ["password", "123456", "qwerty", "admin", "letmein", "welcome", "111111"];
    if weak_patterns.iter().any(|p| lower.contains(p)) {
        score = score.saturating_sub(45);
    }
    score.min(100)
}

pub fn audit_vault(vault_json: &str) -> Result<VaultCheckupReport, String> {
    let data: VaultData = serde_json::from_str(vault_json).map_err(|e| e.to_string())?;
    let mut findings = Vec::new();
    let mut weak_count = 0usize;
    let mut reused_count = 0usize;
    let mut missing_2fa_count = 0usize;
    let mut passkey_count = 0usize;

    let mut pw_counts: HashMap<&str, usize> = HashMap::new();
    for e in &data.entries {
        if e.entry_type == "passkey" {
            passkey_count += 1;
            continue;
        }
        if !e.password.is_empty() {
            *pw_counts.entry(e.password.as_str()).or_insert(0) += 1;
        }
    }

    for e in &data.entries {
        if e.entry_type == "passkey" {
            continue;
        }
        if e.entry_type == "note" {
            continue;
        }
        let strength = password_strength_score(&e.password);
        if strength < 55 {
            weak_count += 1;
            findings.push(CheckupFinding {
                entry_id: e.id.clone(),
                title: e.title.clone(),
                issue: "weak".into(),
                severity: if strength < 30 { "high".into() } else { "medium".into() },
                detail: format!("Password strength score is {strength}/100. Consider generating a 16+ char password."),
            });
        }
        if !e.password.is_empty() && pw_counts.get(e.password.as_str()).copied().unwrap_or(0) > 1 {
            reused_count += 1;
            findings.push(CheckupFinding {
                entry_id: e.id.clone(),
                title: e.title.clone(),
                issue: "reused".into(),
                severity: "high".into(),
                detail: "This password is reused across multiple saved logins.".into(),
            });
        }
        if e.totp_secret.trim().is_empty() {
            missing_2fa_count += 1;
        }
    }

    let total = data.entries.len();
    let penalty = (weak_count * 14 + reused_count * 18) as u32;
    let score = if total == 0 { 100 } else { 100u32.saturating_sub(penalty).max(5) };

    Ok(VaultCheckupReport {
        total_entries: total,
        score,
        weak_count,
        reused_count,
        missing_2fa_count,
        passkey_count,
        findings,
    })
}

/// Returns uppercase SHA-1 hex split into (5-char k-anonymity prefix, 35-char local suffix)
/// so only the prefix ever leaves the device for Have I Been Pwned checks.
pub fn hibp_sha1_split(password: &str) -> (String, String) {
    let mut hasher = Sha1::new();
    hasher.update(password.as_bytes());
    let full = hex::encode_upper(hasher.finalize());
    (full[..5].to_string(), full[5..].to_string())
}
