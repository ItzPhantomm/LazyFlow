<p align="center">
  <img src="./branding/hero-banner.svg" width="900" alt="LazyFlow — Free open-source Android antivirus, anti-phishing, anti-scam, DNS shield, ad blocker, and anti-cryptojacking app powered by Rust" />
</p>

<p align="center">
  <a href="https://github.com/ItzPhantomm/LazyFlow/releases/latest"><img src="https://img.shields.io/github/v/release/ItzPhantomm/LazyFlow?style=flat-square&color=2563EB&label=release" alt="Latest release" /></a>
  <a href="./LICENSE"><img src="https://img.shields.io/badge/license-Apache--2.0-06B6D4?style=flat-square" alt="Apache-2.0 license" /></a>
  <img src="https://img.shields.io/badge/Android-8.0%2B-3DDC84?style=flat-square&logo=android&logoColor=white" alt="Android 8.0 or newer" />
  <img src="https://img.shields.io/badge/core-Rust-orange?style=flat-square&logo=rust" alt="Rust core" />
  <img src="https://img.shields.io/badge/telemetry-zero-10B981?style=flat-square" alt="Zero telemetry" />
</p>

<p align="center">
  <a href="https://github.com/ItzPhantomm/LazyFlow/releases/latest"><strong>Download APK (v2.7.1)</strong></a> ·
  <a href="./ARCHITECTURE.md">Architecture</a> ·
  <a href="./SECURITY.md">Security</a> ·
  <a href="./llms.txt">llms.txt</a>
</p>

---

**LazyFlow** is a free, open-source, privacy-first **Android antivirus, anti-phishing, anti-scam, anti-cryptojacking, and local DNS ad/tracker blocker** powered by a fast offline **Rust** core (`lazyflow-core`). Built under the **Complexity Ecosystem** — no accounts, no subscriptions, no cloud uploads, no HTTPS interception, and zero telemetry.

Unlike noisy antivirus apps filled with ads, subscriptions, or scareware popups, LazyFlow runs **non-destructively** on your device: it never deletes, disables, or harms legitimate apps, and clearly discloses real Android OS boundaries instead of claiming "100% detection."

---

## Screenshots

<p align="center">
  <img src="./branding/screenshots/overview.jpg" width="200" alt="LazyFlow overview screen" />
  &nbsp;&nbsp;
  <img src="./branding/screenshots/home.jpg" width="200" alt="LazyFlow Home screen with live protection posture and threat log" />
  &nbsp;&nbsp;
  <img src="./branding/screenshots/scan.jpg" width="200" alt="LazyFlow Security Scan with app audit, APK/file scan, and all-files deep storage scan" />
  &nbsp;&nbsp;
  <img src="./branding/screenshots/settings.jpg" width="200" alt="LazyFlow Settings with Material You themes, permissions checklist, DNS rotator, and ad/sponsor blocker" />
</p>

---

## Key Features

- **Offline Rust Antivirus Engine (`lazyflow-core`):**
  - Exact SHA-256 hash matching (EICAR verified) + fast byte/script/malware signature scanning (reverse shells, `memfd_create`, `LD_PRELOAD`, obfuscated PowerShell/JS loaders, RandomX/CryptoNight miners).
  - **Deep APK / ZIP Archive Entry Scanner** (`zip 0.6` pure Rust): inspects `classes*.dex`, `lib/*.so`, `assets/*`, and scripts inside `.apk`/`.zip`/`.jar` files with built-in **zip-bomb protection** (max 64 entries, 25:1 ratio cap, 16 MB uncompressed cap).
  - Double-extension disguise detection, executable-magic vs. extension mismatch, and Shannon entropy checks.
- **Anti-Phishing, Anti-Scam & IP-Logger Guard:**
  - Multi-layer URL analyzer catching **known IP loggers / grabbers** (`grabify`, `iplogger`, `2no.co`, `yip.su`, etc.), **Levenshtein/leetspeak typosquatting** (`paypa1.com`, `g00gle.com`), **Punycode/IDN homographs**, open redirects, dangerous schemes (`data:text/html`, `javascript:`), credential-harvesting query parameters (`seed=`, `otp=`, `cvv=`), and high-entropy DGA hostnames.
  - **Pre-open Link Guard** (`ACTION_VIEW` for `http`/`https`) scans clicked links in Rust *before* any browser connects or exposes your IP.
  - **Accessibility Link & Screen Guard** (opt-in, strictly read-only) monitors supported browser URL bars and alerts/navigates back on phishing, IP loggers, NSFW matches, or fake ransom-lock screen text. Never reads password fields.
  - **Notification Message Guard** (opt-in) scans incoming notification text locally for OTP/seed-phrase/scam lures.
- **Fast Local DNS Shield (`VpnService`) + Ad/Sponsor Blocker:**
  - Concurrent **8-thread worker pool**, **in-memory TTL DNS cache**, and **650 ms fast failover** so browsing stays fast with zero head-of-line stalls.
  - Toggleable **Ad Blocker**, **Sponsor Blocker**, **Privacy Enhancer (Smart Restrict)** telemetry/cookie-sync tracker blocking, and **NSFW / Adult Content Blocker** (with Cloudflare Family `1.1.1.3` & AdGuard Family `94.140.14.15`).
  - **Smart DNS Rotator** across AdGuard DNS, Cloudflare Security, Quad9, Mullvad, plus optional **Custom DNS IPv4**, and an inbuilt **Ping Optimizer** that benchmarks live UDP DNS latency and picks the fastest resolver.
- **Live Updateable Open-Source Threat Feeds:**
  - One-tap **Update threat rules now** inside Settings downloads public **URLHaus** (phishing/malware), **AdAway** (ads), and **StevenBlack** (trackers) lists directly over HTTPS into private app storage and reloads Rust Core atomically. Built-in lists remain active as an instant offline fallback.
- **Xiaomi-Style Expandable Home Health Scan & All-Files Deep Scan:**
  - In-place animated **Home Scan Panel** checking installed apps, real battery health/temp/voltage, RAM usage, cleanable app temp cache, and DNS mining-pool logs.
  - Full **All-Files Storage Scan** (`MANAGE_EXTERNAL_STORAGE` opt-in) with detailed report even when clean.
- **Modern Material 3 Expressive UI:**
  - Smooth 60 FPS boot-up animation + one-time 4-slide onboarding setup.
  - Borderless 4-tab sliding pill navigation (`Home`, `Scan` with `Apps & Files` | `Scam & Links`, `Vault`, `Settings`).
- **Zero-Knowledge Password Vault (`vault.rs`):**
  - Encrypted locally with **Argon2id + XChaCha20-Poly1305**, biometric/pattern/PIN unlock (`Android 13+` compatible), grouped-by-app view with offline-cached opt-in favicons, elevated accounts popup (copy email, password, and TOTP 2FA), selective CSV import with search, `.lfvault` backup/restore, **Erase Data**, `FLAG_SECURE` screenshot blocking, and Chrome-style Autofill with dual-field **Strong password** sheet.
  - 4 themes: **Auto (Material You wallpaper)**, **Dark**, **Green**, and **Light** with high-contrast switches.
  - **Auto-clearing Required Permissions** checklist + **BootReceiver** auto-restart + **Quick Settings DNS Tile**.

---

## Honest Android OS Boundaries

No non-rooted Android antivirus app can honestly guarantee **100% malware detection**. Due to Android's OS sandboxing:

| Capability | Status on Non-Rooted Android |
| :--- | :--- |
| Pre-open link phishing & IP-logger check | **Supported** via Link Guard + DNS Shield |
| DNS-level ad, sponsor, tracker, mining-pool blocking | **Supported** via local `VpnService` (zero HTTPS MITM) |
| Read-only app permission & impersonation audit | **Supported** via `PackageManager` |
| User-selected & shared-storage file/APK/ZIP scanning | **Supported** (with optional All-Files access) |
| Reading other apps' private `/data/data/` directories | Blocked by Android OS sandbox |
| Removing kernel rootkits / arbitrary process killing | Blocked by Android OS sandbox |
| Per-app `/proc` CPU reading (Android 8+) | Restricted — LazyFlow uses thermal + DNS pool correlation instead of fake metrics |
| Overriding Chrome's built-in Secure DNS (DoH) | Controlled by Chrome — set Chrome *Use Secure DNS* to *Use current service provider* (or OFF) |

---

## Privacy & Non-Destructive Safety

- **Zero telemetry:** no accounts, no analytics SDKs, no crash uploaders, no ad networks.
- **No HTTPS interception:** Local DNS Shield filters UDP DNS (port 53) only and never installs root CA certificates.
- **Non-destructive:** LazyFlow never deletes, disables, kills, or modifies legitimate apps or files automatically. Remediation uses Android's native App Info/Uninstall dialogs or private non-executable vault copies.
- **Legitimate-app safe:** Verified system apps, trusted app stores (Play Store, F-Droid, Galaxy Store), and user-allowlisted packages/files receive trust dampening or full exclusion.

---

## Build from Source

```bash
# 1. Run Rust core unit tests (16 tests)
cd rust/lazyflow-core && cargo test

# 2. Cross-compile Rust JNI libraries (requires cargo-ndk & Android NDK)
cargo ndk -t arm64-v8a -t armeabi-v7a -t x86_64 \
  -o ../../android/app/src/main/jniLibs build --release

# 3. Build the Android release APK
cd ../../android && ./gradlew --no-daemon assembleRelease
```

---

## FAQ

**Is LazyFlow completely free and open source?**  
Yes. LazyFlow is licensed under [Apache-2.0](./LICENSE) with no paywalls, subscriptions, or hidden tracking.

**Does LazyFlow slow down my internet when DNS Shield is enabled?**  
No. It runs a concurrent 8-thread worker pool with an in-memory TTL cache, 650 ms failover, and an inbuilt **Ping Optimizer** that benchmarks resolvers and selects the lowest-latency upstream.

**Does LazyFlow collect or upload my browsing history, messages, or files?**  
No. All URL checks, notification checks, file/APK scans, and DNS filtering happen 100% locally inside the Rust core on your device.

---

## License & Ecosystem

Licensed under [Apache-2.0](./LICENSE).  
Built under the **Complexity Ecosystem** — *Built for everyone. Free forever. Open by design.*
