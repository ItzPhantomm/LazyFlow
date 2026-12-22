# LazyFlow Architecture & Audit Guide

This document maps every LazyFlow subsystem directly to source files so users and reviewers can verify every security and privacy claim against real code.

## 1. Rust Core (`rust/lazyflow-core/src/`)

| Module | File | Responsibility |
| :--- | :--- | :--- |
| Verdict Fusion | `types.rs` | `ScanVerdict`, `DetectionSignal`, `TrustContext`, conservative dampening for system/trusted-store apps, allowlist override |
| Signatures | `signatures.rs` | SHA-256 exact hash check (EICAR verified), fast multi-pattern byte/script/miner scanner |
| Heuristics | `heuristics.rs` | Double-extension disguise detection, executable-magic vs extension mismatch, Shannon entropy check |
| App Auditor | `app_audit.rs` | Read-only Android permission synergy audit (stalkerware, banking-trojan combos, hidden device admin, brand impersonation) |
| Anti-Scam | `scam.rs` | Offline URL parser, Punycode/IDN homograph & mixed-script detector, `@` authority check, IP literal, risky TLDs, SMS/message scam scorer |
| Anti-Cryptojacking | `miner.rs` | Known mining pool matcher + thermal/CPU correlation that ignores normal active gaming/foreground apps |
| JNI Bridge | `lib.rs` | Android JNI exports for `com.lazyflow.security.core.NativeEngine` + 10/10 unit tests |

## 2. Android App (`android/app/src/main/java/com/lazyflow/security/`)

| Component | File | Responsibility |
| :--- | :--- | :--- |
| JNI Wrapper | `core/NativeEngine.kt` | Safe loader & JSON bridge to `liblazyflow_core.so` |
| Data Models | `core/Models.kt` | Kotlin models for verdicts, signals, quarantine, DNS blocks, events |
| Local Store | `data/SecurityStore.kt` | Private `SharedPreferences` persistence + non-executable isolated quarantine copies (`*.lfq`) |
| Scanner | `scanner/SecurityScanner.kt` | Strictly read-only `PackageManager` audit, SAF document URI scanner, real battery thermal telemetry |
| Local DNS Shield | `vpn/LocalDnsShieldService.kt` | On-device `VpnService` filtering UDP DNS (port 53) only; returns `NXDOMAIN` locally for phishing/mining pools; forwards clean queries to `1.1.1.1` with zero logging or HTTPS interception |
| UI & Theme | `ui/theme/Theme.kt`, `ui/components/Components.kt`, `MainActivity.kt` | Material 3 obsidian-neutral dark UI with Emerald `#10B981`, audited LazyFlow vector mark, 5 tabs (`Shield`, `Scan`, `Scam`, `Guard`, `Vault`) |

## 3. Non-Destructive Safety Guarantees

- Never deletes, disables, kills, or modifies legitimate apps or user files.
- Never intercepts TLS/HTTPS or installs root certificates.
- Never uploads files, URLs, installed app lists, or browsing history to any server.
- All app remediation uses Android's official App Info (`ACTION_APPLICATION_DETAILS_SETTINGS`) or Uninstall confirmation (`ACTION_DELETE`).
