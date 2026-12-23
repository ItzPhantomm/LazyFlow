use crate::types::{fuse_verdict, AppAuditInput, DetectionSignal, ScanVerdict, ThreatCategory, TrustContext};
use std::time::Instant;

const TRUSTED_INSTALLERS: &[&str] = &[
    "com.android.vending",             // Google Play Store
    "com.google.android.packageinstaller",
    "com.sec.android.app.samsungapps", // Samsung Galaxy Store
    "org.fdroid.fdroid",               // F-Droid
    "com.amazon.venezia",              // Amazon Appstore
];

/// Legitimate accessibility tools, screen readers, and ecosystem apps excluded from accessibility abuse heuristics.
const ACCESSIBILITY_ALLOWLIST: &[&str] = &[
    "com.google.android.marvin.talkback",
    "com.google.android.apps.accessibility.voiceaccess",
    "com.android.switchaccess",
    "com.samsung.accessibility",
    "com.lazyflow.security",
    "com.fluentflow.app",
];

/// Legitimate communication / social / dialer namespaces excluded from spyware contact+SMS+mic synergies.
const MESSAGING_ALLOWLIST: &[&str] = &[
    "com.whatsapp",
    "org.telegram.",
    "org.thoughtcrime.securesms", // Signal
    "com.discord",
    "com.facebook.orca",
    "com.google.android.apps.messaging",
    "com.google.android.dialer",
    "com.samsung.android.messaging",
    "com.samsung.android.dialer",
    "com.viber.voip",
    "jp.naver.line.android",
];

/// Known stalkerware / commercial spy-app package tokens (never matches generic OS tools).
const STALKERWARE_TOKENS: &[&str] = &[
    "mspy",
    "flexispy",
    "cocospy",
    "spyic",
    "hoverwatch",
    "cerberus",
    "thetruthspy",
    "spyzie",
    "kidlogger",
    "spybubble",
    "xnspy",
    "ikeymonitor",
    "mobistealth",
    "spyhuman",
    "spyera",
    "stealthgenie",
    "phonespy",
    "callrecorder.spy",
];

/// Simple single-purpose utility label hints used for permission-anomaly checks.
const SIMPLE_UTILITY_LABELS: &[&str] = &[
    "flashlight",
    "torch",
    "calculator",
    "compass",
    "wallpaper",
    "wallpapers",
    "stopwatch",
    "timer",
    "unit converter",
    "ruler",
];

const BRAND_IMPERSONATION_TOKENS: &[(&str, &[&str])] = &[
    ("whatsapp", &["com.whatsapp"]),
    ("paypal", &["com.paypal."]),
    ("metamask", &["io.metamask"]),
    ("binance", &["com.binance."]),
    ("coinbase", &["com.coinbase."]),
    ("trustwallet", &["com.wallet.crypto.trustapp"]),
    ("telegram", &["org.telegram."]),
];

pub fn audit_android_app(input: &AppAuditInput) -> ScanVerdict {
    let start = Instant::now();
    let is_trusted_store = input
        .installer_package
        .as_deref()
        .map(|i| TRUSTED_INSTALLERS.iter().any(|t| *t == i))
        .unwrap_or(false);
    let is_system = input.is_system_app || input.is_updated_system_app;

    let trust = TrustContext {
        is_system_app: is_system,
        is_trusted_store,
        is_allowlisted: input.allowlisted,
        note: if input.allowlisted {
            "User allowlisted".into()
        } else if is_system {
            "System application (dampened heuristics)".into()
        } else if is_trusted_store {
            "Installed from a trusted store".into()
        } else {
            "Sideloaded / unknown installer source".into()
        },
    };

    if input.allowlisted {
        return fuse_verdict(
            input.package_name.clone(),
            None,
            Vec::new(),
            trust,
            false,
            start.elapsed().as_micros() as u64,
        );
    }

    let has = |p: &str| input.permissions.iter().any(|x| x == p);
    let mut signals = Vec::new();
    let pkg_lower = input.package_name.to_ascii_lowercase();
    let label_lower = input.app_label.to_ascii_lowercase();
    let label_compact = label_lower.replace(' ', "");

    let is_known_acc = ACCESSIBILITY_ALLOWLIST.iter().any(|p| pkg_lower.starts_with(p));
    let is_known_msg = MESSAGING_ALLOWLIST.iter().any(|p| pkg_lower.starts_with(p));

    let has_accessibility = has("android.permission.BIND_ACCESSIBILITY_SERVICE");
    let has_overlay = has("android.permission.SYSTEM_ALERT_WINDOW");
    let has_install = has("android.permission.REQUEST_INSTALL_PACKAGES");
    let has_sms_read = has("android.permission.READ_SMS") || has("android.permission.RECEIVE_SMS");
    let has_call_log = has("android.permission.READ_CALL_LOG");
    let has_contacts = has("android.permission.READ_CONTACTS");
    let has_mic = has("android.permission.RECORD_AUDIO");
    let has_camera = has("android.permission.CAMERA");
    let has_bg_loc = has("android.permission.ACCESS_BACKGROUND_LOCATION");
    let has_fine_loc = has("android.permission.ACCESS_FINE_LOCATION");
    let has_internet = has("android.permission.INTERNET");
    let has_notif_listener = has("android.permission.BIND_NOTIFICATION_LISTENER_SERVICE");
    let has_device_admin = has("android.permission.BIND_DEVICE_ADMIN");

    // 1. Accessibility Abuse Detection
    if has_accessibility && !is_known_acc && !is_system {
        if has_overlay && has_sms_read {
            signals.push(DetectionSignal {
                engine: "app.accessibility".into(),
                rule_id: "LF-ACC-0001".into(),
                category: ThreatCategory::AccessibilityAbuse,
                weight: 66.0,
                evidence: "Combines Accessibility + Screen Overlay + SMS access (banking trojan/OTP hijack pattern).".into(),
                mitre_id: Some("T1417".into()),
            });
        } else if has_install && !is_trusted_store {
            signals.push(DetectionSignal {
                engine: "app.accessibility".into(),
                rule_id: "LF-ACC-0002".into(),
                category: ThreatCategory::AccessibilityAbuse,
                weight: 48.0,
                evidence: "Sideloaded app combines Accessibility control with APK install permission.".into(),
                mitre_id: Some("T1476".into()),
            });
        } else if !input.has_launcher_icon && !is_trusted_store {
            signals.push(DetectionSignal {
                engine: "app.accessibility".into(),
                rule_id: "LF-ACC-0003".into(),
                category: ThreatCategory::AccessibilityAbuse,
                weight: 44.0,
                evidence: "Hidden sideloaded app holds Android Accessibility Service privilege.".into(),
                mitre_id: Some("T1417".into()),
            });
        }
    }

    // 2. Stalkerware Detection (known commercial spy-app tokens + hidden persistence combos)
    let matched_stalker = STALKERWARE_TOKENS.iter().find(|t| pkg_lower.contains(**t));
    if let Some(tok) = matched_stalker {
        if !is_system && !is_trusted_store {
            signals.push(DetectionSignal {
                engine: "app.stalkerware".into(),
                rule_id: "LF-STK-0001".into(),
                category: ThreatCategory::Stalkerware,
                weight: 76.0,
                evidence: format!("Package name matches known stalkerware/spyware signature token '{tok}'."),
                mitre_id: Some("T1430".into()),
            });
        }
    }

    if !is_system && !input.has_launcher_icon && has_bg_loc && (has_call_log || has_sms_read) {
        signals.push(DetectionSignal {
            engine: "app.stalkerware".into(),
            rule_id: "LF-STK-0002".into(),
            category: ThreatCategory::Stalkerware,
            weight: 72.0,
            evidence: "Hidden app (no launcher icon) tracks background location alongside call logs or SMS.".into(),
            mitre_id: Some("T1430".into()),
        });
    }

    // 3. Spyware Detection (broad silent harvesting synergies, excluding legit messengers/dialers)
    if !is_system && !is_known_msg && has_internet {
        let sensitive_count = [has_contacts, has_sms_read, has_call_log, has_mic, has_camera, has_fine_loc]
            .iter()
            .filter(|v| **v)
            .count();
        if has_sms_read && has_call_log && has_notif_listener && !input.has_launcher_icon {
            signals.push(DetectionSignal {
                engine: "app.spyware".into(),
                rule_id: "LF-SPY-0001".into(),
                category: ThreatCategory::Spyware,
                weight: 70.0,
                evidence: "Hidden app accesses SMS, call logs, and notification listener with internet access.".into(),
                mitre_id: Some("T1409".into()),
            });
        } else if !is_trusted_store && sensitive_count >= 4 && !input.has_launcher_icon {
            signals.push(DetectionSignal {
                engine: "app.spyware".into(),
                rule_id: "LF-SPY-0002".into(),
                category: ThreatCategory::Spyware,
                weight: 58.0,
                evidence: format!("Hidden sideloaded app requests {sensitive_count} sensitive spyware permissions (contacts/SMS/calls/mic/cam/location)."),
                mitre_id: Some("T1409".into()),
            });
        }
    }

    // 4. Notification Abuse Detection
    if has_notif_listener && !is_system && !is_known_acc {
        if has_sms_read && has_internet && !is_trusted_store {
            signals.push(DetectionSignal {
                engine: "app.notifications".into(),
                rule_id: "LF-NTF-0001".into(),
                category: ThreatCategory::NotificationAbuse,
                weight: 50.0,
                evidence: "Sideloaded app reads both notifications and SMS with internet access (OTP interception risk).".into(),
                mitre_id: Some("T1517".into()),
            });
        } else if !input.has_launcher_icon && has_internet && !is_trusted_store {
            signals.push(DetectionSignal {
                engine: "app.notifications".into(),
                rule_id: "LF-NTF-0002".into(),
                category: ThreatCategory::NotificationAbuse,
                weight: 38.0,
                evidence: "Hidden sideloaded app holds Notification Listener access with network permission.".into(),
                mitre_id: Some("T1517".into()),
            });
        }
    }

    // 5. Permission Anomaly Detection (category/label mismatch for simple single-purpose utilities)
    if !is_system {
        let is_simple_utility = SIMPLE_UTILITY_LABELS.iter().any(|u| label_lower.contains(u));
        if is_simple_utility {
            let mut anomalies = Vec::new();
            if has_sms_read { anomalies.push("SMS"); }
            if has_call_log { anomalies.push("Call Logs"); }
            if has_contacts { anomalies.push("Contacts"); }
            if has_mic { anomalies.push("Microphone"); }
            if has_bg_loc { anomalies.push("Background Location"); }
            if !anomalies.is_empty() {
                signals.push(DetectionSignal {
                    engine: "app.anomaly".into(),
                    rule_id: "LF-ANM-0001".into(),
                    category: ThreatCategory::PermissionAnomaly,
                    weight: (24.0 + (anomalies.len() as f32 - 1.0) * 14.0).min(64.0),
                    evidence: format!(
                        "Simple utility app '{}' requests unusual sensitive permission(s): {}.",
                        input.app_label,
                        anomalies.join(", ")
                    ),
                    mitre_id: Some("T1412".into()),
                });
            }
        }
    }

    // 6. Hidden sideloaded device admin.
    if has_device_admin && !input.has_launcher_icon && !is_system && !is_trusted_store {
        signals.push(DetectionSignal {
            engine: "app.audit".into(),
            rule_id: "LF-APP-0004".into(),
            category: ThreatCategory::HighRiskApp,
            weight: 40.0,
            evidence: "Hidden sideloaded app holds Device Admin privilege.".into(),
            mitre_id: Some("T1626".into()),
        });
    }

    // 7. Debuggable sideloaded app advisory (low weight — could be developer's own app).
    if input.is_debuggable && !is_system && !is_trusted_store {
        signals.push(DetectionSignal {
            engine: "app.audit".into(),
            rule_id: "LF-APP-0005".into(),
            category: ThreatCategory::HighRiskApp,
            weight: 14.0,
            evidence: "Sideloaded app is built with android:debuggable=true (normal for dev builds).".into(),
            mitre_id: None,
        });
    }

    // 8. Brand impersonation check on app label vs official package prefix.
    for (brand, official_prefixes) in BRAND_IMPERSONATION_TOKENS {
        if label_compact.contains(brand)
            && !official_prefixes.iter().any(|p| pkg_lower.starts_with(p))
            && !is_system
        {
            signals.push(DetectionSignal {
                engine: "app.impersonation".into(),
                rule_id: "LF-APP-0010".into(),
                category: ThreatCategory::Impersonation,
                weight: 45.0,
                evidence: format!(
                    "App name references '{brand}' but package '{}' does not match official namespace.",
                    input.package_name
                ),
                mitre_id: Some("T1444".into()),
            });
            break;
        }
    }

    fuse_verdict(
        input.package_name.clone(),
        None,
        signals,
        trust,
        false,
        start.elapsed().as_micros() as u64,
    )
}
