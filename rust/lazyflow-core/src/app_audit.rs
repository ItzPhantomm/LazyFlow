use crate::types::{fuse_verdict, AppAuditInput, DetectionSignal, ScanVerdict, ThreatCategory, TrustContext};
use std::time::Instant;

const TRUSTED_INSTALLERS: &[&str] = &[
    "com.android.vending",           // Google Play Store
    "com.google.android.packageinstaller",
    "com.sec.android.app.samsungapps", // Samsung Galaxy Store
    "org.fdroid.fdroid",             // F-Droid
    "com.amazon.venezia",            // Amazon Appstore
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

    let has_accessibility = has("android.permission.BIND_ACCESSIBILITY_SERVICE");
    let has_overlay = has("android.permission.SYSTEM_ALERT_WINDOW");
    let has_install = has("android.permission.REQUEST_INSTALL_PACKAGES");
    let has_sms_read = has("android.permission.READ_SMS") || has("android.permission.RECEIVE_SMS");
    let has_call_log = has("android.permission.READ_CALL_LOG");
    let has_notif_listener = has("android.permission.BIND_NOTIFICATION_LISTENER_SERVICE");
    let has_device_admin = has("android.permission.BIND_DEVICE_ADMIN");

    // Banking-trojan / dropper synergy: only fire on multi-permission *combinations*,
    // never on single legitimate permissions (like overlay for chat bubbles or accessibility for tools).
    if has_accessibility && has_overlay && has_sms_read {
        signals.push(DetectionSignal {
            engine: "app.audit".into(),
            rule_id: "LF-APP-0001".into(),
            category: ThreatCategory::HighRiskApp,
            weight: 60.0,
            evidence: "Combines Accessibility + Screen Overlay + SMS access (common banking trojan/OTP interceptor pattern).".into(),
            mitre_id: Some("T1417".into()),
        });
    } else if has_accessibility && has_install && !is_trusted_store && !is_system {
        signals.push(DetectionSignal {
            engine: "app.audit".into(),
            rule_id: "LF-APP-0002".into(),
            category: ThreatCategory::HighRiskApp,
            weight: 42.0,
            evidence: "Sideloaded app requests both Accessibility control and ability to install other APKs.".into(),
            mitre_id: Some("T1476".into()),
        });
    }

    // Stalkerware / spyware synergy.
    if has_sms_read && has_call_log && has_notif_listener && !input.has_launcher_icon && !is_system {
        signals.push(DetectionSignal {
            engine: "app.audit".into(),
            rule_id: "LF-APP-0003".into(),
            category: ThreatCategory::HighRiskApp,
            weight: 68.0,
            evidence: "Hidden app (no launcher icon) accesses SMS, call logs, and notification listener.".into(),
            mitre_id: Some("T1409".into()),
        });
    }

    // Hidden sideloaded device admin.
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

    // Debuggable sideloaded app advisory (low weight — could be developer's own app).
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

    // Brand impersonation check on app label vs official package prefix.
    let label_lower = input.app_label.to_ascii_lowercase().replace(' ', "");
    let pkg_lower = input.package_name.to_ascii_lowercase();
    for (brand, official_prefixes) in BRAND_IMPERSONATION_TOKENS {
        if label_lower.contains(brand)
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
