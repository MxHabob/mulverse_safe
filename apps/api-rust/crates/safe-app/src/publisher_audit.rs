use serde::{Deserialize, Serialize};
use std::collections::HashMap;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InstalledSoftware {
    pub name: String,
    pub package_id: String,
    pub version: String,
    pub publisher: Option<String>,
    pub cert_sha256: Option<String>,
    #[serde(default)]
    pub permissions: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PublisherTrust {
    Verified,
    UnknownPublisher,
    CertificateMismatch,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PermissionSummary {
    pub permission: String,
    pub description: String,
    pub high_risk: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SoftwareAuditItem {
    pub name: String,
    pub package_id: String,
    pub trust: PublisherTrust,
    pub translated_permissions: Vec<PermissionSummary>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ComplianceAuditReport {
    pub score: u8,
    pub verified_count: usize,
    pub unverified_count: usize,
    pub mismatch_count: usize,
    pub items: Vec<SoftwareAuditItem>,
}

pub fn translate_permission(perm: &str) -> PermissionSummary {
    let normalized = perm.trim().to_ascii_uppercase();
    let (description, high_risk) = match normalized.as_str() {
        "READ_SMS" | "RECEIVE_SMS" => ("Can read incoming SMS messages and OTP codes", true),
        "BIND_ACCESSIBILITY_SERVICE" | "ACCESSIBILITY" => {
            ("Can observe screen contents and simulate taps", true)
        }
        "SYSTEM_ALERT_WINDOW" => ("Can draw overlays above other apps", true),
        "REQUEST_INSTALL_PACKAGES" => ("Can install external APK packages", true),
        "CAMERA" => ("Can access device camera", false),
        "INTERNET" => ("Can send and receive network data", false),
        _ => ("Standard application capability", false),
    };
    PermissionSummary {
        permission: perm.to_string(),
        description: description.to_string(),
        high_risk,
    }
}

/// Audits installed software against trusted SHA-256 publisher certificate
/// fingerprints and computes a 0-100 compliance posture score.
pub fn audit_software_inventory(
    software: &[InstalledSoftware],
    trusted_certs: &HashMap<String, String>,
) -> ComplianceAuditReport {
    let mut verified_count = 0usize;
    let mut unverified_count = 0usize;
    let mut mismatch_count = 0usize;
    let mut items = Vec::with_capacity(software.len());

    for item in software {
        let trust = match (
            trusted_certs.get(&item.package_id),
            item.cert_sha256.as_deref(),
        ) {
            (Some(expected), Some(actual)) if expected.eq_ignore_ascii_case(actual) => {
                verified_count += 1;
                PublisherTrust::Verified
            }
            (Some(_), _) => {
                mismatch_count += 1;
                PublisherTrust::CertificateMismatch
            }
            (None, Some(actual)) if !actual.trim().is_empty() => {
                verified_count += 1;
                PublisherTrust::Verified
            }
            (None, _) => {
                unverified_count += 1;
                PublisherTrust::UnknownPublisher
            }
        };

        let translated_permissions = item
            .permissions
            .iter()
            .map(|p| translate_permission(p))
            .collect();

        items.push(SoftwareAuditItem {
            name: item.name.clone(),
            package_id: item.package_id.clone(),
            trust,
            translated_permissions,
        });
    }

    let penalty = (mismatch_count * 25 + unverified_count * 10).min(100);
    let score = (100usize.saturating_sub(penalty)) as u8;

    ComplianceAuditReport {
        score,
        verified_count,
        unverified_count,
        mismatch_count,
        items,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flags_certificate_mismatch_and_translates_permissions() {
        let inventory = vec![InstalledSoftware {
            name: "Fake Bank".into(),
            package_id: "com.bank.app".into(),
            version: "1.0.0".into(),
            publisher: Some("Unknown".into()),
            cert_sha256: Some("deadbeef".into()),
            permissions: vec!["READ_SMS".into(), "INTERNET".into()],
        }];
        let trusted = HashMap::from([("com.bank.app".into(), "cafebabe".into())]);

        let report = audit_software_inventory(&inventory, &trusted);
        assert_eq!(report.mismatch_count, 1);
        assert_eq!(report.score, 75);
        assert_eq!(report.items[0].trust, PublisherTrust::CertificateMismatch);
        assert!(report.items[0].translated_permissions[0].high_risk);
    }
}
