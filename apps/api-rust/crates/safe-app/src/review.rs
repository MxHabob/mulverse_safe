use chrono::Utc;
use regex::Regex;
use safe_domain::entities::security::{
    ReviewAction, ReviewVerdict, ScamAnalysisResult, ThreatSeverity,
};
use serde::Deserialize;
use std::{collections::BTreeMap, sync::LazyLock};
use unicode_normalization::UnicodeNormalization;
use url::Url;
use uuid::Uuid;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Rules {
    version: String,
    high_risk: u8,
    weights: BTreeMap<String, u8>,
    patterns: BTreeMap<String, String>,
}

static RULES: LazyLock<Rules> = LazyLock::new(|| {
    serde_json::from_str(include_str!("review-rules.json")).expect("invalid review rules")
});
static PATTERNS: LazyLock<BTreeMap<&str, Regex>> = LazyLock::new(|| {
    RULES
        .patterns
        .iter()
        .map(|(id, pattern)| {
            (
                id.as_str(),
                Regex::new(&format!("(?i){pattern}")).expect("invalid review pattern"),
            )
        })
        .collect()
});

/// Pure text analysis. Never fetch a destination or include submitted content in the result.
pub fn analyze(channel: &str, content: &str) -> Option<ScamAnalysisResult> {
    if !matches!(channel, "message" | "sms" | "notification" | "qr" | "link")
        || content.trim().is_empty()
        || content.encode_utf16().count() > 8192
    {
        return None;
    }
    let text = content.trim().nfkc().collect::<String>();
    let clean = text
        .replace(
            [
                '\u{200b}', '\u{200c}', '\u{200d}', '\u{200e}', '\u{200f}', '\u{feff}',
            ],
            "",
        )
        .replace(
            |c: char| matches!(c,'\u{202a}'..='\u{202e}'|'\u{2066}'..='\u{2069}'),
            "",
        );
    let normalized = clean
        .to_lowercase()
        .replace(
            |c: char| matches!(c, '\u{064b}'..='\u{065f}' | '\u{0640}'),
            "",
        )
        .replace(['أ', 'إ', 'آ'], "ا");
    let mut indicators = Vec::new();
    let mut add = |id: &str| {
        if !indicators.iter().any(|value| value == id) {
            indicators.push(id.to_owned());
        }
    };
    if clean != text {
        add("hidden");
    }
    if PATTERNS["secret"].is_match(&PATTERNS["negated"].replace_all(&normalized, "")) {
        add("secret");
    }
    for id in ["pressure", "payment"] {
        if PATTERNS[id].is_match(&normalized) {
            add(id);
        }
    }
    if PATTERNS["action"].is_match(&clean) {
        add("action");
    }
    let mut links: Vec<&str> = PATTERNS["links"]
        .find_iter(&clean)
        .map(|m| m.as_str())
        .collect();
    if links.is_empty() && PATTERNS["bare"].is_match(&clean) {
        links.push(&clean);
    }
    if channel == "link" && (links.len() != 1 || links[0] != clean) {
        return None;
    }
    for link in links {
        let raw = if link.to_ascii_lowercase().starts_with("http://")
            || link.to_ascii_lowercase().starts_with("https://")
        {
            link.to_string()
        } else {
            format!("https://{link}")
        };
        let Ok(url) = Url::parse(&raw) else {
            add("opaque");
            continue;
        };
        let Some(domain) = url.host_str() else {
            add("opaque");
            continue;
        };
        let host = domain.trim_end_matches('.');
        if !url.username().is_empty()
            || url.password().is_some()
            || host.split('.').any(|s| s.starts_with("xn--"))
            || host.parse::<std::net::IpAddr>().is_ok()
            || host.starts_with('[')
            || has_mixed_script(host)
        {
            add("identity");
        }
        if PATTERNS["redirect"].is_match(host) {
            add("redirect");
        }
        if url.scheme() == "http" {
            add("insecure");
        }
    }
    let risk_score = indicators
        .iter()
        .fold(0u8, |sum, id| sum.saturating_add(RULES.weights[id]))
        .min(100);
    let (verdict, severity, action) = if risk_score >= RULES.high_risk {
        (
            ReviewVerdict::HighRisk,
            ThreatSeverity::High,
            ReviewAction::DoNotProceed,
        )
    } else if risk_score > 0 {
        (
            ReviewVerdict::Suspicious,
            ThreatSeverity::Medium,
            ReviewAction::VerifyIndependently,
        )
    } else {
        (
            ReviewVerdict::Inconclusive,
            ThreatSeverity::Low,
            ReviewAction::VerifyIndependently,
        )
    };
    Some(ScamAnalysisResult {
        id: Uuid::new_v4(),
        channel: channel.into(),
        risk_score,
        verdict,
        severity,
        action,
        indicators,
        rule_version: RULES.version.clone(),
        analyzed_at: Utc::now(),
        limitations: vec!["heuristics_only".into(), "no_live_reputation".into()],
    })
}

fn has_mixed_script(host: &str) -> bool {
    let has_latin = host.chars().any(|c| c.is_ascii_alphabetic());
    let has_confusable_script = host
        .chars()
        .any(|c| matches!(c, '\u{0370}'..='\u{04ff}' | '\u{0600}'..='\u{06ff}'));
    if has_latin && has_confusable_script {
        return true;
    }
    let has_standard_arabic = host.chars().any(|c| matches!(c, '\u{0621}'..='\u{064a}'));
    let has_persian_confusable = host.chars().any(|c| {
        matches!(
            c,
            '\u{067e}'
                | '\u{0686}'
                | '\u{0698}'
                | '\u{06a9}'
                | '\u{06af}'
                | '\u{06cc}'
                | '\u{06c1}'
                | '\u{06d2}'
        )
    });
    has_standard_arabic && has_persian_confusable
}
