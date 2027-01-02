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
    #[serde(default)]
    protected_brands: Vec<String>,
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
    for raw_link in links {
        let link = trim_trailing_link_punctuation(raw_link);
        if link.is_empty() {
            continue;
        }
        let raw_host = extract_raw_authority_host(link);
        if !raw_host.is_empty() && has_mixed_script(raw_host) {
            add("identity");
        }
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
        let brand_impersonation = is_brand_impersonation(host);
        if !url.username().is_empty()
            || url.password().is_some()
            || host.split('.').any(|s| s.starts_with("xn--"))
            || host.parse::<std::net::IpAddr>().is_ok()
            || host.starts_with('[')
            || has_mixed_script(host)
        {
            add("identity");
        }
        if brand_impersonation {
            add("brand_impersonation");
        }
        if PATTERNS["suspicious_tld"].is_match(host) {
            add("suspicious_tld");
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

fn extract_registrable_label(host: &str) -> &str {
    let trimmed = host
        .trim_end_matches('.')
        .strip_prefix("www.")
        .unwrap_or(host.trim_end_matches('.'));
    let parts: Vec<&str> = trimmed.split('.').filter(|p| !p.is_empty()).collect();
    if parts.len() >= 3 {
        let sld = parts[parts.len() - 2];
        let tld = parts[parts.len() - 1];
        if tld.len() == 2 && matches!(sld, "com" | "net" | "org" | "gov" | "edu" | "co") {
            return parts[parts.len() - 3];
        }
    }
    if parts.len() >= 2 {
        parts[parts.len() - 2]
    } else {
        parts.first().copied().unwrap_or("")
    }
}

fn levenshtein_distance(a: &str, b: &str) -> usize {
    if a == b {
        return 0;
    }
    let a_chars: Vec<char> = a.chars().collect();
    let b_chars: Vec<char> = b.chars().collect();
    if a_chars.is_empty() {
        return b_chars.len();
    }
    if b_chars.is_empty() {
        return a_chars.len();
    }
    let mut prev: Vec<usize> = (0..=b_chars.len()).collect();
    for (i, &ac) in a_chars.iter().enumerate() {
        let mut diag = prev[0];
        prev[0] = i + 1;
        for (j, &bc) in b_chars.iter().enumerate() {
            let temp = prev[j + 1];
            let cost = usize::from(ac != bc);
            prev[j + 1] = (prev[j + 1] + 1).min(prev[j] + 1).min(diag + cost);
            diag = temp;
        }
    }
    prev[b_chars.len()]
}

fn normalize_host(host: &str) -> String {
    let lower = host.trim().to_ascii_lowercase();
    let trimmed = lower.trim_end_matches('.');
    trimmed.strip_prefix("www.").unwrap_or(trimmed).to_string()
}

fn brand_matches_label(label: &str, brand_label: &str) -> bool {
    if brand_label.is_empty() {
        return false;
    }
    if label == brand_label {
        return true;
    }
    let brand_len = brand_label.chars().count();
    if brand_len >= 4 && label.contains(brand_label) {
        return true;
    }
    if brand_len >= 5 {
        let max_dist = if brand_len >= 7 { 2 } else { 1 };
        let dist = levenshtein_distance(label, brand_label);
        if dist > 0 && dist <= max_dist {
            return true;
        }
    }
    false
}

fn is_brand_impersonation(host: &str) -> bool {
    let base_host = normalize_host(host);
    if base_host.is_empty() || RULES.protected_brands.is_empty() {
        return false;
    }
    if RULES.protected_brands.iter().any(|brand| {
        let official = normalize_host(brand);
        !official.is_empty()
            && (base_host == official || base_host.ends_with(&format!(".{official}")))
    }) {
        return false;
    }
    let all_labels: Vec<&str> = base_host
        .split('.')
        .filter(|label| !label.is_empty())
        .collect();
    let labels = if all_labels.len() >= 2 {
        &all_labels[..all_labels.len() - 1]
    } else {
        &all_labels[..]
    };
    for brand in &RULES.protected_brands {
        let official = normalize_host(brand);
        let brand_label = extract_registrable_label(&official);
        if labels
            .iter()
            .any(|label| brand_matches_label(label, brand_label))
        {
            return true;
        }
    }
    false
}

fn trim_trailing_link_punctuation(raw: &str) -> &str {
    raw.trim_end_matches(|c: char| matches!(c, '.' | ',' | ';' | '!' | '?' | '؟' | ')' | '}'))
}

fn extract_raw_authority_host(link: &str) -> &str {
    let without_scheme = if link.len() >= 8 && link[..8].eq_ignore_ascii_case("https://") {
        &link[8..]
    } else if link.len() >= 7 && link[..7].eq_ignore_ascii_case("http://") {
        &link[7..]
    } else {
        link
    };
    let authority = without_scheme.split(['/', '?', '#']).next().unwrap_or("");
    let host_port = authority
        .rsplit_once('@')
        .map_or(authority, |(_, after)| after);
    if host_port.is_empty() || host_port.starts_with('[') {
        return "";
    }
    host_port
        .split_once(':')
        .map_or(host_port, |(host, _)| host)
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
