//! Cloud service fingerprint definitions for subdomain takeover detection
//!
//! Providers are loaded dynamically from providers.json (sourced from can-i-take-over-xyz
//! and other public lists). Supports CNAME patterns, A/AAAA record IP ranges,
//! NXDOMAIN checks, and confidence levels.

use crate::models::{CloudProvider, ConfidenceLevel, ProviderFingerprint, Subdomain};
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::OnceLock;

static PROVIDERS: OnceLock<Vec<ProviderFingerprint>> = OnceLock::new();
static PROVIDER_MAP: OnceLock<HashMap<String, ProviderFingerprint>> = OnceLock::new();
static IP_RANGES: OnceLock<Vec<crate::models::IpRange>> = OnceLock::new();

/// Parse the embedded providers.json into provider fingerprints.
///
/// NOTE: this is a pure function on purpose. Never call `init_providers()`
/// (or any `OnceLock::set`) from inside a `get_or_init` closure on the same
/// lock - re-entering `Once` deadlocks.
fn load_providers() -> Result<Vec<ProviderFingerprint>, Box<dyn std::error::Error + Send + Sync>> {
    let data = include_str!("../data/providers.json");
    let providers: serde_json::Value = serde_json::from_str(data)?;

    let providers_vec = providers["providers"]
        .as_array()
        .ok_or("Invalid providers format")?
        .iter()
        .map(|v| serde_json::from_value::<crate::models::ProviderFingerprint>(v.clone()))
        .collect::<Result<Vec<_>, _>>()?;

    Ok(providers_vec)
}

/// Build the provider lookup map
fn build_provider_map(providers: &[ProviderFingerprint]) -> HashMap<String, ProviderFingerprint> {
    providers
        .iter()
        .map(|p| (p.id.clone(), p.clone()))
        .collect()
}

/// Build IP ranges (CIDR list) for A/AAAA record matching
fn build_ip_ranges(providers: &[ProviderFingerprint]) -> Vec<crate::models::IpRange> {
    let mut ip_ranges = Vec::new();
    for provider in providers {
        for pattern in &provider.a_record_patterns {
            if pattern.contains('/') {
                // CIDR notation
                ip_ranges.push(crate::models::IpRange {
                    cidr: pattern.clone(),
                    provider_id: provider.id.clone(),
                    provider_name: provider.name.clone(),
                });
            } else if pattern.parse::<std::net::IpAddr>().is_ok() {
                // Single IP - add as /32 or /128
                let cidr = if pattern.contains(':') {
                    format!("{}/128", pattern)
                } else {
                    format!("{}/32", pattern)
                };
                ip_ranges.push(crate::models::IpRange {
                    cidr,
                    provider_id: provider.id.clone(),
                    provider_name: provider.name.clone(),
                });
            }
        }
    }
    ip_ranges
}

/// Initialize providers from embedded JSON file
pub fn init_providers() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let providers_vec = load_providers()?;
    let provider_map = build_provider_map(&providers_vec);
    let ip_ranges = build_ip_ranges(&providers_vec);

    let _ = PROVIDERS.set(providers_vec);
    let _ = PROVIDER_MAP.set(provider_map);
    let _ = IP_RANGES.set(ip_ranges);

    Ok(())
}

/// Get all provider fingerprints (lazily loads from the embedded JSON)
pub fn get_all_fingerprints() -> &'static Vec<ProviderFingerprint> {
    PROVIDERS.get_or_init(|| load_providers().unwrap_or_default())
}

/// Get provider by ID
pub fn get_provider(id: &str) -> Option<&'static ProviderFingerprint> {
    PROVIDER_MAP
        .get_or_init(|| build_provider_map(get_all_fingerprints()))
        .get(id)
}

/// Check whether a CNAME target matches a provider pattern on a DNS label
/// boundary. Plain substring matching is unsafe: an attacker-controlled host
/// such as `now.sh.attacker.com` or `my-wix.com.evil.net` must not match
/// `now.sh` / `wix.com`.
pub fn cname_matches_pattern(cname: &str, pattern: &str) -> bool {
    let host = cname.trim().trim_end_matches('.').to_lowercase();
    let pattern = pattern.trim().to_lowercase();
    if host.is_empty() || pattern.is_empty() {
        return false;
    }

    // Leading-dot patterns are explicit suffix patterns (".s3.amazonaws.com")
    if let Some(stripped) = pattern.strip_prefix('.') {
        let stripped = stripped.trim_end_matches('.');
        if stripped.is_empty() {
            return false;
        }
        return host.ends_with(&format!(".{}", stripped));
    }

    // Trailing-dot patterns describe a label prefix (e.g. "s3-website.")
    if let Some(core) = pattern.strip_suffix('.') {
        if core.is_empty() {
            return false;
        }
        return host.split('.').any(|label| {
            label == core
                || label.starts_with(&format!("{}-", core))
                || (core.ends_with('-') && label.starts_with(core))
        });
    }

    // Domain-like patterns must match the host itself or a full suffix of it
    if pattern.contains('.') {
        return host == pattern || host.ends_with(&format!(".{}", pattern));
    }

    // Single-label fragment (e.g. "s3-website", "s3-website-"): match a label
    // starting with the fragment on a delimiter boundary.
    host.split('.').any(|label| {
        label == pattern
            || label.starts_with(&format!("{}-", pattern.trim_end_matches('-')))
            || (pattern.ends_with('-') && label.starts_with(&pattern))
    })
}

/// Match a CNAME against known cloud provider patterns
pub fn match_cname(cname: &str) -> Vec<(CloudProvider, String)> {
    let fingerprints = get_all_fingerprints();
    let mut matches = Vec::new();

    for fp in fingerprints {
        for pattern in &fp.cname_patterns {
            if cname_matches_pattern(cname, pattern) {
                matches.push((
                    CloudProvider::new(fp.id.clone(), fp.name.clone()),
                    fp.name.clone(),
                ));
                break; // One match per provider is enough
            }
        }
    }

    matches
}

/// Match A/AAAA records against known provider IP ranges
pub fn match_a_records(ips: &[IpAddr]) -> Vec<(CloudProvider, String, String)> {
    let ip_ranges = IP_RANGES.get_or_init(|| build_ip_ranges(get_all_fingerprints()));

    let mut matches = Vec::new();

    for ip in ips {
        let ip_str = ip.to_string();
        for range in ip_ranges {
            if ip_in_cidr(&ip_str, &range.cidr) {
                matches.push((
                    CloudProvider::new(range.provider_id.clone(), range.provider_name.clone()),
                    range.provider_name.clone(),
                    format!(
                        "A/AAAA record matches {} ({})",
                        range.provider_name, range.cidr
                    ),
                ));
            }
        }
    }

    matches
}

/// Check if an IP is in a CIDR range
fn ip_in_cidr(ip: &str, cidr: &str) -> bool {
    use std::net::IpAddr;
    use std::str::FromStr;

    let ip = match IpAddr::from_str(ip) {
        Ok(ip) => ip,
        Err(_) => return false,
    };

    let parts: Vec<&str> = cidr.split('/').collect();
    if parts.len() != 2 {
        return false;
    }

    let network_ip = match IpAddr::from_str(parts[0]) {
        Ok(ip) => ip,
        Err(_) => return false,
    };

    let prefix_len = match parts[1].parse::<u8>() {
        Ok(len) => len,
        Err(_) => return false,
    };

    match (ip, network_ip) {
        (IpAddr::V4(ip), IpAddr::V4(network)) => {
            if prefix_len == 0 {
                return true; // /0 matches everything
            }
            if prefix_len > 32 {
                return false;
            }
            let mask = if prefix_len >= 32 {
                u32::MAX
            } else {
                !0u32 << (32 - prefix_len)
            };
            let ip_u32 = u32::from(ip);
            let network_u32 = u32::from(network);
            (ip_u32 & mask) == (network_u32 & mask)
        }
        (IpAddr::V6(ip), IpAddr::V6(network)) => {
            if prefix_len > 128 {
                return false;
            }
            let ip_segments = ip.segments();
            let network_segments = network.segments();
            let full_bits = prefix_len as usize;
            let full_segments = full_bits / 16;
            let remaining_bits = full_bits % 16;

            for i in 0..full_segments.min(8) {
                if ip_segments[i] != network_segments[i] {
                    return false;
                }
            }

            if remaining_bits > 0 && full_segments < 8 {
                let mask = !0u16 << (16 - remaining_bits);
                if (ip_segments[full_segments] & mask) != (network_segments[full_segments] & mask) {
                    return false;
                }
            }

            true
        }
        _ => false,
    }
}

/// Detect genuinely dangling DNS resources that enable takeover:
///
/// - **Dangling CNAME**: a CNAME still points at a provider hostname, but the
///   target no longer resolves (NXDOMAIN). The provider resource was deleted
///   and can likely be re-registered by an attacker.
/// - **NS-based takeover**: NS records point at a provider's nameservers but
///   the zone has no records there (e.g. DigitalOcean).
///
/// A subdomain that simply does not exist (NXDOMAIN with no CNAME, A, NS or
/// MX records) is **not** vulnerable - there is nothing dangling to claim.
pub fn check_nxdomain(record: &Subdomain) -> Vec<(CloudProvider, String)> {
    let mut matches = Vec::new();

    for fp in get_all_fingerprints() {
        // Dangling CNAME pointing at this provider
        if !fp.cname_patterns.is_empty() {
            let dangling = record.dangling_cnames.iter().any(|cname| {
                fp.cname_patterns
                    .iter()
                    .any(|p| cname_matches_pattern(cname, p))
            });
            if dangling {
                matches.push((
                    CloudProvider::new(fp.id.clone(), fp.name.clone()),
                    fp.name.clone(),
                ));
                continue;
            }
        }

        // NS-based takeover (provider nameservers authoritative but zone empty).
        // Tightened: only providers that explicitly declare NS-based takeover
        // (nxdomain flag), every NS record must belong to the provider, and
        // the zone must have no A/AAAA/CNAME/MX/TXT data at all. This avoids
        // flagging ordinary zones that happen to use a provider's nameservers.
        if fp.nxdomain && !fp.ns_patterns.is_empty() && !record.ns_records.is_empty() {
            let all_provider_ns = record
                .ns_records
                .iter()
                .all(|ns| fp.ns_patterns.iter().any(|p| cname_matches_pattern(ns, p)));
            let zone_empty = record.a_records.is_empty()
                && record.aaaa_records.is_empty()
                && record.cname_records.is_empty()
                && record.mx_records.is_empty()
                && record.txt_records.is_empty();
            if all_provider_ns && zone_empty {
                matches.push((
                    CloudProvider::new(fp.id.clone(), fp.name.clone()),
                    fp.name.clone(),
                ));
            }
        }
    }

    matches
}

/// Check HTTP response for takeover signatures
pub fn check_takeover_signatures(
    provider: &CloudProvider,
    status_code: u16,
    body: &str,
    _headers: &HashMap<String, String>,
) -> Vec<(CloudProvider, ConfidenceLevel, String)> {
    let provider_id = provider.as_str();
    let provider_fp = get_provider(provider_id);

    let mut results = Vec::new();

    if let Some(fp) = provider_fp {
        for sig in &fp.takeover_signatures {
            // NXDOMAIN-only signatures carry no HTTP evidence; dangling CNAMEs
            // are detected during DNS resolution instead (see check_nxdomain).
            if sig.body_patterns.is_empty() {
                continue;
            }
            if sig.status_codes.contains(&status_code) || sig.status_codes.is_empty() {
                for pattern in &sig.body_patterns {
                    if body.to_lowercase().contains(&pattern.to_lowercase()) {
                        let confidence = match fp.confidence.as_str() {
                            "High" => ConfidenceLevel::High,
                            "Medium" => ConfidenceLevel::Medium,
                            _ => ConfidenceLevel::Low,
                        };
                        results.push((
                            CloudProvider::new(fp.id.clone(), fp.name.clone()),
                            confidence,
                            sig.description.clone(),
                        ));
                        break;
                    }
                }
            }
        }
    }

    results
}

/// Stored-evidence re-check for high-confidence findings.
///
/// This performs no live DNS or provider query: it only re-evaluates the DNS
/// evidence already collected in `record` and reports honestly that
/// claimability was NOT verified.
pub async fn validate_claimability(
    provider: &CloudProvider,
    _subdomain: &str,
    record: &Subdomain,
) -> crate::models::ValidationResult {
    let provider_id = provider.as_str();
    let fp = get_provider(provider_id);

    let mut details = String::new();

    if let Some(fp) = fp {
        if let Some(cname) = record.dangling_cnames.iter().find(|cname| {
            fp.cname_patterns
                .iter()
                .any(|p| cname_matches_pattern(cname, p))
        }) {
            details = format!(
                "Stored-evidence re-check: CNAME target {} (provider: {}) was recorded as not resolving. \
                 Claimability was not verified against the provider and would require manual confirmation.",
                cname, fp.name
            );
        } else if fp.nxdomain && !fp.ns_patterns.is_empty() {
            let all_provider_ns = !record.ns_records.is_empty()
                && record
                    .ns_records
                    .iter()
                    .all(|ns| fp.ns_patterns.iter().any(|p| cname_matches_pattern(ns, p)));
            if all_provider_ns {
                details = format!(
                    "Stored-evidence re-check: nameservers point to {} and the stored zone is empty. \
                     Claimability was not verified against the provider and would require manual confirmation.",
                    fp.name
                );
            }
        }
    }

    if details.is_empty() {
        details =
            "Stored-evidence re-check: stored DNS evidence still matches the provider pattern; \
                   claimability was not verified and would require manual confirmation."
                .to_string();
    }

    crate::models::ValidationResult {
        claimable: None,
        details,
        checked_at: chrono::Utc::now().to_rfc3339(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn blank_record(name: &str) -> Subdomain {
        Subdomain {
            name: name.to_string(),
            a_records: vec![],
            aaaa_records: vec![],
            cname_records: vec![],
            txt_records: vec![],
            ns_records: vec![],
            mx_records: vec![],
            dangling_cnames: vec![],
        }
    }

    #[test]
    fn test_dead_subdomain_is_not_vulnerable() {
        init_providers().ok();
        // NXDOMAIN with no records at all: nothing dangling, not a takeover
        let record = blank_record("dead.example.com");
        assert!(check_nxdomain(&record).is_empty());
    }

    #[test]
    fn test_dangling_cname_detected() {
        init_providers().ok();
        let mut record = blank_record("dev.example.com");
        record.cname_records = vec!["dev-example.herokuapp.com".to_string()];
        record.dangling_cnames = vec!["dev-example.herokuapp.com".to_string()];

        let matches = check_nxdomain(&record);
        assert!(
            matches.iter().any(|(p, _)| p.id == "heroku"),
            "dangling Heroku CNAME should be detected: {:?}",
            matches.iter().map(|(p, _)| &p.id).collect::<Vec<_>>()
        );
    }

    #[test]
    fn test_dangling_unknown_target_ignored() {
        init_providers().ok();
        let mut record = blank_record("dev.example.com");
        record.cname_records = vec!["dev.random-internal-host.example.net".to_string()];
        record.dangling_cnames = vec!["dev.random-internal-host.example.net".to_string()];
        assert!(check_nxdomain(&record).is_empty());
    }

    #[test]
    fn test_ns_based_digitalocean() {
        init_providers().ok();
        let mut record = blank_record("example.com");
        record.ns_records = vec!["ns1.digitalocean.com".to_string()];
        let matches = check_nxdomain(&record);
        assert!(matches.iter().any(|(p, _)| p.id == "digitalocean"));
    }

    #[test]
    fn test_healthy_resolution_not_flagged_by_nxdomain_sig() {
        init_providers().ok();
        // A provider with an NXDOMAIN-only signature must not fire on HTTP content
        let prov = CloudProvider::new(
            "aws_elastic_beanstalk".to_string(),
            "AWS Elastic Beanstalk".to_string(),
        );
        let results =
            check_takeover_signatures(&prov, 200, "<html>healthy app</html>", &HashMap::new());
        assert!(results.is_empty());
    }

    #[test]
    fn test_lazy_loading_without_init() {
        // get_all_fingerprints() must work without an explicit init_providers()
        // call and must never deadlock (regression: re-entrant OnceLock init)
        let fps = get_all_fingerprints();
        assert!(
            fps.len() > 30,
            "providers should load lazily, got {}",
            fps.len()
        );
        assert!(
            get_provider("heroku").is_some(),
            "provider map should load lazily"
        );
    }

    #[test]
    fn test_embedded_provider_integrity_and_readme_consistency() {
        let readme = include_str!("../README.md");
        let fps = get_all_fingerprints();
        assert!(!fps.is_empty());
        for fp in fps {
            // Every shipped provider must be reachable by at least one matching strategy
            assert!(
                !fp.cname_patterns.is_empty()
                    || !fp.a_record_patterns.is_empty()
                    || !fp.ns_patterns.is_empty(),
                "provider {} has no CNAME/A/NS matching pattern (unreachable)",
                fp.id
            );
            // Status/confidence mapping must be coherent
            let status = fp.status.as_deref().expect("provider status present");
            let expected_conf = match status {
                "Vulnerable" => "High",
                "Edge case" => "Medium",
                "Not vulnerable" => "Low",
                other => panic!("unexpected provider status {} for {}", other, fp.id),
            };
            assert_eq!(
                fp.confidence, expected_conf,
                "confidence mismatch for {} (status {})",
                fp.id, status
            );
            // Every provider must be documented in the README table
            assert!(
                readme.contains(&format!("`{}`", fp.id)),
                "provider {} missing from README provider table",
                fp.id
            );
        }

        let count = fps.len();
        assert!(
            readme.contains(&format!("**{} cloud services**", count))
                || readme.contains(&format!("({} providers)", count)),
            "README provider count does not match embedded data ({})",
            count
        );

        // Confidence mapping sanity vs source data
        assert_eq!(
            get_provider("heroku").unwrap().status.as_deref(),
            Some("Edge case")
        );
        assert_eq!(get_provider("heroku").unwrap().confidence, "Medium");
        assert_eq!(
            get_provider("aws_s3").unwrap().status.as_deref(),
            Some("Vulnerable")
        );
        assert_eq!(get_provider("aws_s3").unwrap().confidence, "High");
        assert_eq!(
            get_provider("fastly").unwrap().status.as_deref(),
            Some("Not vulnerable")
        );
        assert_eq!(get_provider("fastly").unwrap().confidence, "Low");
    }

    #[test]
    fn test_cname_matching_requires_label_boundary() {
        init_providers().ok();
        // Legitimate provider hosts match
        assert!(
            match_cname("bucket.s3.amazonaws.com")
                .iter()
                .any(|(p, _)| p.id == "aws_s3")
        );
        assert!(
            match_cname("foo.now.sh")
                .iter()
                .any(|(p, _)| p.id == "vercel")
        );
        assert!(
            match_cname("foo.web.app")
                .iter()
                .any(|(p, _)| p.id == "firebase")
        );
        assert!(
            match_cname("foo.wixsite.com")
                .iter()
                .any(|(p, _)| p.id == "wix")
        );

        // Attacker-controlled hosts merely containing the pattern must not match
        assert!(match_cname("now.sh.attacker.com").is_empty());
        assert!(match_cname("evil-now.sh").is_empty());
        assert!(match_cname("web.app.attacker.com").is_empty());
        assert!(match_cname("evilweb.app").is_empty());
        assert!(match_cname("wix.com.attacker.com").is_empty());
        assert!(match_cname("notwix.com").is_empty());
        assert!(match_cname("s3.attacker.com").is_empty());
    }

    #[tokio::test]
    async fn test_validate_does_not_claim_claimability() {
        init_providers().ok();
        let mut record = blank_record("dev.example.com");
        record.cname_records = vec!["dev-example.herokuapp.com".to_string()];
        record.dangling_cnames = vec!["dev-example.herokuapp.com".to_string()];
        let provider = CloudProvider::new("heroku".to_string(), "Heroku".to_string());
        let result = validate_claimability(&provider, "dev.example.com", &record).await;
        assert_eq!(result.claimable, None);
        assert!(result.details.contains("Stored-evidence re-check"));
        assert!(result.details.contains("not verified"));
    }

    #[test]
    fn test_ns_mixed_nameservers_not_flagged() {
        init_providers().ok();
        let mut record = blank_record("example.com");
        record.ns_records = vec![
            "ns1.digitalocean.com".to_string(),
            "ns1.otherprovider.net".to_string(),
        ];
        assert!(check_nxdomain(&record).is_empty());
    }

    #[test]
    fn test_ns_with_zone_data_not_flagged() {
        init_providers().ok();
        let mut record = blank_record("example.com");
        record.ns_records = vec!["ns1.digitalocean.com".to_string()];
        record.txt_records = vec!["v=spf1 -all".to_string()];
        assert!(check_nxdomain(&record).is_empty());
    }
}
