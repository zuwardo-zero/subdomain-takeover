//! Subdomain takeover vulnerability detection

use crate::fingerprints::{
    check_nxdomain, check_takeover_signatures, cname_matches_pattern, match_cname,
    validate_claimability,
};
use crate::models::{
    ConfidenceLevel, FingerprintMatch, ProviderFingerprint, Subdomain, TakeoverResult,
};
use crate::{Config, models::CloudProvider};
use anyhow::Result;
use dashmap::DashMap;
use indicatif::ProgressBar;
use reqwest::Client;
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::Semaphore;
use tokio::task::JoinSet;
use tracing::debug;

const MAX_REDIRECTS: usize = 10;

/// Check all resolved subdomains for takeover vulnerabilities
pub async fn check_all(config: &Config, resolved: &[Subdomain]) -> Result<Vec<TakeoverResult>> {
    check_all_with_progress(config, resolved, None).await
}

/// Check all resolved subdomains for takeover vulnerabilities with optional progress bar
pub async fn check_all_with_progress(
    config: &Config,
    resolved: &[Subdomain],
    progress: Option<ProgressBar>,
) -> Result<Vec<TakeoverResult>> {
    config.validate()?;
    let client = build_http_client(config)?;
    let results = Arc::new(DashMap::new());
    let semaphore = Arc::new(Semaphore::new(config.http_concurrency));
    let mut set = JoinSet::new();

    for record in resolved {
        // Check all subdomains that have interesting DNS records
        if !has_interesting_dns(record) {
            continue;
        }

        // Acquire before spawning so live tasks stay bounded by http_concurrency
        let permit = semaphore.clone().acquire_owned().await?;

        let record = record.clone();
        let client = client.clone();
        let config = config.clone();
        let results = results.clone();
        let progress = progress.clone();

        set.spawn(async move {
            let result = check_subdomain(&client, &config, &record).await;
            results.insert(record.name.clone(), result);
            if let Some(pb) = progress {
                pb.inc(1);
            }
            drop(permit);
        });

        while let Some(joined) = set.try_join_next() {
            joined?;
        }
    }

    // Wait for all remaining tasks
    while let Some(joined) = set.join_next().await {
        joined?;
    }

    // Convert to sorted vector
    let mut result: Vec<TakeoverResult> = results.iter().map(|r| r.value().clone()).collect();
    result.sort_by(|a, b| a.subdomain.cmp(&b.subdomain));

    Ok(result)
}

/// A record is worth checking when it points at a known provider (via CNAME,
/// A/AAAA ranges, or a dangling/NS-based match). Delegates to the resolver
/// module so the progress-bar count and the actual filter can never drift.
fn has_interesting_dns(record: &Subdomain) -> bool {
    crate::dns_resolver::has_cloud_cname(record)
}

/// Block loopback, private, link-local, unspecified, multicast and other
/// non-public address ranges from HTTP fetching (SSRF protection).
pub fn is_disallowed_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_broadcast()
                || v4.is_multicast()
                || v4.is_documentation()
                || o[0] == 0
                || (o[0] == 100 && (o[1] & 0xc0) == 64) // 100.64.0.0/10 CGNAT
                || (o[0] == 192 && o[1] == 0 && o[2] == 0) // 192.0.0.0/24
                || (o[0] == 198 && (o[1] & 0xfe) == 18) // 198.18.0.0/15
        }
        IpAddr::V6(v6) => {
            let segments = v6.segments();
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || (segments[0] & 0xfe00) == 0xfc00 // fc00::/7 unique local
                || (segments[0] & 0xffc0) == 0xfe80 // fe80::/10 link local
                || (segments[0] == 0x2001 && segments[1] == 0x0db8) // documentation
                || v6
                    .to_ipv4_mapped()
                    .map(|v4| is_disallowed_ip(IpAddr::V4(v4)))
                    .unwrap_or(false)
        }
    }
}

/// Resolve a hostname and verify every resolved address is public.
async fn host_is_allowed(host: &str) -> bool {
    let host = host.trim().trim_end_matches('.');
    if host.is_empty() {
        return false;
    }
    if let Ok(ip) = host.parse::<IpAddr>() {
        return !is_disallowed_ip(ip);
    }
    match tokio::time::timeout(
        Duration::from_secs(5),
        tokio::net::lookup_host((host, 80u16)),
    )
    .await
    {
        Ok(Ok(addrs)) => {
            let ips: Vec<IpAddr> = addrs.map(|a| a.ip()).collect();
            !ips.is_empty() && ips.iter().all(|ip| !is_disallowed_ip(*ip))
        }
        _ => false,
    }
}

/// Best-effort registrable domain (eTLD+1) used to decide whether a redirect
/// stays within the same organisation. Uses a small built-in list of common
/// multi-label public suffixes; sufficient for redirect policy, not a PSL.
pub fn registrable_domain(host: &str) -> Option<String> {
    let host = host.trim().trim_end_matches('.').to_lowercase();
    if host.is_empty() || host.parse::<IpAddr>().is_ok() {
        return None;
    }
    let labels: Vec<&str> = host.split('.').collect();
    if labels.len() < 2 || labels.iter().any(|l| l.is_empty()) {
        return None;
    }
    let last_two = format!("{}.{}", labels[labels.len() - 2], labels[labels.len() - 1]);
    let multi_label_suffixes = [
        "co.uk", "org.uk", "ac.uk", "gov.uk", "com.au", "net.au", "org.au", "co.nz", "co.jp",
        "ne.jp", "com.br", "com.mx", "co.in", "com.sg", "com.hk", "com.tr", "com.cn",
    ];
    if multi_label_suffixes.contains(&last_two.as_str()) && labels.len() >= 3 {
        Some(format!(
            "{}.{}.{}",
            labels[labels.len() - 3],
            labels[labels.len() - 2],
            labels[labels.len() - 1]
        ))
    } else {
        Some(last_two)
    }
}

fn is_known_provider_host(host: &str) -> bool {
    !match_cname(host).is_empty()
}

/// Decide whether a redirect may be followed: only same-host, same registrable
/// domain, or a known cloud-provider hostname. Callers must additionally check
/// `host_is_allowed` for public-IP resolution before fetching.
pub fn redirect_target_permitted(initial_host: &str, current_host: &str, next_host: &str) -> bool {
    let initial = initial_host.trim().trim_end_matches('.').to_lowercase();
    let current = current_host.trim().trim_end_matches('.').to_lowercase();
    let next = next_host.trim().trim_end_matches('.').to_lowercase();
    if next.is_empty() {
        return false;
    }
    if next == current || next == initial {
        return true;
    }
    if let (Some(a), Some(b)) = (registrable_domain(&initial), registrable_domain(&next))
        && a == b
    {
        return true;
    }
    is_known_provider_host(&next)
}

/// Confidence mapping from provider data.
fn confidence_from_provider(fp: Option<&ProviderFingerprint>) -> ConfidenceLevel {
    fp.map(|fp| match fp.confidence.as_str() {
        "High" => ConfidenceLevel::High,
        "Medium" => ConfidenceLevel::Medium,
        _ => ConfidenceLevel::Low,
    })
    .unwrap_or(ConfidenceLevel::Low)
}

/// NS-based evidence is weaker than a confirmed dangling CNAME, so it is
/// downgraded one level and never marks a finding as vulnerable on its own.
fn downgrade_confidence(confidence: ConfidenceLevel) -> ConfidenceLevel {
    match confidence {
        ConfidenceLevel::High => ConfidenceLevel::Medium,
        ConfidenceLevel::Medium | ConfidenceLevel::Low => ConfidenceLevel::Low,
    }
}

/// Vulnerability gating for confirmed provider evidence (an HTTP signature
/// match or a dangling CNAME). Provider status decides whether a confirmed
/// match is actionable:
/// - `Vulnerable`: confirmed match at High confidence is vulnerable.
/// - `Edge case`: confirmed match at Medium+ confidence is vulnerable.
/// - `Not vulnerable`: matches are reported but never marked vulnerable.
///
/// NS-only evidence never calls this with `confirmed = true`.
fn confirmed_match_vulnerable(
    fp: Option<&ProviderFingerprint>,
    confidence: ConfidenceLevel,
) -> bool {
    match fp.and_then(|fp| fp.status.as_deref()) {
        Some("Vulnerable") => confidence == ConfidenceLevel::High,
        Some("Edge case") => confidence >= ConfidenceLevel::Medium,
        _ => false,
    }
}

fn build_http_client(config: &Config) -> Result<Client> {
    // Redirects are handled manually in `fetch_following_redirects` so each
    // hop can be validated asynchronously (public IP + scope policy).
    let client = Client::builder()
        .timeout(Duration::from_secs(config.timeout))
        .user_agent("subdomain-takeover/0.1.0 (Security Research)")
        .redirect(reqwest::redirect::Policy::none())
        .gzip(true)
        .brotli(true)
        .deflate(true)
        .build()?;
    Ok(client)
}

async fn check_subdomain(client: &Client, config: &Config, record: &Subdomain) -> TakeoverResult {
    let has_dns_records = !record.cname_records.is_empty()
        || !record.a_records.is_empty()
        || !record.aaaa_records.is_empty();
    let (http_status, http_body_snippet, headers) = if has_dns_records {
        fetch_http(client, config, &record.name).await
    } else {
        (None, None, HashMap::new())
    };
    evaluate_subdomain(config, record, http_status, http_body_snippet, headers).await
}

/// Pure-ish evaluation step (no network) separated from HTTP fetching so
/// vulnerability gating can be unit tested deterministically.
async fn evaluate_subdomain(
    config: &Config,
    record: &Subdomain,
    http_status: Option<u16>,
    http_body_snippet: Option<String>,
    headers: HashMap<String, String>,
) -> TakeoverResult {
    let start = Instant::now();
    let mut fingerprints = Vec::new();
    let mut vulnerable = false;
    let mut provider: Option<CloudProvider> = None;
    let mut service_name: Option<String> = None;
    let mut matched_cname: Option<String> = None;

    // ---- Collect provider matches (no HTTP requests) ----

    let mut cname_matches: Vec<(String, CloudProvider, String)> = Vec::new();
    for cname in &record.cname_records {
        for (prov, svc_name) in match_cname(cname) {
            cname_matches.push((cname.clone(), prov, svc_name));
        }
    }

    let all_ips: Vec<std::net::IpAddr> = record
        .a_records
        .iter()
        .chain(record.aaaa_records.iter())
        .cloned()
        .collect();
    let a_matches = if all_ips.is_empty() {
        Vec::new()
    } else {
        crate::fingerprints::match_a_records(&all_ips)
    };

    let nxdomain_matches = check_nxdomain(record);

    let status_code = http_status.unwrap_or(0);
    let body = http_body_snippet.clone().unwrap_or_default();

    // ---- CNAME-based signature checks ----
    for (cname, prov, svc_name) in &cname_matches {
        if provider.is_none() {
            provider = Some(prov.clone());
            service_name = Some(svc_name.clone());
            matched_cname = Some(cname.clone());
        }

        let sig_results = check_takeover_signatures(prov, status_code, &body, &headers);
        for (p, confidence, desc) in sig_results {
            let fp = crate::fingerprints::get_provider(p.as_str());
            if confirmed_match_vulnerable(fp, confidence) {
                vulnerable = true;
            }
            fingerprints.push(FingerprintMatch {
                provider: p,
                service_name: svc_name.clone(),
                cname: cname.clone(),
                evidence: vec![desc],
                confidence,
            });
        }
    }

    // ---- A/AAAA-based signature checks ----
    for (prov, svc_name, evidence) in &a_matches {
        if provider.is_none() {
            provider = Some(prov.clone());
            service_name = Some(svc_name.clone());
        }

        let sig_results = check_takeover_signatures(prov, status_code, &body, &headers);
        for (p, confidence, _desc) in sig_results {
            let fp = crate::fingerprints::get_provider(p.as_str());
            if confirmed_match_vulnerable(fp, confidence) {
                vulnerable = true;
            }
            fingerprints.push(FingerprintMatch {
                provider: p,
                service_name: svc_name.clone(),
                cname: "A/AAAA record".to_string(),
                evidence: vec![evidence.clone()],
                confidence,
            });
        }
    }

    // ---- Dangling CNAME / NS-based takeover checks ----
    for (prov, svc_name) in nxdomain_matches {
        let prov = prov.clone();
        if provider.is_none() {
            provider = Some(prov.clone());
            service_name = Some(svc_name.to_string());
        }

        let fp = crate::fingerprints::get_provider(prov.as_str());
        let provider_confidence = confidence_from_provider(fp);

        // Identify which dangling CNAME (if any) triggered the match
        let dangling_cname = fp
            .and_then(|fp| {
                record.dangling_cnames.iter().find(|cname| {
                    fp.cname_patterns
                        .iter()
                        .any(|p| cname_matches_pattern(cname, p))
                })
            })
            .cloned();

        let (cname_value, evidence, confidence, confirmed) = match dangling_cname {
            Some(cname) => {
                // Preserve the dangling CNAME on the top-level result
                if matched_cname.is_none() {
                    matched_cname = Some(cname.clone());
                }
                (
                    cname.clone(),
                    format!("Dangling CNAME {} - target no longer resolves", cname),
                    provider_confidence,
                    true,
                )
            }
            None => (
                "NS record".to_string(),
                format!("NS records point to {} but no records exist", svc_name),
                downgrade_confidence(provider_confidence),
                false,
            ),
        };

        if confirmed && confirmed_match_vulnerable(fp, confidence) {
            vulnerable = true;
        }

        fingerprints.push(FingerprintMatch {
            provider: prov.clone(),
            service_name: svc_name.to_string(),
            cname: cname_value,
            evidence: vec![evidence],
            confidence,
        });
    }

    let elapsed = start.elapsed();
    debug!(
        "Checked {} in {:.2}s: vulnerable={}, provider={:?}",
        record.name,
        elapsed.as_secs_f64(),
        vulnerable,
        provider
    );

    // Run stored-evidence re-check only when explicitly requested (--validate)
    let validation = if config.validate
        && vulnerable
        && matches!(
            fingerprints.iter().map(|f| f.confidence).max(),
            Some(ConfidenceLevel::High)
        ) {
        Some(validate_claimability(provider.as_ref().unwrap(), &record.name, record).await)
    } else {
        None
    };

    TakeoverResult {
        subdomain: record.name.clone(),
        vulnerable,
        provider,
        service_name,
        cname: matched_cname,
        fingerprints,
        http_status,
        http_body_snippet,
        error: None,
        timestamp: chrono::Utc::now().to_rfc3339(),
        validation,
    }
}

async fn fetch_http(
    client: &Client,
    config: &Config,
    subdomain: &str,
) -> (Option<u16>, Option<String>, HashMap<String, String>) {
    // SSRF guard: refuse to connect to private/loopback/link-local targets.
    if !host_is_allowed(subdomain).await {
        debug!(
            "HTTP fetch blocked for {} (non-public or unresolvable target)",
            subdomain
        );
        return (None, None, HashMap::new());
    }

    // Try HTTPS first
    let urls = [
        format!("https://{}", subdomain),
        format!("http://{}", subdomain),
    ];

    for url in urls {
        let Ok(parsed) = reqwest::Url::parse(&url) else {
            continue;
        };
        if let Some(result) = fetch_following_redirects(client, config, parsed).await {
            return result;
        }
    }

    (None, None, HashMap::new())
}

async fn fetch_following_redirects(
    client: &Client,
    config: &Config,
    initial_url: reqwest::Url,
) -> Option<(Option<u16>, Option<String>, HashMap<String, String>)> {
    let initial_host = initial_url.host_str()?.to_ascii_lowercase();
    let mut current = initial_url.clone();

    for hop in 0..=MAX_REDIRECTS {
        let host = current.host_str()?.to_ascii_lowercase();
        if !host_is_allowed(&host).await {
            debug!("HTTP redirect target {} blocked (non-public)", host);
            return None;
        }

        let response = match client.get(current.clone()).send().await {
            Ok(response) => response,
            Err(e) => {
                debug!("HTTP request failed for {}: {}", current, e);
                return None;
            }
        };

        if config.follow_redirects
            && response.status().is_redirection()
            && let Some(location) = response
                .headers()
                .get(reqwest::header::LOCATION)
                .and_then(|v| v.to_str().ok())
        {
            if hop == MAX_REDIRECTS {
                debug!("HTTP redirect limit reached for {}", initial_url);
                return None;
            }
            let next = current.join(location).ok()?;
            if !matches!(next.scheme(), "http" | "https") {
                debug!("HTTP redirect to unsupported scheme blocked: {}", next);
                return None;
            }
            let next_host = next.host_str()?.to_ascii_lowercase();
            if !redirect_target_permitted(&initial_host, &host, &next_host) {
                debug!("HTTP cross-host redirect {} -> {} blocked", host, next_host);
                return None;
            }
            if !host_is_allowed(&next_host).await {
                debug!("HTTP redirect target {} blocked (non-public)", next_host);
                return None;
            }
            current = next;
            continue;
        }

        let status = response.status().as_u16();
        let headers: HashMap<String, String> = response
            .headers()
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_str().unwrap_or("").to_string()))
            .collect();

        // Read the body incrementally with a hard cap so a huge response
        // cannot exhaust memory (response.text() reads it all)
        let body = read_body_limited(response, 100_000).await;
        return Some((Some(status), body, headers));
    }

    None
}

/// Append at most `limit` total bytes from `chunk` into `buf`.
fn append_limited(buf: &mut Vec<u8>, chunk: &[u8], limit: usize) {
    if buf.len() >= limit {
        return;
    }
    let remaining = limit - buf.len();
    let take = remaining.min(chunk.len());
    buf.extend_from_slice(&chunk[..take]);
}

/// Read at most `limit` bytes of a response body, returning a truncated
/// UTF-8 snippet (never splitting a multi-byte character).
async fn read_body_limited(mut response: reqwest::Response, limit: usize) -> Option<String> {
    let mut buf: Vec<u8> = Vec::with_capacity(8192.min(limit));
    while let Ok(Some(chunk)) = response.chunk().await {
        append_limited(&mut buf, &chunk, limit);
        if buf.len() >= limit {
            break;
        }
    }

    if buf.is_empty() {
        return None;
    }
    buf.truncate(limit);

    let text = String::from_utf8_lossy(&buf);
    Some(crate::safe_truncate(&text, 5000).to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    fn test_config() -> Config {
        Config {
            domain: "example.com".to_string(),
            output: "test.json".into(),
            ct_logs: false,
            brute_force: false,
            wordlist: None,
            concurrency: 10,
            http_concurrency: 10,
            timeout: 10,
            dns_timeout: 2,
            dns_attempts: 1,
            follow_redirects: true,
            only_vulnerable: false,
            verbose: false,
            silent: true,
            resolver: "1.1.1.1".to_string(),
            max_subdomains: 0,
            permute: false,
            recursive: false,
            max_permutations: 100_000,
            bbot: false,
            bbot_mode: "fast".to_string(),
            validate: false,
            ct_rate_limit: 10,
        }
    }

    fn record_with_cname(name: &str, cname: &str) -> Subdomain {
        Subdomain {
            name: name.to_string(),
            a_records: vec![],
            aaaa_records: vec![],
            cname_records: vec![cname.to_string()],
            txt_records: vec![],
            ns_records: vec![],
            mx_records: vec![],
            dangling_cnames: vec![],
        }
    }

    #[test]
    fn test_ssrf_ip_filter() {
        assert!(is_disallowed_ip(IpAddr::V4(Ipv4Addr::LOCALHOST)));
        assert!(is_disallowed_ip(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5))));
        assert!(is_disallowed_ip(IpAddr::V4(Ipv4Addr::new(172, 16, 1, 1))));
        assert!(is_disallowed_ip(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1))));
        assert!(is_disallowed_ip(IpAddr::V4(Ipv4Addr::new(
            169, 254, 169, 254
        ))));
        assert!(is_disallowed_ip(IpAddr::V4(Ipv4Addr::UNSPECIFIED)));
        assert!(is_disallowed_ip(IpAddr::V6(Ipv6Addr::LOCALHOST)));
        assert!(is_disallowed_ip("fc00::1".parse().unwrap()));
        assert!(is_disallowed_ip("fe80::1".parse().unwrap()));

        assert!(!is_disallowed_ip(IpAddr::V4(Ipv4Addr::new(
            93, 184, 216, 34
        ))));
        assert!(!is_disallowed_ip(
            "2606:2800:220:1:248:1893:25c8:1946".parse().unwrap()
        ));
    }

    #[tokio::test]
    async fn test_host_is_allowed_rejects_private_literals() {
        assert!(!host_is_allowed("127.0.0.1").await);
        assert!(!host_is_allowed("10.0.0.1").await);
        assert!(!host_is_allowed("169.254.169.254").await);
        assert!(!host_is_allowed("[::1]").await);
        assert!(host_is_allowed("93.184.216.34").await);
    }

    #[test]
    fn test_redirect_scope_policy() {
        // Same host and same registrable domain (incl. www) are allowed
        assert!(redirect_target_permitted(
            "example.com",
            "example.com",
            "www.example.com"
        ));
        assert!(redirect_target_permitted(
            "app.example.com",
            "app.example.com",
            "www.example.com"
        ));
        assert!(redirect_target_permitted(
            "example.co.uk",
            "example.co.uk",
            "www.example.co.uk"
        ));
        // Known provider hosts are allowed
        assert!(redirect_target_permitted(
            "example.com",
            "example.com",
            "app.netlify.app"
        ));
        assert!(redirect_target_permitted(
            "example.com",
            "example.com",
            "foo.herokuapp.com"
        ));
        // Arbitrary cross-host and IP redirects are rejected
        assert!(!redirect_target_permitted(
            "example.com",
            "example.com",
            "evil.com"
        ));
        assert!(!redirect_target_permitted(
            "example.com",
            "example.com",
            "evil-example.com"
        ));
        assert!(!redirect_target_permitted(
            "example.com",
            "example.com",
            "169.254.169.254"
        ));
        assert!(!redirect_target_permitted(
            "example.com",
            "example.com",
            "127.0.0.1"
        ));
        assert!(!redirect_target_permitted(
            "example.com",
            "example.com",
            "example.com.evil.com"
        ));
    }

    #[test]
    fn test_read_body_limit_truncates_exactly() {
        let mut buf = Vec::new();
        append_limited(&mut buf, &[1, 2, 3, 4], 3);
        assert_eq!(buf, vec![1, 2, 3]);
        append_limited(&mut buf, &[5, 6], 3);
        assert_eq!(buf, vec![1, 2, 3]);
    }

    #[test]
    fn test_confidence_handling() {
        assert_eq!(
            downgrade_confidence(ConfidenceLevel::High),
            ConfidenceLevel::Medium
        );
        assert_eq!(
            downgrade_confidence(ConfidenceLevel::Medium),
            ConfidenceLevel::Low
        );
        assert_eq!(
            downgrade_confidence(ConfidenceLevel::Low),
            ConfidenceLevel::Low
        );
    }

    #[tokio::test]
    async fn test_common_provider_signatures_mark_vulnerable() {
        let config = test_config();
        // Common providers (including upstream Edge case status) must still be
        // reported as vulnerable on a confirmed provider-specific signature.
        let cases = [
            ("foo.herokuapp.com", "No such app", "heroku"),
            (
                "foo.github.io",
                "There isn't a GitHub Pages site here",
                "github_pages",
            ),
            ("foo.vercel.app", "Deployment not found", "vercel"),
            ("foo.netlify.app", "Site not found", "netlify"),
            (
                "foo.pantheonsite.io",
                "The gods are wise, but they do not know this site",
                "pantheon",
            ),
        ];
        for (cname, body, expected_id) in cases {
            let record = record_with_cname("test.example.com", cname);
            let result = evaluate_subdomain(
                &config,
                &record,
                Some(404),
                Some(body.to_string()),
                HashMap::new(),
            )
            .await;
            assert!(
                result.vulnerable,
                "confirmed signature for {} should be vulnerable: {:?}",
                expected_id, result.fingerprints
            );
            assert!(
                result
                    .fingerprints
                    .iter()
                    .any(|f| f.provider.id == expected_id),
                "expected match for {}",
                expected_id
            );
        }
    }

    #[tokio::test]
    async fn test_not_vulnerable_provider_reports_match_but_not_vulnerable() {
        let config = test_config();
        let record = record_with_cname("foo.fastly.net", "https://foo.fastly.net");
        let result = evaluate_subdomain(
            &config,
            &record,
            Some(404),
            Some("Fastly error: unknown domain".to_string()),
            HashMap::new(),
        )
        .await;
        assert!(
            !result.fingerprints.is_empty(),
            "Fastly signature should still be reported"
        );
        assert!(
            !result.vulnerable,
            "upstream Not vulnerable provider must not be marked vulnerable"
        );
        assert_eq!(result.fingerprints[0].confidence, ConfidenceLevel::Low);
    }

    #[tokio::test]
    async fn test_dangling_cname_vulnerability_gating() {
        let config = test_config();
        for (target, expected_vuln) in [
            ("foo.herokuapp.com", true),    // Edge case, confirmed dangling CNAME
            ("foo.s3.amazonaws.com", true), // Vulnerable
            ("foo.fastly.net", false),      // Not vulnerable
        ] {
            let mut record = record_with_cname("test.example.com", target);
            record.dangling_cnames = vec![target.to_string()];
            let result = evaluate_subdomain(&config, &record, None, None, HashMap::new()).await;
            assert!(
                !result.fingerprints.is_empty(),
                "expected provider match for {}",
                target
            );
            assert_eq!(
                result.vulnerable, expected_vuln,
                "dangling CNAME {} vulnerable mismatch",
                target
            );
            assert_eq!(result.cname.as_deref(), Some(target));
            assert_eq!(
                result.provider.as_ref().map(|p| p.id.as_str()),
                Some(match target {
                    "foo.herokuapp.com" => "heroku",
                    "foo.s3.amazonaws.com" => "aws_s3",
                    _ => "fastly",
                })
            );
        }
    }

    #[tokio::test]
    async fn test_ns_evidence_downgraded_and_not_vulnerable() {
        let config = test_config();
        let mut record = record_with_cname("example.com", "");
        record.cname_records.clear();
        record.ns_records = vec!["ns1.digitalocean.com".to_string()];
        let result = evaluate_subdomain(&config, &record, None, None, HashMap::new()).await;
        assert_eq!(result.fingerprints.len(), 1);
        assert_eq!(result.fingerprints[0].confidence, ConfidenceLevel::Medium);
        assert!(
            !result.vulnerable,
            "NS-only evidence must not mark vulnerable"
        );
        assert_eq!(
            result.provider.as_ref().map(|p| p.id.as_str()),
            Some("digitalocean")
        );
    }
}
