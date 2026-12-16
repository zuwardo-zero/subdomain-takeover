//! Certificate Transparency log enumeration

use crate::Config;
use anyhow::Result;
use reqwest::Client;
use serde::Deserialize;
use std::collections::HashSet;
use std::time::{Duration, Instant};
use tracing::{debug, warn};

/// Hard cap on any CT log response body (prevents unbounded memory use).
const MAX_CT_RESPONSE_BYTES: usize = 16 * 1024 * 1024;

#[derive(Deserialize, Debug)]
#[allow(dead_code)]
struct CrtShEntry {
    #[serde(rename = "name_value")]
    name_value: String,
    #[serde(rename = "issuer_ca_id")]
    issuer_ca_id: Option<i64>,
    #[serde(rename = "issuer_name")]
    issuer_name: Option<String>,
    #[serde(rename = "min_cert_id")]
    min_cert_id: Option<i64>,
    #[serde(rename = "min_entry_timestamp")]
    min_entry_timestamp: Option<String>,
    #[serde(rename = "not_after")]
    not_after: Option<String>,
    #[serde(rename = "not_before")]
    not_before: Option<String>,
}

/// Minimum spacing between CT log requests for a given requests-per-second
/// setting. 0 disables pacing.
fn request_interval(rate_limit: u32) -> Duration {
    if rate_limit == 0 {
        Duration::ZERO
    } else {
        Duration::from_secs_f64(1.0 / rate_limit as f64)
    }
}

/// Wait until at least `interval` has elapsed since the previous request.
async fn pace_request(last_request: &mut Option<Instant>, interval: Duration) {
    if interval.is_zero() {
        return;
    }
    if let Some(previous) = *last_request {
        let elapsed = previous.elapsed();
        if elapsed < interval {
            tokio::time::sleep(interval - elapsed).await;
        }
    }
    *last_request = Some(Instant::now());
}

/// Read a response body as text, streaming chunks with a hard byte cap.
async fn read_text_limited(mut response: reqwest::Response, limit: usize) -> Result<String> {
    if let Some(len) = response.content_length()
        && len > limit as u64
    {
        anyhow::bail!(
            "response body too large (Content-Length {} exceeds {} bytes)",
            len,
            limit
        );
    }

    let mut buf: Vec<u8> = Vec::with_capacity(8192.min(limit));
    while let Some(chunk) = response.chunk().await? {
        if buf.len().saturating_add(chunk.len()) > limit {
            anyhow::bail!("response body exceeded {} byte limit", limit);
        }
        buf.extend_from_slice(&chunk);
    }
    String::from_utf8(buf).map_err(|e| anyhow::anyhow!("response is not valid UTF-8: {}", e))
}

/// Percent-encode a value for safe use in a URL query string. Unreserved
/// characters (RFC 3986) are kept as-is; everything else is %XX uppercase.
pub fn url_encode(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for byte in input.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            out.push(byte as char);
        } else {
            out.push_str(&format!("%{:02X}", byte));
        }
    }
    out
}

/// Enumerate subdomains from Certificate Transparency logs via crt.sh
pub async fn enumerate(config: &Config) -> Result<Vec<String>> {
    config.validate()?;
    let client = build_client(config)?;
    let mut subdomains = HashSet::new();
    let interval = request_interval(config.ct_rate_limit);
    let mut last_request: Option<Instant> = None;

    // Each source is best-effort: a failure from one must not abort the scan.
    // Requests are paced according to --ct-rate-limit.
    pace_request(&mut last_request, interval).await;
    match query_crt_sh(&client, &config.domain, config.timeout).await {
        Ok(subs) => subdomains.extend(subs),
        Err(e) => warn!("crt.sh query failed (continuing with other sources): {}", e),
    }

    // Secondary source: CertSpotter
    pace_request(&mut last_request, interval).await;
    match query_certspotter(&client, &config.domain).await {
        Ok(subs) => subdomains.extend(subs),
        Err(e) => warn!("CertSpotter query failed (continuing): {}", e),
    }

    // Tertiary source: URLScan.io
    pace_request(&mut last_request, interval).await;
    match query_urlscan(&client, &config.domain).await {
        Ok(subs) => subdomains.extend(subs),
        Err(e) => warn!("URLScan.io query failed (continuing): {}", e),
    }

    Ok(subdomains.into_iter().collect())
}

fn build_client(config: &Config) -> Result<Client> {
    let client = Client::builder()
        .timeout(Duration::from_secs(config.timeout))
        .user_agent("subdomain-takeover/0.1.0 (Security Research)")
        .gzip(true)
        .brotli(true)
        .deflate(true)
        .build()?;
    Ok(client)
}

async fn query_crt_sh(client: &Client, domain: &str, timeout_secs: u64) -> Result<Vec<String>> {
    let query = url_encode(&format!("%.{}", domain));
    let url = format!("https://crt.sh/?q={}&output=json", query);
    debug!("Querying crt.sh: {}", url);

    // crt.sh is frequently slow - allow a longer timeout than the global one
    let response = client
        .get(&url)
        .timeout(Duration::from_secs(timeout_secs.max(60)))
        .send()
        .await?;

    if !response.status().is_success() {
        warn!("crt.sh returned status: {}", response.status());
        return Ok(Vec::new());
    }

    let text = read_text_limited(response, MAX_CT_RESPONSE_BYTES).await?;
    if text.trim().is_empty() || text.trim() == "[]" {
        return Ok(Vec::new());
    }

    let entries: Vec<CrtShEntry> = match serde_json::from_str(&text) {
        Ok(entries) => entries,
        Err(e) => {
            warn!("Failed to parse crt.sh response: {}", e);
            return Ok(Vec::new());
        }
    };

    let mut subdomains = Vec::new();
    for entry in entries {
        // name_value can contain multiple subdomains separated by newlines
        for name in entry.name_value.split('\n') {
            let name = name.trim();
            if name.is_empty() {
                continue;
            }

            // Remove wildcard prefix
            let name = name.strip_prefix("*.").unwrap_or(name);

            // Validate it's a subdomain of our target
            if is_subdomain_of(name, domain) {
                subdomains.push(name.to_string());
            }
        }
    }

    debug!(
        "crt.sh returned {} subdomains for {}",
        subdomains.len(),
        domain
    );
    Ok(subdomains)
}

/// Check if a domain is a subdomain of the target domain
fn is_subdomain_of(subdomain: &str, target_domain: &str) -> bool {
    let subdomain = subdomain.to_lowercase();
    let target_domain = target_domain.to_lowercase();

    // Exact match
    if subdomain == target_domain {
        return true;
    }

    // Subdomain match (must end with .target_domain)
    subdomain.ends_with(&format!(".{}", target_domain))
}

/// Query CertSpotter API (alternative CT log source)
async fn query_certspotter(client: &Client, domain: &str) -> Result<Vec<String>> {
    // Optional API key from environment. The key is sent only in the
    // Authorization header - never in the URL (which could be logged).
    let api_key = std::env::var("CERTSPOTTER_API_KEY")
        .ok()
        .filter(|k| !k.is_empty());

    let url = format!(
        "https://api.certspotter.com/v1/issuances?domain={}&include_subdomains=true&expand=dns_names",
        url_encode(domain)
    );

    debug!("Querying CertSpotter: {}", url);

    let mut request = client.get(&url);
    if let Some(key) = api_key {
        request = request.header("Authorization", format!("Bearer {}", key));
    }

    let response = request.send().await?;

    if !response.status().is_success() {
        warn!("CertSpotter returned status: {}", response.status());
        return Ok(Vec::new());
    }

    let text = read_text_limited(response, MAX_CT_RESPONSE_BYTES).await?;
    #[derive(Deserialize)]
    struct CertSpotterEntry {
        dns_names: Vec<String>,
    }

    let entries: Vec<CertSpotterEntry> = match serde_json::from_str(&text) {
        Ok(entries) => entries,
        Err(e) => {
            warn!("Failed to parse CertSpotter response: {}", e);
            return Ok(Vec::new());
        }
    };

    let mut subdomains = Vec::new();
    for entry in entries {
        for name in entry.dns_names {
            let name = name.strip_prefix("*.").unwrap_or(&name);
            if is_subdomain_of(name, domain) {
                subdomains.push(name.to_string());
            }
        }
    }

    debug!(
        "CertSpotter returned {} subdomains for {}",
        subdomains.len(),
        domain
    );
    Ok(subdomains)
}

/// Query URLScan.io for subdomains (passive DNS)
async fn query_urlscan(client: &Client, domain: &str) -> Result<Vec<String>> {
    // Optional API key from environment
    let api_key = std::env::var("URLSCAN_API_KEY")
        .ok()
        .filter(|k| !k.is_empty());

    let url = format!(
        "https://urlscan.io/api/v1/search/?q={}",
        url_encode(&format!("domain:{}", domain))
    );

    debug!("Querying URLScan: {}", url);

    let mut request = client.get(&url);
    if let Some(key) = api_key {
        request = request.header("API-Key", key);
    }

    let response = request.send().await?;

    if !response.status().is_success() {
        warn!("URLScan returned status: {}", response.status());
        return Ok(Vec::new());
    }

    // Bound the response size before parsing JSON
    let text = read_text_limited(response, MAX_CT_RESPONSE_BYTES).await?;

    #[derive(Deserialize)]
    struct UrlScanResponse {
        results: Vec<UrlScanResult>,
    }

    #[derive(Deserialize)]
    struct UrlScanResult {
        page: UrlScanPage,
    }

    #[derive(Deserialize)]
    struct UrlScanPage {
        domain: String,
    }

    let data: UrlScanResponse = match serde_json::from_str(&text) {
        Ok(data) => data,
        Err(e) => {
            warn!("Failed to parse URLScan response: {}", e);
            return Ok(Vec::new());
        }
    };

    let mut subdomains = Vec::new();
    for result in data.results {
        if is_subdomain_of(&result.page.domain, domain) {
            subdomains.push(result.page.domain);
        }
    }

    debug!(
        "URLScan returned {} subdomains for {}",
        subdomains.len(),
        domain
    );
    Ok(subdomains)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_is_subdomain_of() {
        assert!(is_subdomain_of("example.com", "example.com"));
        assert!(is_subdomain_of("www.example.com", "example.com"));
        assert!(is_subdomain_of("api.v2.example.com", "example.com"));
        assert!(is_subdomain_of("sub.example.com", "example.com"));
        assert!(!is_subdomain_of("example.com.evil.com", "example.com"));
        assert!(!is_subdomain_of("evil.com", "example.com"));
        assert!(!is_subdomain_of("example.org", "example.com"));
    }

    #[test]
    fn test_url_encode() {
        assert_eq!(url_encode("example.com"), "example.com");
        assert_eq!(url_encode("bad domain"), "bad%20domain");
        assert_eq!(url_encode("%.example.com"), "%25.example.com");
        assert_eq!(url_encode("a/b?c=d&e#f"), "a%2Fb%3Fc%3Dd%26e%23f");
        assert_eq!(url_encode("domain:example.com"), "domain%3Aexample.com");
    }

    #[test]
    fn test_request_interval() {
        assert_eq!(request_interval(0), Duration::ZERO);
        assert_eq!(request_interval(10), Duration::from_millis(100));
        assert_eq!(request_interval(2), Duration::from_secs(1) / 2);
        assert_eq!(request_interval(1), Duration::from_secs(1));
    }
}
