//! DNS resolution with CNAME tracking

use crate::{Config, models::Subdomain};
use anyhow::Result;
use dashmap::DashMap;
use indicatif::ProgressBar;
use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use tokio::sync::Semaphore;
use tokio::task::JoinSet;
use tracing::debug;
use trust_dns_proto::rr::{RData, RecordType};
use trust_dns_resolver::TokioAsyncResolver;
use trust_dns_resolver::config::{ResolverConfig, ResolverOpts};

/// Resolve all subdomains and extract DNS records including CNAMEs
pub async fn resolve_all(config: &Config, subdomains: &[String]) -> Result<Vec<Subdomain>> {
    resolve_all_with_progress(config, subdomains, None).await
}

/// Resolve all subdomains with optional progress bar
pub async fn resolve_all_with_progress(
    config: &Config,
    subdomains: &[String],
    progress: Option<ProgressBar>,
) -> Result<Vec<Subdomain>> {
    Ok(resolve_all_with_stats(config, subdomains, progress)
        .await?
        .0)
}

/// Resolve all subdomains, also returning the number of DNS queries issued.
/// Used by the benchmark command to report real query counts instead of a
/// hard-coded per-subdomain estimate.
pub async fn resolve_all_with_stats(
    config: &Config,
    subdomains: &[String],
    progress: Option<ProgressBar>,
) -> Result<(Vec<Subdomain>, usize)> {
    config.validate()?;
    let resolver = build_resolver(config)?;
    let query_count = Arc::new(AtomicUsize::new(0));

    // Detect wildcard DNS (5 probes x A/AAAA + CNAME/MX/TXT/NS, see detect_wildcard_dns)
    let wildcard = detect_wildcard_dns(&resolver, &config.domain).await;
    query_count.fetch_add(30, Ordering::Relaxed);
    if !wildcard.is_empty() && !config.silent {
        eprintln!(
            "[!] Wildcard DNS detected for {}: {} IP(s), {} CNAME, {} MX, {} TXT, {} NS",
            config.domain,
            wildcard.ips.len(),
            wildcard.cnames.len(),
            wildcard.mx.len(),
            wildcard.txt.len(),
            wildcard.ns.len()
        );
    }

    let results = Arc::new(DashMap::new());
    let semaphore = Arc::new(Semaphore::new(config.concurrency));
    let mut set = JoinSet::new();

    for subdomain in subdomains {
        // Acquire before spawning so the number of live tasks is bounded by
        // the configured concurrency instead of one task per input name.
        let permit = semaphore.clone().acquire_owned().await?;

        let subdomain = subdomain.clone();
        let resolver = resolver.clone();
        let results = results.clone();
        let wildcard = wildcard.clone();
        let progress = progress.clone();
        let query_count = query_count.clone();

        set.spawn(async move {
            match resolve_subdomain(&resolver, &subdomain, &wildcard, &query_count).await {
                Ok(record) => {
                    // Drop dead names (NXDOMAIN with no DNS data at all) so
                    // they are not reported as resolved/checked subdomains.
                    if has_dns_data(&record) {
                        results.insert(subdomain, record);
                    } else {
                        debug!("No DNS data for {} (skipping)", subdomain);
                    }
                }
                Err(e) => {
                    debug!("Failed to resolve {}: {}", subdomain, e);
                }
            }
            if let Some(pb) = progress {
                pb.inc(1);
            }
            drop(permit);
        });

        // Reap completed tasks as we go to keep JoinSet memory bounded.
        while let Some(joined) = set.try_join_next() {
            joined?;
        }
    }

    // Wait for all remaining tasks
    while let Some(joined) = set.join_next().await {
        joined?;
    }

    // Convert to sorted vector
    let mut result: Vec<Subdomain> = results.iter().map(|r| r.value().clone()).collect();
    result.sort_by(|a, b| a.name.cmp(&b.name));

    Ok((result, query_count.load(Ordering::Relaxed)))
}

/// Returns true when a record has at least one piece of DNS data worth
/// reporting. A name that returned NXDOMAIN or no records has no data.
pub fn has_dns_data(record: &Subdomain) -> bool {
    !record.a_records.is_empty()
        || !record.aaaa_records.is_empty()
        || !record.cname_records.is_empty()
        || !record.txt_records.is_empty()
        || !record.ns_records.is_empty()
        || !record.mx_records.is_empty()
        || !record.dangling_cnames.is_empty()
}

/// Wildcard DNS answers observed for random non-existent subdomains.
/// A record value is treated as wildcard only when the exact same response
/// signature appears for multiple independent random labels.
#[derive(Debug, Clone, Default)]
pub struct WildcardDns {
    pub ips: Vec<std::net::IpAddr>,
    pub cnames: Vec<String>,
    pub mx: Vec<String>,
    pub txt: Vec<String>,
    pub ns: Vec<String>,
}

impl WildcardDns {
    pub fn is_empty(&self) -> bool {
        self.ips.is_empty()
            && self.cnames.is_empty()
            && self.mx.is_empty()
            && self.txt.is_empty()
            && self.ns.is_empty()
    }
}

const WILDCARD_PROBES: usize = 5;
const WILDCARD_MIN_MATCHES: usize = 2;

fn normalize_host(host: &str) -> String {
    host.trim().trim_end_matches('.').to_lowercase()
}

/// Canonical MX string used both for wildcard signature comparison and
/// filtering stored MX records.
pub fn normalize_mx(preference: u16, exchange: &str) -> String {
    format!("{} {}", preference, normalize_host(exchange))
}

fn format_mx_rdata(mx: &trust_dns_proto::rr::rdata::MX) -> String {
    normalize_mx(mx.preference(), &mx.exchange().to_string())
}

/// Keep values from response signatures that appear identically in at least
/// `min_matches` probes. Sorting/deduping each probe's values means an exact
/// whole-signature match is required (not just any overlapping value), so
/// legitimately distinct records per label are not misclassified as wildcard.
fn repeated_signature_values<T: Eq + std::hash::Hash + Ord + Clone>(
    probes: &[Vec<T>],
    min_matches: usize,
) -> Vec<T> {
    let mut counts: HashMap<Vec<T>, usize> = HashMap::new();
    for probe in probes {
        let mut signature = probe.clone();
        signature.sort();
        signature.dedup();
        if signature.is_empty() {
            continue;
        }
        *counts.entry(signature).or_default() += 1;
    }
    let mut values: HashSet<T> = HashSet::new();
    for (signature, count) in counts {
        if count >= min_matches {
            values.extend(signature);
        }
    }
    values.into_iter().collect()
}

/// Returns true when all CNAME targets in `cnames` are wildcard targets.
#[cfg(test)]
fn cname_targets_are_wildcard(cnames: &[String], wildcard_cnames: &[String]) -> bool {
    if cnames.is_empty() {
        return false;
    }
    let wildcard_set: HashSet<String> = wildcard_cnames.iter().map(|c| normalize_host(c)).collect();
    cnames
        .iter()
        .all(|c| wildcard_set.contains(&normalize_host(c)))
}

/// Detect wildcard DNS (A/AAAA, CNAME, MX, TXT, NS) by querying random
/// non-existent subdomains. Probes run concurrently so detection adds minimal
/// latency.
pub async fn detect_wildcard_dns(resolver: &Arc<TokioAsyncResolver>, domain: &str) -> WildcardDns {
    let mut probes = JoinSet::new();
    for _ in 0..WILDCARD_PROBES {
        let resolver = resolver.clone();
        let random_sub = format!("{}.{}", rand::random::<u64>(), domain);
        probes.spawn(async move {
            let (ip_result, cname_result, mx_result, txt_result, ns_result) = tokio::join!(
                resolver.lookup_ip(&random_sub),
                resolver.lookup(&random_sub, RecordType::CNAME),
                resolver.lookup(&random_sub, RecordType::MX),
                resolver.lookup(&random_sub, RecordType::TXT),
                resolver.lookup(&random_sub, RecordType::NS),
            );
            let ips: Vec<std::net::IpAddr> = ip_result
                .map(|lookup| lookup.iter().collect())
                .unwrap_or_default();
            let cnames: Vec<String> = cname_result
                .map(|response| {
                    response
                        .records()
                        .iter()
                        .filter_map(|r| match r.data() {
                            Some(RData::CNAME(cname)) => Some(normalize_host(&cname.to_string())),
                            _ => None,
                        })
                        .collect()
                })
                .unwrap_or_default();
            let mx: Vec<String> = mx_result
                .map(|response| {
                    response
                        .records()
                        .iter()
                        .filter_map(|r| match r.data() {
                            Some(RData::MX(record)) => Some(format_mx_rdata(record)),
                            _ => None,
                        })
                        .collect()
                })
                .unwrap_or_default();
            let txt: Vec<String> = txt_result
                .map(|response| {
                    response
                        .records()
                        .iter()
                        .filter_map(|r| match r.data() {
                            Some(RData::TXT(txt)) => Some(
                                txt.iter()
                                    .map(|part| String::from_utf8_lossy(part).to_string())
                                    .collect::<Vec<_>>()
                                    .join(""),
                            ),
                            _ => None,
                        })
                        .collect()
                })
                .unwrap_or_default();
            let ns: Vec<String> = ns_result
                .map(|response| {
                    response
                        .records()
                        .iter()
                        .filter_map(|r| match r.data() {
                            Some(RData::NS(ns)) => Some(normalize_host(&ns.to_string())),
                            _ => None,
                        })
                        .collect()
                })
                .unwrap_or_default();
            (ips, cnames, mx, txt, ns)
        });
    }

    let mut ip_probes = Vec::new();
    let mut cname_probes = Vec::new();
    let mut mx_probes = Vec::new();
    let mut txt_probes = Vec::new();
    let mut ns_probes = Vec::new();
    while let Some(result) = probes.join_next().await {
        if let Ok((ips, cnames, mx, txt, ns)) = result {
            ip_probes.push(ips);
            cname_probes.push(cnames);
            mx_probes.push(mx);
            txt_probes.push(txt);
            ns_probes.push(ns);
        }
    }

    WildcardDns {
        ips: repeated_signature_values(&ip_probes, WILDCARD_MIN_MATCHES),
        cnames: repeated_signature_values(&cname_probes, WILDCARD_MIN_MATCHES),
        mx: repeated_signature_values(&mx_probes, WILDCARD_MIN_MATCHES),
        txt: repeated_signature_values(&txt_probes, WILDCARD_MIN_MATCHES),
        ns: repeated_signature_values(&ns_probes, WILDCARD_MIN_MATCHES),
    }
}

/// Compatibility helper returning only wildcard IPs.
pub async fn detect_wildcard(
    resolver: &Arc<TokioAsyncResolver>,
    domain: &str,
) -> Vec<std::net::IpAddr> {
    detect_wildcard_dns(resolver, domain).await.ips
}

/// Parse a resolver specification into a `SocketAddr`.
///
/// Accepts:
/// - bare IPv4 (`8.8.8.8`) -> port 53
/// - bare IPv6 (`::1`) -> port 53
/// - `host:port` (`1.1.1.1:5353`, `dns.example.com:53`)
/// - bracketed IPv6 (`[::1]:53`)
pub fn parse_resolver_addr(input: &str) -> Result<std::net::SocketAddr> {
    use std::net::{IpAddr, SocketAddr, ToSocketAddrs};

    let input = input.trim();
    anyhow::ensure!(!input.is_empty(), "resolver address is empty");

    if let Ok(addr) = input.parse::<SocketAddr>() {
        anyhow::ensure!(addr.port() > 0, "resolver port must be greater than 0");
        return Ok(addr);
    }
    if let Ok(ip) = input.parse::<IpAddr>() {
        return Ok(SocketAddr::new(ip, 53));
    }
    if let Some(inner) = input.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        if let Ok(ip) = inner.parse::<IpAddr>() {
            return Ok(SocketAddr::new(ip, 53));
        }
        anyhow::bail!("invalid bracketed resolver address '{}'", input);
    }

    let (host, port) = match input.rsplit_once(':') {
        Some((host, port)) if !host.is_empty() && !host.contains(':') => {
            let port: u16 = port
                .parse()
                .map_err(|_| anyhow::anyhow!("invalid port in resolver '{}'", input))?;
            anyhow::ensure!(port > 0, "resolver port must be greater than 0");
            (host, port)
        }
        Some(_) => anyhow::bail!("invalid resolver address '{}'", input),
        None => (input, 53u16),
    };

    let mut addrs = (host, port)
        .to_socket_addrs()
        .map_err(|e| anyhow::anyhow!("failed to resolve nameserver '{}': {}", host, e))?;
    addrs
        .next()
        .ok_or_else(|| anyhow::anyhow!("nameserver '{}' resolved to no addresses", host))
}

/// Build the shared resolver used by resolution and brute-force phases.
pub(crate) fn build_resolver(config: &Config) -> Result<Arc<TokioAsyncResolver>> {
    let resolver_config = if config.resolver != "default" {
        use trust_dns_resolver::config::{NameServerConfig, Protocol};

        let addr = parse_resolver_addr(&config.resolver)?;
        let ns_config = NameServerConfig {
            socket_addr: addr,
            protocol: Protocol::Udp,
            tls_dns_name: None,
            trust_negative_responses: false,
            bind_addr: None,
        };
        ResolverConfig::from_parts(None, vec![], vec![ns_config])
    } else {
        ResolverConfig::default()
    };

    let mut resolver_opts = ResolverOpts::default();
    resolver_opts.attempts = config.dns_attempts;
    resolver_opts.timeout = std::time::Duration::from_secs(config.dns_timeout);

    let resolver = TokioAsyncResolver::tokio(resolver_config, resolver_opts);
    Ok(Arc::new(resolver))
}

/// Classification of a failed lookup for a CNAME target.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DanglingReason {
    /// Target does not exist (NXDOMAIN) - strong dangling evidence.
    NxDomain,
    /// Target exists but has no address records (NODATA).
    NoData,
    /// Authoritative server failure (SERVFAIL) - transient, weak evidence.
    ServerFailure,
    /// Lookup timed out - transient, weak evidence.
    Timeout,
}

/// Classify a resolver error as potential dangling evidence.
pub fn classify_dangling_error(
    err: &trust_dns_resolver::error::ResolveError,
) -> Option<DanglingReason> {
    use trust_dns_proto::op::ResponseCode;
    use trust_dns_resolver::error::ResolveErrorKind;
    match err.kind() {
        ResolveErrorKind::NoRecordsFound { response_code, .. } => match response_code {
            ResponseCode::NXDomain => Some(DanglingReason::NxDomain),
            ResponseCode::NoError => Some(DanglingReason::NoData),
            ResponseCode::ServFail => Some(DanglingReason::ServerFailure),
            _ => None,
        },
        ResolveErrorKind::Timeout => Some(DanglingReason::Timeout),
        _ => None,
    }
}

/// True when a failure reason is strong enough to report a dangling CNAME.
/// NXDOMAIN always qualifies. NODATA qualifies only for provider hostnames
/// (checked by the caller). SERVFAIL/timeouts are deliberately not treated as
/// dangling because a transient resolver outage would otherwise create false
/// positives; they are logged for diagnostics instead.
fn is_confirmed_dangling(reason: DanglingReason) -> bool {
    matches!(reason, DanglingReason::NxDomain)
}

async fn resolve_subdomain(
    resolver: &Arc<TokioAsyncResolver>,
    subdomain: &str,
    wildcard: &WildcardDns,
    query_count: &Arc<AtomicUsize>,
) -> Result<Subdomain> {
    let mut record = Subdomain {
        name: subdomain.to_string(),
        a_records: Vec::new(),
        aaaa_records: Vec::new(),
        cname_records: Vec::new(),
        txt_records: Vec::new(),
        ns_records: Vec::new(),
        mx_records: Vec::new(),
        dangling_cnames: Vec::new(),
    };

    // Run the independent record lookups concurrently - cuts per-subdomain
    // latency from the sum of all queries to the slowest single query
    query_count.fetch_add(5, Ordering::Relaxed);
    let (ip_result, cname_result, txt_result, ns_result, mx_result) = tokio::join!(
        resolver.lookup_ip(subdomain),
        resolver.lookup(subdomain, RecordType::CNAME),
        resolver.lookup(subdomain, RecordType::TXT),
        resolver.lookup(subdomain, RecordType::NS),
        resolver.lookup(subdomain, RecordType::MX),
    );

    // A / AAAA records
    if let Ok(lookup) = ip_result {
        for ip in lookup.iter() {
            // Skip wildcard responses
            if wildcard.ips.contains(&ip) {
                continue;
            }
            if ip.is_ipv4() {
                record.a_records.push(ip);
            } else {
                record.aaaa_records.push(ip);
            }
        }
    }

    // CNAME records (filter wildcard CNAME targets)
    if let Ok(response) = cname_result {
        let wildcard_cnames: HashSet<String> =
            wildcard.cnames.iter().map(|c| normalize_host(c)).collect();
        for record_data in response.records() {
            if let Some(RData::CNAME(cname)) = record_data.data() {
                let target = cname.to_string();
                if !wildcard_cnames.contains(&normalize_host(&target)) {
                    record.cname_records.push(target);
                }
            }
        }
    }

    // TXT records (filter wildcard TXT values; join multi-chunk TXT like probes)
    if let Ok(response) = txt_result {
        let wildcard_txt: HashSet<String> = wildcard.txt.iter().cloned().collect();
        for record_data in response.records() {
            if let Some(RData::TXT(txt)) = record_data.data() {
                let value = txt
                    .iter()
                    .map(|part| String::from_utf8_lossy(part).to_string())
                    .collect::<Vec<_>>()
                    .join("");
                if !wildcard_txt.contains(&value) {
                    record.txt_records.push(value);
                }
            }
        }
    }

    // NS records (filter wildcard NS targets)
    if let Ok(response) = ns_result {
        let wildcard_ns: HashSet<String> = wildcard.ns.iter().map(|n| normalize_host(n)).collect();
        for record_data in response.records() {
            if let Some(RData::NS(ns)) = record_data.data() {
                let value = ns.to_string();
                if !wildcard_ns.contains(&normalize_host(&value)) {
                    record.ns_records.push(value);
                }
            }
        }
    }

    // MX records (canonical form, filter wildcard MX records)
    if let Ok(response) = mx_result {
        let wildcard_mx: HashSet<String> = wildcard.mx.iter().cloned().collect();
        for record_data in response.records() {
            if let Some(RData::MX(mx)) = record_data.data() {
                let value = format_mx_rdata(mx);
                if !wildcard_mx.contains(&value) {
                    record.mx_records.push(value);
                }
            }
        }
    }

    // Follow CNAME chain if present
    for initial_cname in record.cname_records.clone() {
        let mut current_cname = initial_cname;
        let mut visited = std::collections::HashSet::new();
        visited.insert(current_cname.clone());

        // Limit CNAME chain following to prevent loops
        for _ in 0..10 {
            query_count.fetch_add(1, Ordering::Relaxed);
            if let Ok(response) = resolver.lookup(&current_cname, RecordType::CNAME).await {
                let mut found_next = false;
                for record_data in response.records() {
                    if let Some(RData::CNAME(cname)) = record_data.data() {
                        let next = cname.to_string();
                        if visited.insert(next.clone()) {
                            record.cname_records.push(next.clone());
                            current_cname = next;
                            found_next = true;
                        }
                        break;
                    }
                }
                if !found_next {
                    break;
                }
            } else {
                break;
            }
        }
    }

    // Detect dangling CNAME targets across the whole chain (not just the last
    // entry). A CNAME whose target no longer resolves is the classic
    // subdomain takeover scenario.
    let mut checked_targets = std::collections::HashSet::new();
    for target in record.cname_records.clone() {
        if target.is_empty() || !checked_targets.insert(target.to_lowercase()) {
            continue;
        }
        query_count.fetch_add(1, Ordering::Relaxed);
        match resolver.lookup_ip(&target).await {
            Ok(_) => {}
            Err(e) => {
                if let Some(reason) = classify_dangling_error(&e) {
                    let provider_target = !crate::fingerprints::match_cname(&target).is_empty();
                    if is_confirmed_dangling(reason) {
                        record.dangling_cnames.push(target);
                    } else if reason == DanglingReason::NoData && provider_target {
                        // Provider endpoint exists but has no address records:
                        // suspicious, recorded only for known provider hosts.
                        debug!("CNAME target {} has no address records (NODATA)", target);
                        record.dangling_cnames.push(target);
                    } else {
                        debug!(
                            "CNAME target {} lookup failed ({:?}); not marking dangling",
                            target, reason
                        );
                    }
                }
            }
        }
    }

    debug!(
        "Resolved {}: A={}, AAAA={}, CNAME={}, dangling={}",
        subdomain,
        record.a_records.len(),
        record.aaaa_records.len(),
        record.cname_records.len(),
        record.dangling_cnames.len()
    );
    Ok(record)
}

/// Check if a subdomain has a CNAME pointing to a known cloud provider,
/// A/AAAA records inside a provider's IP ranges, or a dangling/NS-based match
pub fn has_cloud_cname(record: &Subdomain) -> bool {
    use crate::fingerprints::{check_nxdomain, match_a_records, match_cname};

    // Check CNAME records
    for cname in &record.cname_records {
        let matches = match_cname(cname);
        if !matches.is_empty() {
            return true;
        }
    }

    // Check A/AAAA records
    let all_ips: Vec<std::net::IpAddr> = record
        .a_records
        .iter()
        .chain(record.aaaa_records.iter())
        .cloned()
        .collect();
    if !all_ips.is_empty() {
        let a_matches = match_a_records(&all_ips);
        if !a_matches.is_empty() {
            return true;
        }
    }

    // Check dangling CNAMEs / NS-based takeover
    let nxdomain_matches = check_nxdomain(record);
    if !nxdomain_matches.is_empty() {
        return true;
    }

    false
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_config() -> Config {
        Config {
            domain: "example.com".to_string(),
            output: "test.json".into(),
            ct_logs: true,
            brute_force: true,
            wordlist: None,
            concurrency: 100,
            http_concurrency: 50,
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

    #[test]
    fn test_build_resolver() {
        let config = test_config();
        let resolver = build_resolver(&config);
        assert!(resolver.is_ok());
    }

    #[test]
    fn test_parse_resolver_addr() {
        use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

        // Bare IPv4 gets default port 53
        assert_eq!(
            parse_resolver_addr("1.1.1.1").unwrap(),
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 53)
        );
        // Explicit host:port is not double-suffixed
        assert_eq!(
            parse_resolver_addr("1.1.1.1:5353").unwrap(),
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 5353)
        );
        // Bare IPv6 gets default port 53
        assert_eq!(
            parse_resolver_addr("::1").unwrap(),
            SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 53)
        );
        // Bracketed IPv6 with port
        assert_eq!(
            parse_resolver_addr("[::1]:5353").unwrap(),
            SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 5353)
        );
        // Invalid inputs are rejected clearly
        assert!(parse_resolver_addr("").is_err());
        assert!(parse_resolver_addr("1.1.1.1:notaport").is_err());
        assert!(parse_resolver_addr("1.1.1.1:0").is_err());
    }

    #[test]
    fn test_zero_config_rejected() {
        let mut config = test_config();
        config.concurrency = 0;
        assert!(config.validate().is_err());
        config.concurrency = 10;
        config.http_concurrency = 0;
        assert!(config.validate().is_err());
        config.http_concurrency = 10;
        assert!(config.validate().is_ok());
    }

    #[test]
    fn test_cname_targets_are_wildcard() {
        let wildcard = vec!["wild.example.com".to_string()];
        assert!(cname_targets_are_wildcard(
            &["WILD.example.com.".to_string()],
            &wildcard
        ));
        assert!(!cname_targets_are_wildcard(&[], &wildcard));
        assert!(!cname_targets_are_wildcard(
            &["real.example.com".to_string()],
            &wildcard
        ));
        assert!(!cname_targets_are_wildcard(
            &[
                "wild.example.com".to_string(),
                "real.example.com".to_string()
            ],
            &wildcard
        ));
        assert!(WildcardDns::default().is_empty());
        assert!(
            !WildcardDns {
                ips: vec![],
                cnames: vec!["x.example.com".into()],
                ..Default::default()
            }
            .is_empty()
        );
    }

    #[test]
    fn test_repeated_signature_values_requires_multiple_probes() {
        // Same MX signature across multiple probes -> wildcard
        let probes = vec![
            vec!["10 mail.protection.outlook.com".to_string()],
            vec!["10 mail.protection.outlook.com".to_string()],
            vec!["10 mail.protection.outlook.com".to_string()],
            vec![],
            vec![],
        ];
        let values = repeated_signature_values(&probes, WILDCARD_MIN_MATCHES);
        assert_eq!(values, vec!["10 mail.protection.outlook.com".to_string()]);

        // Different MX per probe (legitimate distinct records) -> not wildcard
        let distinct = vec![
            vec!["10 mx1.example.com".to_string()],
            vec!["10 mx2.example.com".to_string()],
            vec!["10 mx3.example.com".to_string()],
            vec!["10 mx4.example.com".to_string()],
            vec!["10 mx5.example.com".to_string()],
        ];
        assert!(repeated_signature_values(&distinct, WILDCARD_MIN_MATCHES).is_empty());

        // A single occurrence is not enough to classify as wildcard
        let once = vec![vec!["10 mx1.example.com".to_string()], vec![], vec![]];
        assert!(repeated_signature_values(&once, WILDCARD_MIN_MATCHES).is_empty());
        assert_eq!(
            normalize_mx(10, "Mail.Protection.Outlook.com."),
            "10 mail.protection.outlook.com"
        );
    }

    #[test]
    fn test_has_dns_data_drops_dead_records() {
        let mut record = Subdomain {
            name: "dead.example.com".into(),
            a_records: vec![],
            aaaa_records: vec![],
            cname_records: vec![],
            txt_records: vec![],
            ns_records: vec![],
            mx_records: vec![],
            dangling_cnames: vec![],
        };
        assert!(!has_dns_data(&record));
        record.cname_records.push("dead.herokuapp.com".into());
        assert!(has_dns_data(&record));
    }
}
