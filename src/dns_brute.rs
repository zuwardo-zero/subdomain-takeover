//! DNS brute force enumeration

use crate::{Config, wordlists};
use anyhow::Result;
use dashmap::DashSet;
use std::collections::HashSet;
use std::sync::Arc;
use tokio::sync::Semaphore;
use tokio::task::JoinSet;
use tracing::{debug, info};
use trust_dns_resolver::TokioAsyncResolver;

/// Default upper bound on generated permutation candidates.
pub const DEFAULT_MAX_PERMUTATIONS: usize = 100_000;

/// Enumerate subdomains via DNS brute force
pub async fn enumerate(config: &Config) -> Result<Vec<String>> {
    config.validate()?;
    let wordlist = load_wordlist(config)?;
    info!("Loaded {} words for brute force", wordlist.len());

    // Build resolver once (respects custom resolver config)
    let resolver = crate::dns_resolver::build_resolver(config)?;

    // Detect wildcard DNS so brute-force noise (*.domain resolving for every
    // word) is filtered instead of producing thousands of fake hits
    let wildcard = crate::dns_resolver::detect_wildcard_dns(&resolver, &config.domain).await;
    if !wildcard.is_empty() && !config.silent {
        eprintln!(
            "[!] Wildcard DNS detected for {} - brute force results filtered",
            config.domain
        );
    }

    let subdomains = Arc::new(DashSet::new());
    let semaphore = Arc::new(Semaphore::new(config.concurrency));
    let mut set = JoinSet::new();

    // --max-subdomains also caps candidate DNS work, not just found results
    let max_candidates = if config.max_subdomains > 0 {
        config.max_subdomains.min(wordlist.len())
    } else {
        wordlist.len()
    };
    for word in wordlist.into_iter().take(max_candidates) {
        // Check max_subdomains limit early
        if config.max_subdomains > 0 && subdomains.len() >= config.max_subdomains {
            break;
        }

        // Bound live tasks by concurrency: acquire a permit before spawning.
        let permit = semaphore.clone().acquire_owned().await?;

        let domain = config.domain.clone();
        let subdomains = subdomains.clone();
        let resolver = resolver.clone();
        let wildcard = wildcard.clone();

        set.spawn(async move {
            let subdomain = format!("{}.{}", word, domain);

            // Quick DNS check - if it resolves (or has a dangling CNAME), it exists
            if check_dns_exists(&resolver, &subdomain, &wildcard).await {
                subdomains.insert(subdomain);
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

    let mut result: Vec<String> = subdomains.iter().map(|s| s.clone()).collect();
    result.sort();
    result.dedup();

    // Apply max_subdomains limit
    if config.max_subdomains > 0 && result.len() > config.max_subdomains {
        result.truncate(config.max_subdomains);
    }

    // Recursive brute force: if enabled, try sub-subdomains for each found subdomain
    if config.recursive && !result.is_empty() {
        info!("Recursive brute force enabled, enumerating sub-subdomains...");
        let recursive_subdomains =
            enumerate_recursive(config, &result, &resolver, &wildcard).await?;
        result.extend(recursive_subdomains);
        result.sort();
        result.dedup();

        // Apply max_subdomains limit again after recursive
        if config.max_subdomains > 0 && result.len() > config.max_subdomains {
            result.truncate(config.max_subdomains);
        }
    }

    debug!("DNS brute force found {} subdomains", result.len());
    Ok(result)
}

/// Filter a list of candidate subdomains down to the ones that actually resolve
/// (A/AAAA, CNAME - including dangling CNAMEs - or other DNS records).
/// Used to prune permutation lists before the full resolve phase.
pub async fn filter_existing(config: &Config, candidates: Vec<String>) -> Result<Vec<String>> {
    if candidates.is_empty() {
        return Ok(Vec::new());
    }
    config.validate()?;

    let resolver = crate::dns_resolver::build_resolver(config)?;
    let wildcard = crate::dns_resolver::detect_wildcard_dns(&resolver, &config.domain).await;

    let mut candidates = candidates;
    if config.max_subdomains > 0 && candidates.len() > config.max_subdomains {
        candidates.truncate(config.max_subdomains);
    }

    let existing = Arc::new(DashSet::new());
    let semaphore = Arc::new(Semaphore::new(config.concurrency));
    let mut set = JoinSet::new();

    for candidate in candidates {
        let permit = semaphore.clone().acquire_owned().await?;
        let resolver = resolver.clone();
        let existing = existing.clone();
        let wildcard = wildcard.clone();

        set.spawn(async move {
            if check_dns_exists(&resolver, &candidate, &wildcard).await {
                existing.insert(candidate);
            }
            drop(permit);
        });

        while let Some(joined) = set.try_join_next() {
            joined?;
        }
    }

    while let Some(joined) = set.join_next().await {
        joined?;
    }

    let mut result: Vec<String> = existing.iter().map(|s| s.clone()).collect();
    result.sort();
    Ok(result)
}

fn load_wordlist(config: &Config) -> Result<Vec<String>> {
    if let Some(path) = &config.wordlist {
        // Load custom wordlist
        let content = std::fs::read_to_string(path)?;
        Ok(content
            .lines()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty() && !s.starts_with('#'))
            .collect())
    } else {
        // Use built-in wordlist
        Ok(wordlists::get_builtin_wordlist())
    }
}

/// Pure decision helper for the DNS prefilter. Kept separate so the dangling
/// CNAME / wildcard behaviour can be unit tested without network access.
fn is_real_dns_answer(
    ips: &[std::net::IpAddr],
    cname_targets: &[String],
    has_other_records: bool,
    wildcard: &crate::dns_resolver::WildcardDns,
) -> bool {
    // Filter out wildcard CNAME answers. A real CNAME (even one whose target
    // is NXDOMAIN) or any other record type is a real DNS entry.
    let wildcard_cnames: std::collections::HashSet<String> = wildcard
        .cnames
        .iter()
        .map(|c| c.trim().trim_end_matches('.').to_lowercase())
        .collect();
    let has_real_cname = cname_targets
        .iter()
        .any(|c| !wildcard_cnames.contains(&c.trim().trim_end_matches('.').to_lowercase()));
    if has_real_cname || has_other_records {
        return true;
    }
    if ips.is_empty() {
        return false;
    }
    // Only wildcard answers - not a real record
    if !wildcard.ips.is_empty() && ips.iter().all(|ip| wildcard.ips.contains(ip)) {
        return false;
    }
    true
}

/// Quick DNS existence check using provided resolver.
/// Returns false when the name has no DNS records, or when it only resolves
/// to wildcard IPs/CNAMEs (i.e. it is not a real record).
async fn check_dns_exists(
    resolver: &Arc<TokioAsyncResolver>,
    subdomain: &str,
    wildcard: &crate::dns_resolver::WildcardDns,
) -> bool {
    // Only A/AAAA + CNAME are queried during prefiltering. MX/TXT/NS are
    // intentionally skipped: they are expensive extra lookups per candidate
    // and commonly wildcarded (e.g. wildcard MX), while A/CNAME cover normal
    // and dangling-CNAME records. Full record extraction happens later for
    // names that pass this prefilter.
    let (ip_result, cname_result) = tokio::join!(
        resolver.lookup_ip(subdomain),
        resolver.lookup(subdomain, trust_dns_proto::rr::RecordType::CNAME),
    );

    let ips: Vec<std::net::IpAddr> = match ip_result {
        Ok(lookup) => lookup.iter().collect(),
        Err(_) => Vec::new(),
    };

    let cname_targets: Vec<String> = cname_result
        .map(|response| {
            response
                .records()
                .iter()
                .filter_map(|r| match r.data() {
                    Some(trust_dns_proto::rr::RData::CNAME(cname)) => Some(cname.to_string()),
                    _ => None,
                })
                .collect()
        })
        .unwrap_or_default();

    is_real_dns_answer(&ips, &cname_targets, false, wildcard)
}

/// Generate permutations of subdomains (alterations). Target scope is inferred
/// as the last two labels of the first base name; prefer
/// `generate_permutations_for_domain` when the target domain is known.
pub fn generate_permutations(base_subdomains: &[String]) -> Vec<String> {
    let target = base_subdomains
        .first()
        .map(|base| {
            let labels: Vec<&str> = base.trim_end_matches('.').split('.').collect();
            if labels.len() >= 2 {
                labels[labels.len() - 2..].join(".")
            } else {
                base.clone()
            }
        })
        .unwrap_or_default();
    generate_permutations_for_domain(base_subdomains, &target, DEFAULT_MAX_PERMUTATIONS)
}

/// True when `candidate` is a strict subdomain of `target` with valid,
/// non-empty labels.
fn is_subdomain_of_target(candidate: &str, target: &str) -> bool {
    if candidate == target || target.is_empty() {
        return false;
    }
    let suffix = format!(".{}", target);
    if !candidate.ends_with(&suffix) || candidate.len() <= suffix.len() {
        return false;
    }
    candidate
        .split('.')
        .all(|label| !label.is_empty() && label.len() <= 63)
}

/// Generate permutations of subdomains within `target_domain`, capped at
/// `max_candidates`. Bases equal to the apex are skipped and every candidate
/// is verified to stay inside the target scope.
pub fn generate_permutations_for_domain(
    base_subdomains: &[String],
    target_domain: &str,
    max_candidates: usize,
) -> Vec<String> {
    if max_candidates == 0 {
        return Vec::new();
    }
    let target = target_domain.trim().trim_end_matches('.').to_lowercase();

    let prefixes = [
        "dev",
        "staging",
        "test",
        "prod",
        "production",
        "api",
        "app",
        "admin",
        "internal",
        "private",
        "internal-api",
        "internal-app",
        "v1",
        "v2",
        "v3",
        "beta",
        "alpha",
        "demo",
        "sandbox",
        "preview",
        "canary",
        "release",
        "www",
        "web",
        "mail",
        "email",
        "smtp",
        "imap",
        "pop",
        "ftp",
        "ssh",
        "vpn",
        "remote",
        "desktop",
        "mobile",
        "m",
        "wap",
        "portal",
        "dashboard",
        "panel",
        "console",
        "manage",
        "control",
        "config",
        "settings",
        "setup",
        "install",
        "update",
        "upgrade",
        "backup",
        "restore",
        "db",
        "database",
        "sql",
        "mysql",
        "postgres",
        "redis",
        "cache",
        "queue",
        "worker",
        "job",
        "cron",
        "scheduler",
        "task",
        "monitor",
        "metrics",
        "logs",
        "logging",
        "analytics",
        "stats",
        "statistics",
        "report",
        "reports",
        "export",
        "import",
    ];

    let suffixes = [
        "dev",
        "staging",
        "test",
        "prod",
        "production",
        "api",
        "app",
        "admin",
        "internal",
        "private",
        "beta",
        "alpha",
        "demo",
        "sandbox",
        "preview",
        "canary",
        "release",
        "v1",
        "v2",
        "v3",
        "old",
        "new",
        "legacy",
        "backup",
        "bak",
        "tmp",
        "temp",
        "staging2",
        "stage",
        "uat",
        "qa",
        "dev2",
        "dev3",
    ];

    let separators = ["-", ".", "_", ""];

    let mut permutations: HashSet<String> = HashSet::new();
    let push_candidate = |candidate: String, permutations: &mut HashSet<String>| -> bool {
        if is_subdomain_of_target(&candidate, &target) {
            permutations.insert(candidate);
        }
        permutations.len() >= max_candidates
    };

    'outer: for base in base_subdomains {
        let base_lower = base.trim().trim_end_matches('.').to_lowercase();
        // Skip the apex itself: permutations of "example.com" would escape the
        // target (dev-example.com belongs to another zone).
        if base_lower == target {
            continue;
        }
        let suffix = format!(".{}", target);
        let subdomain_part = match base_lower.strip_suffix(&suffix) {
            Some(part) if !part.is_empty() => part,
            _ => continue,
        };

        // Prefix permutations
        for prefix in &prefixes {
            for sep in &separators {
                let candidate = format!("{}{}{}.{}", prefix, sep, subdomain_part, target);
                if push_candidate(candidate, &mut permutations) {
                    break 'outer;
                }
            }
        }

        // Suffix permutations
        for suffix_part in &suffixes {
            for sep in &separators {
                let candidate = format!("{}{}{}.{}", subdomain_part, sep, suffix_part, target);
                if push_candidate(candidate, &mut permutations) {
                    break 'outer;
                }
            }
        }

        // Numeric suffixes
        for i in 1..=10 {
            let candidate = format!("{}{}.{}", subdomain_part, i, target);
            if push_candidate(candidate, &mut permutations) {
                break 'outer;
            }
        }
    }

    let mut result: Vec<String> = permutations.into_iter().collect();
    result.sort();
    result
}

/// Recursive brute force: enumerate sub-subdomains for each found subdomain
#[allow(clippy::unnecessary_to_owned)]
async fn enumerate_recursive(
    config: &Config,
    base_subdomains: &[String],
    resolver: &Arc<TokioAsyncResolver>,
    wildcard: &crate::dns_resolver::WildcardDns,
) -> Result<Vec<String>> {
    let wordlist = load_wordlist(config)?;
    let wordlist = Arc::new(wordlist);
    let subdomains = Arc::new(DashSet::new());
    let semaphore = Arc::new(Semaphore::new(config.concurrency));
    let mut set = JoinSet::new();
    let mut attempted = 0usize;
    let max_attempts = if config.max_subdomains > 0 {
        config.max_subdomains
    } else {
        usize::MAX
    };

    'bases: for base in base_subdomains {
        if base.eq_ignore_ascii_case(&config.domain) {
            continue;
        }
        for word in wordlist.iter().cloned() {
            if config.max_subdomains > 0 && subdomains.len() >= config.max_subdomains {
                break 'bases;
            }
            if attempted >= max_attempts {
                break 'bases;
            }
            attempted += 1;
            let permit = semaphore.clone().acquire_owned().await?;
            let base = base.clone();
            let subdomains = subdomains.clone();
            let resolver = resolver.clone();
            let wildcard = wildcard.clone();

            set.spawn(async move {
                let subdomain = format!("{}.{}", word, base);

                // Quick DNS check - if it resolves, it exists
                if check_dns_exists(&resolver, &subdomain, &wildcard).await {
                    subdomains.insert(subdomain);
                }
                drop(permit);
            });

            while let Some(joined) = set.try_join_next() {
                joined?;
            }
        }
    }

    // Wait for all remaining tasks
    while let Some(joined) = set.join_next().await {
        joined?;
    }

    let result: Vec<String> = subdomains.iter().map(|s| s.clone()).collect();
    debug!("Recursive brute force found {} subdomains", result.len());
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_generate_permutations() {
        let base = vec!["api.example.com".to_string()];
        let perms = generate_permutations(&base);

        assert!(perms.contains(&"dev-api.example.com".to_string()));
        assert!(perms.contains(&"api-dev.example.com".to_string()));
        assert!(perms.contains(&"api1.example.com".to_string()));
        assert!(perms.len() > 100);
    }

    #[test]
    fn test_permutations_stay_in_target_scope() {
        let bases = vec![
            "example.com".to_string(),
            "api.example.com".to_string(),
            "evil.other-domain.com".to_string(),
        ];
        let perms = generate_permutations_for_domain(&bases, "example.com", 10_000);
        assert!(!perms.is_empty());
        assert!(
            !perms
                .iter()
                .any(|p| p == "dev-example.com" || p.ends_with("dev-example.com")),
            "permutations must not escape the target zone: {:?}",
            perms
                .iter()
                .filter(|p| p.contains("dev-example.com"))
                .collect::<Vec<_>>()
        );
        assert!(perms.iter().all(|p| p.ends_with(".example.com")));
        assert!(perms.iter().all(|p| p != "example.com"));
        assert!(!perms.iter().any(|p| p.contains("other-domain.com")));
    }

    #[test]
    fn test_apex_base_skipped() {
        let perms =
            generate_permutations_for_domain(&["example.com".to_string()], "example.com", 10_000);
        assert!(perms.is_empty());
    }

    #[test]
    fn test_permutations_respect_cap() {
        let bases = vec!["api.example.com".to_string(), "www.example.com".to_string()];
        let perms = generate_permutations_for_domain(&bases, "example.com", 50);
        assert_eq!(perms.len(), 50);
    }

    #[test]
    fn test_dangling_cname_passes_prefilter() {
        use crate::dns_resolver::WildcardDns;
        use std::net::{IpAddr, Ipv4Addr};

        let wildcard = WildcardDns {
            ips: vec![IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1))],
            cnames: vec!["wild.example.com".to_string()],
            ..Default::default()
        };
        // No A records, no other records, but CNAME exists (target NXDOMAIN)
        assert!(is_real_dns_answer(
            &[],
            &["dangling.herokuapp.com".to_string()],
            false,
            &wildcard
        ));
        // NXDOMAIN with no records at all is filtered out
        assert!(!is_real_dns_answer(&[], &[], false, &wildcard));
        // Only wildcard IPs is filtered out
        assert!(!is_real_dns_answer(
            &[IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1))],
            &[],
            false,
            &wildcard
        ));
        // Only wildcard CNAME is filtered out
        assert!(!is_real_dns_answer(
            &[],
            &["WILD.example.com.".to_string()],
            false,
            &wildcard
        ));
        // Real A record passes
        assert!(is_real_dns_answer(
            &[IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))],
            &[],
            false,
            &wildcard
        ));
        // Real CNAME alongside wildcard CNAME passes
        assert!(is_real_dns_answer(
            &[],
            &[
                "wild.example.com".to_string(),
                "real.herokuapp.com".to_string()
            ],
            false,
            &wildcard
        ));
        // Other record types (NS/MX/TXT) pass
        assert!(is_real_dns_answer(&[], &[], true, &wildcard));
    }

    #[tokio::test]
    async fn test_check_dns_exists_accepts_dangling_cname_async() {
        use tokio::net::UdpSocket;
        use trust_dns_proto::op::{Message, MessageType, ResponseCode};
        use trust_dns_proto::rr::rdata::CNAME;
        use trust_dns_proto::rr::{Name, RData, Record, RecordType};

        // Minimal local UDP DNS server: returns a CNAME for
        // alias.example.com/CNAME and NXDOMAIN for everything else.
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = socket.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let mut buf = [0u8; 512];
            loop {
                let Ok((len, peer)) = socket.recv_from(&mut buf).await else {
                    break;
                };
                let Ok(request) = Message::from_vec(&buf[..len]) else {
                    continue;
                };
                let mut response = Message::new();
                response
                    .set_id(request.id())
                    .set_message_type(MessageType::Response)
                    .set_op_code(request.op_code())
                    .set_authoritative(true);
                for query in request.queries() {
                    response.add_query(query.clone());
                }
                let mut answered = false;
                if let Some(query) = request.queries().first()
                    && query
                        .name()
                        .to_ascii()
                        .eq_ignore_ascii_case("alias.example.com.")
                    && query.query_type() == RecordType::CNAME
                {
                    let owner = Name::from_ascii("alias.example.com.").unwrap();
                    let target = Name::from_ascii("target.herokuapp.com.").unwrap();
                    response.set_response_code(ResponseCode::NoError);
                    response.add_answer(Record::from_rdata(owner, 60, RData::CNAME(CNAME(target))));
                    answered = true;
                }
                if !answered {
                    response.set_response_code(ResponseCode::NXDomain);
                }
                if let Ok(bytes) = response.to_vec() {
                    let _ = socket.send_to(&bytes, peer).await;
                }
            }
        });

        let config = Config {
            domain: "example.com".to_string(),
            output: "test.json".into(),
            ct_logs: false,
            brute_force: false,
            wordlist: None,
            concurrency: 2,
            http_concurrency: 2,
            timeout: 2,
            dns_timeout: 2,
            dns_attempts: 1,
            follow_redirects: false,
            only_vulnerable: false,
            verbose: false,
            silent: true,
            resolver: addr.to_string(),
            max_subdomains: 0,
            permute: false,
            recursive: false,
            max_permutations: 100,
            bbot: false,
            bbot_mode: "fast".to_string(),
            validate: false,
            ct_rate_limit: 0,
        };
        let resolver = crate::dns_resolver::build_resolver(&config).unwrap();
        let wildcard = crate::dns_resolver::WildcardDns::default();
        assert!(
            check_dns_exists(&resolver, "alias.example.com", &wildcard).await,
            "dangling CNAME must pass the existence prefilter"
        );
        assert!(
            !check_dns_exists(&resolver, "missing.example.com", &wildcard).await,
            "NXDOMAIN must not pass the existence prefilter"
        );
        server.abort();
    }

    #[tokio::test]
    async fn test_wildcard_mx_filtered_by_brute_and_resolver() {
        use tokio::net::UdpSocket;
        use trust_dns_proto::op::{Message, MessageType, ResponseCode};
        use trust_dns_proto::rr::rdata::MX;
        use trust_dns_proto::rr::{Name, RData, Record, RecordType};

        // Mock DNS: wildcard MX for every name, NXDOMAIN for all other types.
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = socket.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let mut buf = [0u8; 512];
            loop {
                let Ok((len, peer)) = socket.recv_from(&mut buf).await else {
                    break;
                };
                let Ok(request) = Message::from_vec(&buf[..len]) else {
                    continue;
                };
                let mut response = Message::new();
                response
                    .set_id(request.id())
                    .set_message_type(MessageType::Response)
                    .set_op_code(request.op_code())
                    .set_authoritative(true);
                for query in request.queries() {
                    response.add_query(query.clone());
                }
                let mut answered = false;
                if let Some(query) = request.queries().first()
                    && query.query_type() == RecordType::MX
                {
                    let exchange = Name::from_ascii("mail.protection.outlook.com.").unwrap();
                    response.set_response_code(ResponseCode::NoError);
                    response.add_answer(Record::from_rdata(
                        query.name().clone(),
                        60,
                        RData::MX(MX::new(10, exchange)),
                    ));
                    answered = true;
                }
                if !answered {
                    response.set_response_code(ResponseCode::NXDomain);
                }
                if let Ok(bytes) = response.to_vec() {
                    let _ = socket.send_to(&bytes, peer).await;
                }
            }
        });

        let wordlist_path =
            std::env::temp_dir().join(format!("subtake-wildcard-mx-{}.txt", std::process::id()));
        std::fs::write(&wordlist_path, "fake-1\nfake-2\nfake-3\nfake-4\nfake-5\n").unwrap();

        let config = Config {
            domain: "example.test".to_string(),
            output: "test.json".into(),
            ct_logs: false,
            brute_force: true,
            wordlist: Some(wordlist_path.clone()),
            concurrency: 10,
            http_concurrency: 2,
            timeout: 2,
            dns_timeout: 2,
            dns_attempts: 1,
            follow_redirects: false,
            only_vulnerable: false,
            verbose: false,
            silent: true,
            resolver: addr.to_string(),
            max_subdomains: 20,
            permute: false,
            recursive: false,
            max_permutations: 100,
            bbot: false,
            bbot_mode: "fast".to_string(),
            validate: false,
            ct_rate_limit: 0,
        };

        let resolver = crate::dns_resolver::build_resolver(&config).unwrap();
        let wildcard = crate::dns_resolver::detect_wildcard_dns(&resolver, &config.domain).await;
        assert!(
            wildcard
                .mx
                .contains(&"10 mail.protection.outlook.com".to_string()),
            "wildcard MX must be detected: {:?}",
            wildcard.mx
        );

        // Brute-force prefilter must find 0 fake names
        let found = enumerate(&config).await.unwrap();
        assert!(
            found.is_empty(),
            "wildcard MX must not produce brute-force hits: {:?}",
            found
        );

        // Fully resolving the same fake names must also drop wildcard MX-only records
        let candidates = vec![
            "fake-1.example.test".to_string(),
            "fake-2.example.test".to_string(),
            "fake-3.example.test".to_string(),
        ];
        let resolved = crate::dns_resolver::resolve_all(&config, &candidates)
            .await
            .unwrap();
        assert!(
            resolved.is_empty(),
            "wildcard MX-only names must resolve to 0 records: {:?}",
            resolved
        );

        let _ = std::fs::remove_file(wordlist_path);
        server.abort();
    }
}
