//! Benchmark module for performance testing

use crate::{BenchmarkCommand, Config};
use crate::{ct_logs, dns_brute, dns_resolver, takeover_check};
use anyhow::Result;
use std::fs;
use std::time::Instant;
use tracing::info;

/// Run benchmark against a list of subdomains
pub async fn run_benchmark(cmd: BenchmarkCommand) -> Result<()> {
    // Initialize provider fingerprints up front (lazy init also works, but this
    // surfaces a broken providers.json as a clear error instead of silently
    // running with zero providers)
    crate::fingerprints::init_providers()
        .map_err(|e| anyhow::anyhow!("failed to load provider fingerprints: {}", e))?;

    let BenchmarkCommand::Run {
        input,
        output,
        concurrency,
        http_concurrency,
        timeout,
        ct_logs,
        brute_force,
        max_subdomains,
    } = cmd;

    let content = fs::read_to_string(&input)?;
    let subdomains: Vec<String> = content
        .lines()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();

    let total_subdomains = subdomains.len();
    info!("Loaded {} subdomains for benchmark", total_subdomains);

    // Create config from benchmark command
    // Derive the base domain (never just the TLD) for wildcard detection.
    let base_domain = derive_base_domain(&subdomains);

    let config = Config {
        domain: base_domain,
        output: output.clone().into(),
        ct_logs,
        brute_force,
        wordlist: None,
        concurrency,
        http_concurrency,
        timeout,
        dns_timeout: 2,
        dns_attempts: 1,
        follow_redirects: true,
        only_vulnerable: false,
        verbose: false,
        silent: true,
        resolver: "1.1.1.1".to_string(),
        max_subdomains,
        permute: false,
        recursive: false,
        max_permutations: dns_brute::DEFAULT_MAX_PERMUTATIONS,
        bbot: false,
        bbot_mode: "fast".to_string(),
        validate: false,
        ct_rate_limit: 10,
    };
    config.validate()?;

    let start_time = Instant::now();
    let mut all_subdomains = Vec::new();

    // Use provided subdomains as the base
    all_subdomains.extend(subdomains);

    // Phase 1: Certificate Transparency Logs (if enabled)
    if ct_logs {
        let ct_subdomains = ct_logs::enumerate(&config).await?;
        all_subdomains.extend(ct_subdomains);
    }

    // Phase 2: DNS Brute Force (if enabled)
    if brute_force {
        let brute_subdomains = dns_brute::enumerate(&config).await?;
        all_subdomains.extend(brute_subdomains);
    }

    // Deduplicate
    all_subdomains.sort();
    all_subdomains.dedup();

    // Apply max_subdomains limit if set
    if config.max_subdomains > 0 && all_subdomains.len() > config.max_subdomains {
        all_subdomains.truncate(config.max_subdomains);
    }

    // Phase 3: DNS Resolution + CNAME extraction
    let (resolved, dns_queries) =
        dns_resolver::resolve_all_with_stats(&config, &all_subdomains, None).await?;

    // Phase 4: Takeover Detection
    let results = takeover_check::check_all(&config, &resolved).await?;

    let duration = start_time.elapsed().as_secs_f64();
    let vulnerable_count = results.iter().filter(|r| r.vulnerable).count();

    // Calculate metrics using the actual processed set (deduplicated/limited)
    let processed = all_subdomains.len();
    let subdomains_per_second = if duration > 0.0 {
        processed as f64 / duration
    } else {
        0.0
    };
    let http_requests = results.iter().filter(|r| r.http_status.is_some()).count();

    let benchmark_results = crate::models::BenchmarkResults {
        total_subdomains: processed,
        total_time_seconds: duration,
        subdomains_per_second,
        vulnerable_found: vulnerable_count,
        providers_checked: crate::fingerprints::get_all_fingerprints().len(),
        dns_queries,
        http_requests,
        memory_peak_mb: get_memory_usage_mb(),
    };

    // Write benchmark results
    let json = serde_json::to_string_pretty(&benchmark_results)?;
    fs::write(&output, json)?;

    println!("\n=== Benchmark Results ===");
    println!("Total subdomains processed: {}", all_subdomains.len());
    println!("Total time: {:.2}s", duration);
    println!("Subdomains/second: {:.2}", subdomains_per_second);
    println!("Vulnerable found: {}", vulnerable_count);
    println!("DNS queries: {}", dns_queries);
    println!("HTTP requests: {}", http_requests);
    println!("Memory peak: {:.1} MB", benchmark_results.memory_peak_mb);
    println!("Results written to: {}", output);

    Ok(())
}

/// Derive the registrable-ish base domain for wildcard detection from the
/// common label suffix of the benchmark input. Never returns just the TLD.
fn derive_base_domain(subdomains: &[String]) -> String {
    let parsed: Vec<Vec<String>> = subdomains
        .iter()
        .filter_map(|s| {
            let s = s.trim().trim_end_matches('.').to_lowercase();
            if s.is_empty() {
                return None;
            }
            let labels: Vec<String> = s.split('.').map(|l| l.to_string()).collect();
            if labels.iter().any(|l| l.is_empty()) {
                None
            } else {
                Some(labels)
            }
        })
        .collect();
    let Some(first) = parsed.first() else {
        return "example.com".to_string();
    };

    let mut common_len = first.len();
    for labels in &parsed[1..] {
        let mut n = 0;
        while n < common_len
            && n < labels.len()
            && labels[labels.len() - 1 - n] == first[first.len() - 1 - n]
        {
            n += 1;
        }
        common_len = n;
    }

    if common_len >= 2 {
        let mut start = first.len() - common_len;
        // A single input name (or all names under one host) includes the host
        // label in the common suffix; drop it if it still leaves a domain.
        if common_len == first.len() && common_len > 2 {
            start += 1;
        }
        if start < first.len() {
            return first[start..].join(".");
        }
    }
    if first.len() >= 2 {
        first[first.len() - 2..].join(".")
    } else {
        "example.com".to_string()
    }
}

/// Read peak resident memory (VmHWM) from /proc/self/status, falling back to
/// current RSS (VmRSS) if VmHWM is unavailable.
fn get_memory_usage_mb() -> f64 {
    if let Ok(content) = fs::read_to_string("/proc/self/status") {
        for key in ["VmHWM:", "VmRSS:"] {
            for line in content.lines() {
                if line.starts_with(key)
                    && let Some(kb_str) = line.split_whitespace().nth(1)
                    && let Ok(kb) = kb_str.parse::<f64>()
                {
                    return kb / 1024.0;
                }
            }
        }
    }
    0.0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_derive_base_domain() {
        assert_eq!(
            derive_base_domain(&["example.com".to_string()]),
            "example.com"
        );
        assert_eq!(
            derive_base_domain(&["www.example.com".to_string()]),
            "example.com"
        );
        assert_eq!(
            derive_base_domain(&["www.example.com".to_string(), "api.example.com".to_string()]),
            "example.com"
        );
        assert_eq!(
            derive_base_domain(&["a.b.example.com".to_string(), "c.b.example.com".to_string()]),
            "b.example.com"
        );
        assert_eq!(derive_base_domain(&[]), "example.com");
    }
}
