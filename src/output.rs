//! Output formatting and writing

use crate::Config;
use crate::models::{FingerprintMatch, ScanMetadata, ScanResults, TakeoverResult};
use anyhow::Result;
use std::fs;
use tracing::info;

/// Write scan results to JSON file (compatibility wrapper: total_resolved is
/// also treated as the number of checked candidates).
pub async fn write_results(
    config: &Config,
    results: &[TakeoverResult],
    duration: f64,
    total_resolved: usize,
) -> Result<()> {
    write_results_with_counts(config, results, duration, total_resolved, total_resolved).await
}

/// Write scan results with explicit candidate/resolved/matched counts.
pub async fn write_results_with_counts(
    config: &Config,
    results: &[TakeoverResult],
    duration: f64,
    total_subdomains_checked: usize,
    total_resolved: usize,
) -> Result<()> {
    let vulnerable_count = results.iter().filter(|r| r.vulnerable).count();

    let scan_results = ScanResults {
        target_domain: config.domain.clone(),
        scan_timestamp: chrono::Utc::now().to_rfc3339(),
        total_subdomains_checked,
        total_resolved,
        total_matched: results.len(),
        vulnerable_count,
        results: results.to_vec(),
        metadata: ScanMetadata {
            ct_logs_enabled: config.ct_logs,
            brute_force_enabled: config.brute_force,
            bbot_enabled: config.bbot,
            bbot_mode: config.bbot_mode.clone(),
            permute_enabled: config.permute,
            recursive_enabled: config.recursive,
            wordlist_used: config.wordlist.as_ref().map(|p| p.display().to_string()),
            concurrency: config.concurrency,
            http_concurrency: config.http_concurrency,
            timeout_seconds: config.timeout,
            duration_seconds: duration,
            subdomains_per_second: None,
        },
    };

    let json = serde_json::to_string_pretty(&scan_results)?;
    fs::write(&config.output, json)?;

    // Also write a human-readable summary and CSV
    write_summary(config, &scan_results).await?;
    write_csv(config, results).await?;

    Ok(())
}

/// Render the human-readable text summary. Kept as a pure function so its
/// headings/counts can be unit tested without filesystem access.
pub fn render_summary(results: &ScanResults) -> String {
    let mut summary = String::new();

    summary.push_str("Subdomain Takeover Scan Results\n");
    summary.push_str("================================\n\n");
    summary.push_str(&format!("Target Domain: {}\n", results.target_domain));
    summary.push_str(&format!("Scan Time: {}\n", results.scan_timestamp));
    summary.push_str(&format!(
        "Total Subdomains Checked: {}\n",
        results.total_subdomains_checked
    ));
    summary.push_str(&format!("Total Resolved: {}\n", results.total_resolved));
    summary.push_str(&format!("Matched Results: {}\n", results.total_matched));
    summary.push_str(&format!(
        "Vulnerable Subdomains: {}\n\n",
        results.vulnerable_count
    ));

    if results.vulnerable_count > 0 {
        summary.push_str("VULNERABLE SUBDOMAINS:\n");
        summary.push_str("----------------------\n\n");

        for result in &results.results {
            if result.vulnerable {
                summary.push_str(&format!("Subdomain: {}\n", result.subdomain));
                summary.push_str(&format!(
                    "  Provider: {}\n",
                    result.service_name.as_deref().unwrap_or("Unknown")
                ));
                summary.push_str(&format!(
                    "  CNAME: {}\n",
                    result.cname.as_deref().unwrap_or("N/A")
                ));

                if let Some(status) = result.http_status {
                    summary.push_str(&format!("  HTTP Status: {}\n", status));
                }

                for fp in &result.fingerprints {
                    summary.push_str(&format!(
                        "  Evidence: {} (Confidence: {:?})\n",
                        fp.evidence.join(", "),
                        fp.confidence
                    ));
                }

                if let Some(body) = &result.http_body_snippet {
                    let snippet = if body.len() > 200 {
                        format!("{}...", crate::safe_truncate(body, 200))
                    } else {
                        body.clone()
                    };
                    summary.push_str(&format!("  Response Snippet: {}\n", snippet));
                }

                if let Some(validation) = &result.validation {
                    summary.push_str(&format!(
                        "  Validation: {} - {}\n",
                        validation
                            .claimable
                            .map(|c| if c { "CLAIMABLE" } else { "NOT CLAIMABLE" })
                            .unwrap_or("UNKNOWN"),
                        validation.details
                    ));
                }

                summary.push('\n');
            }
        }
    } else {
        summary.push_str("No vulnerable subdomains found.\n");
    }

    summary.push_str("\nALL MATCHED RESULTS (provider matches only):\n");
    summary.push_str("-------------------------------------------\n\n");

    if results.results.is_empty() {
        summary.push_str("No provider-matched subdomains found.\n");
    }

    for result in &results.results {
        let status = if result.vulnerable {
            "VULNERABLE"
        } else {
            "OK"
        };
        summary.push_str(&format!("{} - {}\n", result.subdomain, status));

        if let Some(cname) = &result.cname
            && !cname.is_empty()
        {
            summary.push_str(&format!("  CNAME: {}\n", cname));
        }

        if !result.fingerprints.is_empty() {
            for fp in &result.fingerprints {
                summary.push_str(&format!(
                    "  Fingerprint: {} - {}\n",
                    fp.service_name,
                    fp.evidence.join(", ")
                ));
            }
        }
    }

    summary
}

async fn write_summary(config: &Config, results: &ScanResults) -> Result<()> {
    let summary_path = config.output.with_extension("txt");
    let summary = render_summary(results);
    fs::write(&summary_path, summary)?;
    info!("Summary written to {}", summary_path.display());

    Ok(())
}

/// Escape a single CSV field per RFC 4180 and neutralise spreadsheet formula
/// injection. Fields starting with `=`, `+`, `-`, `@`, tab or CR (optionally
/// after leading whitespace) are prefixed with a single quote so spreadsheet
/// applications treat them as text.
pub fn csv_field(value: &str) -> String {
    let is_formula = |c: char| matches!(c, '=' | '+' | '-' | '@' | '\t' | '\r');
    let dangerous = value.chars().next().map(is_formula).unwrap_or(false)
        || value
            .trim_start()
            .chars()
            .next()
            .map(is_formula)
            .unwrap_or(false);
    let neutralized = if dangerous {
        format!("'{}", value)
    } else {
        value.to_string()
    };

    if neutralized.contains([',', '"', '\n', '\r']) {
        format!("\"{}\"", neutralized.replace('"', "\"\""))
    } else {
        neutralized
    }
}

fn csv_row(result: &TakeoverResult, fp: Option<&FingerprintMatch>) -> String {
    let provider = result.provider.as_ref().map(|p| p.as_str()).unwrap_or("");
    let service_name = result.service_name.as_deref().unwrap_or("");
    let cname = result.cname.as_deref().unwrap_or("");
    let http_status = result
        .http_status
        .map(|s| s.to_string())
        .unwrap_or_default();
    let confidence = fp
        .map(|f| format!("{:?}", f.confidence))
        .unwrap_or_default();
    let evidence = fp.map(|f| f.evidence.join("; ")).unwrap_or_default();
    let validation_claimable = result
        .validation
        .as_ref()
        .map(|v| match v.claimable {
            Some(true) => "YES",
            Some(false) => "NO",
            None => "UNKNOWN",
        })
        .unwrap_or("");
    let validation_details = result
        .validation
        .as_ref()
        .map(|v| v.details.as_str())
        .unwrap_or("");

    let fields = [
        result.subdomain.as_str(),
        if result.vulnerable { "true" } else { "false" },
        provider,
        service_name,
        cname,
        &http_status,
        &confidence,
        &evidence,
        result.timestamp.as_str(),
        validation_claimable,
        validation_details,
    ];
    let mut row = fields
        .iter()
        .map(|f| csv_field(f))
        .collect::<Vec<_>>()
        .join(",");
    row.push('\n');
    row
}

/// Write results in CSV format (RFC 4180 quoted, formula-neutralised)
pub async fn write_csv(config: &Config, results: &[TakeoverResult]) -> Result<()> {
    let csv_path = config.output.with_extension("csv");
    let mut csv = String::new();

    // Header (11 columns)
    csv.push_str("subdomain,vulnerable,provider,service_name,cname,http_status,confidence,evidence,timestamp,validation_claimable,validation_details\n");

    for result in results {
        for fp in &result.fingerprints {
            csv.push_str(&csv_row(result, Some(fp)));
        }

        // If no fingerprints, still output a row
        if result.fingerprints.is_empty() {
            csv.push_str(&csv_row(result, None));
        }
    }

    fs::write(&csv_path, csv)?;
    info!("CSV written to {}", csv_path.display());

    Ok(())
}

/// Print results to console (for non-silent mode)
pub fn print_results(results: &[TakeoverResult], only_vulnerable: bool) {
    for result in results {
        if only_vulnerable && !result.vulnerable {
            continue;
        }

        if result.vulnerable {
            println!("\n🔴 VULNERABLE: {}", result.subdomain);
            println!(
                "   Provider: {}",
                result.service_name.as_deref().unwrap_or("Unknown")
            );
            println!("   CNAME: {}", result.cname.as_deref().unwrap_or("N/A"));

            if let Some(status) = result.http_status {
                println!("   HTTP Status: {}", status);
            }

            for fp in &result.fingerprints {
                println!(
                    "   Evidence: {} (Confidence: {:?})",
                    fp.evidence.join(", "),
                    fp.confidence
                );
            }
        } else if !only_vulnerable {
            println!("✓ {} - OK", result.subdomain);
            if let Some(cname) = &result.cname
                && !cname.is_empty()
            {
                println!("   CNAME: {}", cname);
            }
        }
    }

    let vulnerable_count = results.iter().filter(|r| r.vulnerable).count();
    println!("\n=== Summary ===");
    println!("Subdomains with provider matches: {}", results.len());
    println!("Vulnerable: {}", vulnerable_count);
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::ConfidenceLevel;

    #[test]
    fn test_csv_field_quoting_and_formula_neutralisation() {
        assert_eq!(csv_field("plain"), "plain");
        assert_eq!(csv_field("a,b"), "\"a,b\"");
        assert_eq!(csv_field("say \"hi\""), "\"say \"\"hi\"\"\"");
        assert_eq!(csv_field("line1\nline2"), "\"line1\nline2\"");
        assert_eq!(
            csv_field("=HYPERLINK(\"http://x\")"),
            "\"'=HYPERLINK(\"\"http://x\"\")\""
        );
        assert_eq!(csv_field("+1+1"), "'+1+1");
        assert_eq!(csv_field("-2+3"), "'-2+3");
        assert_eq!(csv_field("@SUM(A1)"), "'@SUM(A1)");
        assert_eq!(csv_field(" =cmd"), "' =cmd");
    }

    #[test]
    fn test_csv_row_columns_and_injection() {
        let result = TakeoverResult {
            subdomain: "=cmd|' /C calc'!A0.example.com".to_string(),
            vulnerable: true,
            provider: None,
            service_name: Some("Service, Inc".to_string()),
            cname: Some("target".to_string()),
            fingerprints: vec![FingerprintMatch {
                provider: crate::models::CloudProvider::new("x".into(), "X".into()),
                service_name: "Service, Inc".into(),
                cname: "target".into(),
                evidence: vec!["@evil".into()],
                confidence: ConfidenceLevel::High,
            }],
            http_status: Some(404),
            http_body_snippet: None,
            error: None,
            timestamp: "2026-01-01T00:00:00Z".into(),
            validation: None,
        };
        let row = csv_row(&result, result.fingerprints.first());
        assert!(row.starts_with("'=cmd|' /C calc'!A0.example.com,"));
        assert!(row.contains("\"Service, Inc\""));
        assert!(row.contains("'@evil"));
        // 11 columns: count commas outside of quoted fields
        let mut in_quotes = false;
        let commas = row
            .trim_end()
            .chars()
            .filter(|&c| {
                if c == '"' {
                    in_quotes = !in_quotes;
                    false
                } else {
                    c == ',' && !in_quotes
                }
            })
            .count();
        assert_eq!(commas, 10);
    }

    #[test]
    fn test_summary_semantics_distinguish_checked_resolved_matched() {
        let result = TakeoverResult {
            subdomain: "matched.example.com".to_string(),
            vulnerable: false,
            provider: None,
            service_name: Some("Example".to_string()),
            cname: Some("target.example.net".to_string()),
            fingerprints: vec![],
            http_status: None,
            http_body_snippet: None,
            error: None,
            timestamp: "2026-01-01T00:00:00Z".into(),
            validation: None,
        };
        let scan = ScanResults {
            target_domain: "example.com".to_string(),
            scan_timestamp: "2026-01-01T00:00:00Z".to_string(),
            total_subdomains_checked: 100,
            total_resolved: 12,
            total_matched: 1,
            vulnerable_count: 0,
            results: vec![result],
            metadata: ScanMetadata {
                ct_logs_enabled: true,
                brute_force_enabled: true,
                bbot_enabled: false,
                bbot_mode: "fast".to_string(),
                permute_enabled: false,
                recursive_enabled: false,
                wordlist_used: None,
                concurrency: 100,
                http_concurrency: 50,
                timeout_seconds: 10,
                duration_seconds: 1.0,
                subdomains_per_second: None,
            },
        };
        let summary = render_summary(&scan);
        assert!(summary.contains("Total Subdomains Checked: 100"));
        assert!(summary.contains("Total Resolved: 12"));
        assert!(summary.contains("Matched Results: 1"));
        assert!(summary.contains("ALL MATCHED RESULTS (provider matches only):"));
        assert!(!summary.contains("ALL CHECKED SUBDOMAINS"));
        assert!(summary.contains("matched.example.com"));
        // JSON keeps old fields and adds explicit counts with defaults for old files
        let json = serde_json::to_value(&scan).unwrap();
        assert_eq!(json["total_subdomains_checked"], 100);
        assert_eq!(json["total_resolved"], 12);
        assert_eq!(json["total_matched"], 1);
        let legacy: ScanResults = serde_json::from_value(serde_json::json!({
            "target_domain": "example.com",
            "scan_timestamp": "t",
            "total_subdomains_checked": 5,
            "vulnerable_count": 0,
            "results": [],
            "metadata": {
                "ct_logs_enabled": false,
                "brute_force_enabled": false,
                "bbot_enabled": false,
                "bbot_mode": "fast",
                "permute_enabled": false,
                "recursive_enabled": false,
                "wordlist_used": null,
                "concurrency": 10,
                "http_concurrency": 10,
                "timeout_seconds": 10,
                "duration_seconds": 1.0,
                "subdomains_per_second": null
            }
        }))
        .unwrap();
        assert_eq!(legacy.total_resolved, 0);
        assert_eq!(legacy.total_matched, 0);
    }
}
