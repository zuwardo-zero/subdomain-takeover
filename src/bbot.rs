//! BBOT integration for subdomain enumeration

use crate::Config;
use anyhow::Result;
use std::collections::HashSet;
use std::process::Stdio;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt};
use tokio::process::Command as TokioCommand;
use tracing::{info, warn};

/// Cap captured stdout/stderr so a very chatty BBOT run cannot exhaust memory.
const MAX_BBOT_OUTPUT_BYTES: usize = 32 * 1024 * 1024;

/// Maximum characters included in a BBOT stderr warning excerpt.
const BBOT_STDERR_WARNING_CHARS: usize = 2000;

/// Timeout for a BBOT mode. Unknown modes are rejected by `Config::validate`
/// and by `enumerate` itself.
fn mode_timeout(mode: &str, timeout_secs: u64) -> Result<Duration> {
    match mode {
        "fast" => Ok(Duration::from_secs(timeout_secs.max(30) * 5)),
        "passive" => Ok(Duration::from_secs(timeout_secs.max(60) * 10)),
        "active" => Ok(Duration::from_secs(timeout_secs.max(60) * 15)),
        "baddns" => Ok(Duration::from_secs(timeout_secs.max(60) * 10)),
        "subdomain-enum" => Ok(Duration::from_secs(timeout_secs.max(60) * 10)),
        other => anyhow::bail!(
            "invalid --bbot-mode '{}': expected one of {}",
            other,
            crate::BBOT_MODES.join(", ")
        ),
    }
}

/// Build a bounded stderr excerpt that preserves the tail (where root causes
/// such as install/permission errors usually appear). The returned string is
/// at most `max_chars` characters.
fn stderr_excerpt(stderr: &str, max_chars: usize) -> String {
    let trimmed = stderr.trim();
    if max_chars == 0 {
        return String::new();
    }
    let total_chars = trimmed.chars().count();
    if total_chars <= max_chars {
        return trimmed.to_string();
    }
    let omitted = total_chars.saturating_sub(max_chars);
    let marker = format!("... [{} chars omitted] ...", omitted);
    let marker_len = marker.chars().count();
    let tail_budget = max_chars.saturating_sub(marker_len);
    if tail_budget == 0 {
        return trimmed.chars().skip(total_chars - max_chars).collect();
    }
    let tail: String = trimmed.chars().skip(total_chars - tail_budget).collect();
    format!("{}{}", marker, tail)
}

async fn drain_limited<R: AsyncRead + Unpin>(
    mut reader: R,
    sink: Arc<Mutex<Vec<u8>>>,
    limit: usize,
) {
    let mut chunk = [0u8; 8192];
    loop {
        match reader.read(&mut chunk).await {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                let mut buf = sink.lock().unwrap_or_else(|e| e.into_inner());
                if buf.len() < limit {
                    let take = (limit - buf.len()).min(n);
                    buf.extend_from_slice(&chunk[..take]);
                }
            }
        }
    }
}

/// Enumerate subdomains using BBOT
pub async fn enumerate(config: &Config) -> Result<Vec<String>> {
    info!(
        "Starting BBOT enumeration for {} (mode: {})",
        config.domain, config.bbot_mode
    );

    let timeout = mode_timeout(&config.bbot_mode, config.timeout)?;

    // Build BBOT command based on mode. Arguments are passed directly to
    // exec (no shell), so the target domain cannot inject shell syntax.
    // `-y` is required: without it BBOT blocks at the interactive
    // "Press enter to execute" prompt and is killed on timeout.
    let mut cmd = TokioCommand::new("bbot");
    cmd.arg("-t")
        .arg(&config.domain)
        .arg("-y")
        .arg("--json") // JSON events on stdout for parsing
        .arg("--no-color")
        .kill_on_drop(true);

    // Select preset/flags based on mode (mode validated above)
    match config.bbot_mode.as_str() {
        // Quick passive subdomain enumeration (the "fast" preset has 0 modules)
        "fast" => {
            cmd.arg("-f")
                .arg("subdomain-enum")
                .arg("-rf")
                .arg("passive");
        }
        "passive" => {
            cmd.arg("-f").arg("passive"); // Passive modules only
        }
        "active" => {
            cmd.arg("-f").arg("subdomain-enum"); // Active + passive modules
        }
        "baddns" => {
            cmd.arg("-p").arg("baddns-heavy"); // Subdomain takeover detection modules
        }
        "subdomain-enum" => {
            cmd.arg("-p").arg("subdomain-enum"); // Comprehensive subdomain enum
        }
        other => anyhow::bail!("invalid --bbot-mode '{}'", other),
    }

    cmd.stdout(Stdio::piped()).stderr(Stdio::piped());

    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => {
            warn!("Failed to spawn BBOT: {}. Is BBOT installed?", e);
            return Ok(Vec::new());
        }
    };

    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();
    let stdout_sink = Arc::new(Mutex::new(Vec::new()));
    let stderr_sink = Arc::new(Mutex::new(Vec::new()));
    let mut stdout_task = tokio::spawn({
        let sink = stdout_sink.clone();
        async move {
            if let Some(pipe) = stdout_pipe {
                drain_limited(pipe, sink, MAX_BBOT_OUTPUT_BYTES).await;
            }
        }
    });
    let mut stderr_task = tokio::spawn({
        let sink = stderr_sink.clone();
        async move {
            if let Some(pipe) = stderr_pipe {
                drain_limited(pipe, sink, MAX_BBOT_OUTPUT_BYTES).await;
            }
        }
    });

    // Wait with timeout while stdout/stderr are drained concurrently (avoids
    // pipe-buffer deadlocks). On timeout, kill BBOT but keep partial output.
    let mut timed_out = false;
    let mut exit_ok = false;
    let mut exit_status_text = String::new();
    match tokio::time::timeout(timeout, child.wait()).await {
        Ok(Ok(status)) => {
            exit_ok = status.success();
            exit_status_text = format!("{:?}", status);
        }
        Ok(Err(e)) => {
            warn!("BBOT process error: {}", e);
        }
        Err(_) => {
            timed_out = true;
            warn!(
                "BBOT timed out after {:?}; killing process and parsing partial results",
                timeout
            );
            let _ = child.kill().await;
        }
    }

    // Ensure pipes are closed and readers finish, but bound the wait: a
    // grandchild process may inherit the pipes and keep them open after BBOT
    // is killed. Partial output collected so far is kept in the shared sinks.
    drop(child);
    let reader_wait = async {
        let _ = (&mut stdout_task).await;
        let _ = (&mut stderr_task).await;
    };
    if tokio::time::timeout(Duration::from_secs(2), reader_wait)
        .await
        .is_err()
    {
        warn!("BBOT output readers did not finish within 2s; aborting them");
        stdout_task.abort();
        stderr_task.abort();
    }
    let stdout = stdout_sink
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    let stderr = stderr_sink
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    if !exit_ok && !timed_out && !stderr.is_empty() {
        let stderr = String::from_utf8_lossy(&stderr);
        warn!(
            "BBOT exited with status {}: {}",
            exit_status_text,
            stderr_excerpt(&stderr, BBOT_STDERR_WARNING_CHARS)
        );
    } else if timed_out && !stderr.is_empty() {
        let stderr = String::from_utf8_lossy(&stderr);
        warn!(
            "BBOT stderr before timeout: {}",
            stderr_excerpt(&stderr, BBOT_STDERR_WARNING_CHARS)
        );
    }
    let stdout = String::from_utf8_lossy(&stdout);

    let mut subdomains = HashSet::new();

    // Parse JSON event lines. BBOT emits {"type": "DNS_NAME", "host": "..."} etc.
    for line in stdout.lines() {
        let line = line.trim();
        if !line.starts_with('{') {
            continue;
        }
        if let Ok(json) = serde_json::from_str::<serde_json::Value>(line)
            && let Some(event_type) = json.get("type").and_then(|v| v.as_str())
        {
            let is_dns_event = matches!(
                event_type,
                "DNS_NAME" | "DNS_NAME_UNRESOLVED" | "SUBDOMAIN" | "dns" | "subdomain"
            );
            if is_dns_event {
                // Prefer `host`, fall back to `data` (BBOT 3.x event schema)
                let host = json
                    .get("host")
                    .and_then(|v| v.as_str())
                    .or_else(|| json.get("data").and_then(|v| v.as_str()))
                    .or_else(|| json.get("subdomain").and_then(|v| v.as_str()));

                if let Some(host) = host
                    && let Some(clean) = sanitize_host(host)
                    && is_subdomain_of(&clean, &config.domain)
                {
                    subdomains.insert(clean);
                }
            }
        }
    }

    let result: Vec<String> = subdomains.into_iter().collect();
    info!("BBOT found {} subdomains", result.len());
    Ok(result)
}

/// Extract a bare hostname from a BBOT event value, rejecting non-host strings
/// (URLs, query/fragment characters, percent-encoding, path traversal,
/// whitespace, invalid labels, etc.).
fn sanitize_host(value: &str) -> Option<String> {
    let value = value.trim();
    if value.is_empty() {
        return None;
    }
    if value.chars().any(|c| {
        c.is_whitespace() || c.is_control() || matches!(c, '/' | '\\' | '@' | '?' | '#' | '%')
    }) {
        return None;
    }

    // Strip optional numeric port (e.g. "www.example.com:443")
    let host_part = match value.rsplit_once(':') {
        Some((host, port)) => {
            if host.is_empty()
                || host.contains(':')
                || port.is_empty()
                || !port.chars().all(|c| c.is_ascii_digit())
            {
                return None;
            }
            host
        }
        None => value,
    };

    let host = host_part.strip_prefix("*.").unwrap_or(host_part);
    let host = host.trim_end_matches('.');
    if host.is_empty() || host.starts_with('.') || host.contains("..") || host.len() > 253 {
        return None;
    }

    let clean = host.to_lowercase();
    for label in clean.split('.') {
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
        {
            return None;
        }
    }
    Some(clean)
}

/// Check if a domain is a subdomain of the target domain
fn is_subdomain_of(subdomain: &str, target_domain: &str) -> bool {
    let subdomain = subdomain.to_lowercase();
    let target_domain = target_domain.to_lowercase();

    if subdomain == target_domain {
        return true;
    }

    subdomain.ends_with(&format!(".{}", target_domain))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_is_subdomain_of() {
        assert!(is_subdomain_of("example.com", "example.com"));
        assert!(is_subdomain_of("www.example.com", "example.com"));
        assert!(is_subdomain_of("api.v2.example.com", "example.com"));
        assert!(!is_subdomain_of("example.com.evil.com", "example.com"));
        assert!(!is_subdomain_of("evil.com", "example.com"));
    }

    #[test]
    fn test_sanitize_host() {
        assert_eq!(
            sanitize_host("WWW.Example.com."),
            Some("www.example.com".to_string())
        );
        assert_eq!(
            sanitize_host("*.example.com"),
            Some("example.com".to_string())
        );
        assert_eq!(
            sanitize_host("example.com:443"),
            Some("example.com".to_string())
        );
        assert_eq!(sanitize_host("https://example.com"), None);
        assert_eq!(sanitize_host("not a host"), None);
        // Tightened rejections
        assert_eq!(sanitize_host("example.com?x=1"), None);
        assert_eq!(sanitize_host("example.com#frag"), None);
        assert_eq!(sanitize_host("exa%6dple.com"), None);
        assert_eq!(sanitize_host("a..example.com"), None);
        assert_eq!(sanitize_host("../example.com"), None);
        assert_eq!(sanitize_host("example.com\\evil"), None);
        assert_eq!(sanitize_host("example.com:notaport"), None);
        assert_eq!(sanitize_host("-bad.example.com"), None);
        assert_eq!(sanitize_host("bad-.example.com"), None);
    }

    #[tokio::test]
    async fn test_drain_limited_caps_and_preserves_partial() {
        let sink = Arc::new(Mutex::new(Vec::new()));
        let data = std::io::Cursor::new(vec![b'a'; 100]);
        drain_limited(data, sink.clone(), 10).await;
        assert_eq!(sink.lock().unwrap().len(), 10);
        assert!(sink.lock().unwrap().iter().all(|&b| b == b'a'));
    }

    #[test]
    fn test_stderr_excerpt_preserves_tail_and_bounds_length() {
        assert_eq!(stderr_excerpt("  short error\n", 2000), "short error");
        assert!(stderr_excerpt("abc", 0).is_empty());

        let mut long = "EARLY_SENTINEL\n".to_string();
        long.push_str(&"noise line\n".repeat(500));
        long.push_str("ERROR: bbot requires sudo privileges to install dependencies\n");
        let excerpt = stderr_excerpt(&long, BBOT_STDERR_WARNING_CHARS);
        assert!(excerpt.chars().count() <= BBOT_STDERR_WARNING_CHARS);
        assert!(excerpt.contains("bbot requires sudo privileges"));
        assert!(excerpt.contains("chars omitted"));
        assert!(!excerpt.contains("EARLY_SENTINEL"));

        // Multi-byte safe and respects exact limit
        let unicode = "å".repeat(50);
        let excerpt = stderr_excerpt(&unicode, 20);
        assert!(excerpt.chars().count() <= 20);
        assert!(excerpt.contains("å"));
        let tiny = stderr_excerpt(&unicode, 5);
        assert_eq!(tiny.chars().count(), 5);
    }

    #[test]
    fn test_mode_timeout_rejects_unknown() {
        assert!(mode_timeout("fast", 10).is_ok());
        assert!(mode_timeout("subdomain-enum", 10).is_ok());
        assert!(mode_timeout("bogus", 10).is_err());
    }
}
