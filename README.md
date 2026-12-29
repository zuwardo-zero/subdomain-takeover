# subtake - Subdomain Takeover Detection Tool

A fast, concurrent subdomain takeover detection tool written in Rust. It enumerates subdomains via Certificate Transparency logs, DNS brute force, and BBOT, then checks each for dangling DNS records pointing to unclaimed cloud resources.

## ✨ Features

- **Certificate Transparency Log Enumeration** - Queries crt.sh, CertSpotter, and URLScan.io for historical subdomain certificates
- **DNS Brute Force** - **5000 common subdomain names** (SecLists top 1M) + custom wordlists (`-w`)
- **Subdomain Permutations** - Generates prefix/suffix/number variations (`--permute`)
- **Recursive Brute Force** - Enumerates sub-subdomains for discovered subdomains (`--recursive`)
- **BBOT Integration** - 5 modes: fast, passive, active, baddns, subdomain-enum (`--bbot --bbot-mode`)
- **Wildcard DNS Detection** - Automatically detects and filters wildcard responses
- **Cloud Provider Fingerprinting** - **42 cloud services** with CNAME patterns, A/AAAA IP ranges, dangling CNAME / NS-based takeover checks, and HTTP signature matching. Provider status/confidence reflects the upstream can-i-take-over-xyz data (`Vulnerable`, `Edge case`, `Not vulnerable`); CNAME matching uses DNS label boundaries to prevent substring matches against attacker-controlled hosts
- **CNAME Chain Following** - Resolves full CNAME chains (up to 10 hops) with loop detection
- **Progress Bars** - Real-time progress for DNS resolution and HTTP checks
- **Concurrent Scanning** - Configurable concurrency for DNS (`-c`) and HTTP (`--http-concurrency`) checks
- **Multiple Output Formats** - JSON, human-readable text summary, and CSV
- **Takeover Signature Detection** - Matches known vulnerability fingerprints per cloud provider
- **Scan Duration Tracking** - Records total scan time in metadata
- **Custom DNS Resolver** - Use `--resolver 8.8.8.8` or any DNS server
- **Max Subdomains Limit** - Limit checks with `--max-subdomains N`
- **Stored-Evidence Re-check** - `--validate` re-evaluates the stored DNS evidence for high-confidence findings (no live DNS/provider query is made; it does **not** verify claimability, manual confirmation is still required)
- **Output Safety** - CSV output is RFC 4180 quoted and neutralises spreadsheet formula injection
- **Scoped Permutations** - `--permute` stays inside the target zone, skips the apex, and caps candidates with `--max-permutations` (default 100000)

## 📦 Installation

### From crates.io

```bash
cargo install subdomain-takeover
```

### From Source

```bash
git clone https://github.com/zuwardo-zero/subdomain-takeover
cd subdomain-takeover
cargo build --release
```

## 🚀 Usage

```bash
# Basic scan with CT logs and brute force
subtake -d example.com

# Quick scan with BBOT fast mode
subtake -d example.com --bbot --bbot-mode fast

# Comprehensive scan with all features
subtake -d example.com --bbot --bbot-mode baddns --permute --recursive --max-subdomains 5000

# CT logs + brute force only
subtake -d example.com

# Only CT logs, no brute force
subtake -d example.com --no-brute-force

# Only brute force, no CT logs
subtake -d example.com --no-ct-logs

# Do not follow HTTP redirects
subtake -d example.com --no-follow-redirects

# Use custom wordlist
subtake -d example.com -w /path/to/wordlist.txt

# High concurrency for large scans
subtake -d example.com -c 200 --http-concurrency 100

# Only show vulnerable subdomains in the console listing
# (JSON/CSV/TXT output still contains all results)
subtake -d example.com --only-vulnerable

# Silent mode (suppresses console output; still writes JSON, .txt and .csv)
subtake -d example.com --silent

# Re-check stored DNS evidence for high-confidence findings (does not verify claimability)
subtake -d example.com --validate

# Custom DNS resolver (bare IP, host:port, or [IPv6]:port)
subtake -d example.com --resolver 8.8.8.8
subtake -d example.com --resolver 1.1.1.1:5353
subtake -d example.com --resolver '[::1]:53'

# Limit subdomains to check
subtake -d example.com --max-subdomains 1000

# Enable subdomain permutations
subtake -d example.com --permute

# Enable recursive brute force (sub-subdomains)
subtake -d example.com --recursive

# Custom output file
subtake -d example.com -o my-results.json

# Verbose debug logging to stderr
subtake -d example.com --verbose
```

## 🔧 BBOT Modes

| Mode | Description | Best For |
|------|-------------|----------|
| `fast` | Passive subdomain-enum modules (quick) | Quick reconnaissance |
| `passive` | Passive modules only (no active connections) | Stealth enumeration |
| `active` | Active + passive subdomain-enum modules | Comprehensive discovery |
| `baddns` | Subdomain takeover detection modules (`baddns-heavy`) | Takeover hunting |
| `subdomain-enum` | Comprehensive subdomain enumeration | Maximum coverage |

## 📊 Output Formats

### JSON (default)

```json
{
  "target_domain": "example.com",
  "scan_timestamp": "2026-10-19T17:58:24.508918108+00:00",
  "total_subdomains_checked": 100,
  "total_resolved": 12,
  "total_matched": 2,
  "vulnerable_count": 2,
  "results": [
    {
      "subdomain": "dev.example.com",
      "vulnerable": true,
      "provider": {"id": "aws_s3", "name": "AWS S3"},
      "service_name": "AWS S3",
      "cname": "dev-example-com.s3.amazonaws.com",
      "fingerprints": [
        {
          "provider": {"id": "aws_s3", "name": "AWS S3"},
          "service_name": "AWS S3",
          "cname": "dev-example-com.s3.amazonaws.com",
          "evidence": ["S3 bucket does not exist - can be claimed"],
          "confidence": "high"
        }
      ],
      "http_status": 404,
      "http_body_snippet": "NoSuchBucket...",
      "error": null,
      "timestamp": "2026-10-19T17:58:24.123456789+00:00",
      "validation": null
    }
  ],
  "metadata": {
    "ct_logs_enabled": true,
    "brute_force_enabled": true,
    "bbot_enabled": true,
    "bbot_mode": "baddns",
    "permute_enabled": true,
    "recursive_enabled": true,
    "wordlist_used": null,
    "concurrency": 100,
    "http_concurrency": 50,
    "timeout_seconds": 10,
    "duration_seconds": 45.2,
    "subdomains_per_second": null
  }
}
```

`total_subdomains_checked` is the number of unique candidate subdomains
submitted to DNS resolution (after `--max-subdomains` truncation),
`total_resolved` is how many had non-wildcard DNS data, and `total_matched` is
the number of provider-matched entries in `results` (the JSON/CSV/TXT result
rows). `confidence` is lowercase in JSON (`high`/`medium`/`low`) and
Debug-capitalised in CSV (`High`/`Medium`/`Low`). Use `--verbose` (`-v`) to
enable debug logging of DNS/HTTP decisions to stderr.

### Text Summary (`results.txt`)

```
Subdomain Takeover Scan Results
================================

Target Domain: example.com
Scan Time: 2026-10-19T17:58:24.508918108+00:00
Total Subdomains Checked: 100
Total Resolved: 12
Matched Results: 2
Vulnerable Subdomains: 2

VULNERABLE SUBDOMAINS:
----------------------

Subdomain: dev.example.com
  Provider: AWS S3
  CNAME: dev-example-com.s3.amazonaws.com
  HTTP Status: 404
  Evidence: S3 bucket does not exist - can be claimed (Confidence: High)
  Response Snippet: NoSuchBucket...

ALL MATCHED RESULTS (provider matches only):
-------------------------------------------

dev.example.com - VULNERABLE
  CNAME: dev-example-com.s3.amazonaws.com
  Fingerprint: AWS S3 - S3 bucket does not exist - can be claimed
```

The text summary reports candidate, resolved and provider-matched counts
separately. Its "ALL MATCHED RESULTS" section lists only provider-matched
entries (the same rows as JSON `results` and CSV), not every resolved
subdomain.

### CSV (`results.csv`)

Fields are quoted per RFC 4180 when needed (commas, quotes, newlines) and
values that begin with `=`, `+`, `-` or `@` are prefixed with `'` to neutralise
spreadsheet formula injection. The schema has 11 columns:

```csv
subdomain,vulnerable,provider,service_name,cname,http_status,confidence,evidence,timestamp,validation_claimable,validation_details
dev.example.com,true,aws_s3,AWS S3,dev-example-com.s3.amazonaws.com,404,High,S3 bucket does not exist - can be claimed,2026-10-19T17:58:24.123456789+00:00,,
```

`--silent` suppresses the console/progress output only; JSON, `.txt` and `.csv`
files are still written. `--only-vulnerable` filters only the console listing.

## ☁️ Cloud Providers Detected

The embedded provider database (42 providers) is kept consistent with
`data/parsed-providers.json`. Only providers that are actually reachable by at
least one matching strategy (CNAME, A/AAAA or NS pattern) are shipped, because
the old cross-provider body-signature fallback was removed to avoid false
positives. Confidence is derived from the upstream status:

- **Vulnerable** → `High`: a confirmed signature or dangling CNAME is reported as vulnerable.
- **Edge case** → `Medium`: a confirmed signature or dangling CNAME is reported as vulnerable; NS-only evidence is downgraded and not marked vulnerable.
- **Not vulnerable** → `Low`: matches are still reported for visibility but are never marked vulnerable.

NS-based evidence is always downgraded one confidence level and cannot mark a
finding as vulnerable on its own.

Excluded from the embedded database (34 providers with no matchable DNS
pattern and/or no status in `parsed-providers.json`): `cloudflare_pages`, `campaign_monitor`, `canny`, `cargo_collective`, `frontify`, `getresponse`, `intercom`, `landingi`, `mashery`, `pingdom`, `readthedocs`, `short_io`, `smartling`, `tilda`, `tumblr`, `zendesk`, `cloudfront`, `desk`, `dreamhost`, `feedpress`, `fly_io`, `freshdesk`, `key_cdn`, `kinsta`, `mailchimp`, `smugsmug`, `bitbucket_org`, `unbounce`, `uservoice`, `google_cloud_storage`, `google_sites`, `hubspot`, `instapage`, `sendgrid`.

| Provider | ID | Status | Confidence | DNS Patterns | Takeover Signatures |
|----------|----|--------|------------|--------------|---------------------|
| AWS S3 | `aws_s3` | Vulnerable | High | CNAME: s3.amazonaws.com, s3-website, .s3.amazonaws.com, s3-website-, .s3-website. | S3 bucket does not exist - can be claimed; S3 object not found - bucket may exist but is unclaimed |
| AWS Elastic Beanstalk | `aws_elastic_beanstalk` | Vulnerable | High | CNAME: elasticbeanstalk.com | NXDOMAIN - Elastic Beanstalk environment not found |
| GitHub Pages | `github_pages` | Edge case | Medium | CNAME: github.io, githubusercontent.com, github.com; A: 185.199.108.153, 185.199.109.153, 185.199.110.153, 185.199.111.153 | GitHub Pages site not found - can be claimed |
| Heroku | `heroku` | Edge case | Medium | CNAME: herokuapp.com, herokudns.com, herokussl.com | Heroku app not found - can be claimed |
| Microsoft Azure Web App | `azure_webapp` | Vulnerable | High | CNAME: azurewebsites.net, cloudapp.net, cloudapp.azure.com, trafficmanager.net, azure-api.net, azurehdinsight.net, azureedge.net, azurecontainer.io, database.windows.net, azuredatalakestore.net, search.windows.net, azurecr.io, redis.cache.windows.net, servicebus.windows.net, visualstudio.com | Azure Web App not found or stopped - can be claimed; NXDOMAIN - Azure resource not found |
| Netlify | `netlify` | Edge case | Medium | CNAME: netlify.app, netlify.com; A: 75.2.60.5, 99.83.190.102, 104.198.14.52 | Netlify site not found - can be claimed |
| Fastly | `fastly` | Not vulnerable | Low | CNAME: fastly.net, fastlylb.net, edgekey.net, edgesuite.net | Fastly domain not configured - can be claimed |
| Shopify | `shopify` | Edge case | Medium | CNAME: myshopify.com, shopify.com; A: 23.227.38.65, 23.227.38.32 | Shopify store not found - can be claimed |
| GitLab Pages | `gitlab_pages` | Not vulnerable | Low | CNAME: gitlab.io, gitlab-pages.gitlab.io; A: 35.185.44.232 | GitLab Pages project not found - can be claimed |
| Vercel | `vercel` | Edge case | Medium | CNAME: vercel.app, now.sh, vercel-dns.com; A: 76.76.21.21, 76.76.21.98 | Vercel deployment not found - can be claimed |
| Firebase Hosting | `firebase` | Not vulnerable | Low | CNAME: firebaseapp.com, web.app | Firebase site not found - can be claimed |
| Bitbucket Pages | `bitbucket` | Vulnerable | High | CNAME: bitbucket.io | Bitbucket Pages repository not found - can be claimed |
| Surge.sh | `surge` | Vulnerable | High | CNAME: surge.sh, na-west1.surge.sh | Surge project not found - can be claimed |
| Pantheon | `pantheon` | Vulnerable | High | CNAME: pantheonsite.io, gotpantheon.com | Pantheon site not configured - can be claimed |
| Acquia Cloud | `acquia` | Not vulnerable | Low | CNAME: acquia-sites.com, acsitefactory.com | Acquia site not found - can be claimed |
| Ghost(Pro) | `ghost` | Vulnerable | High | CNAME: ghost.io, ghost.org | Ghost publication not found - can be claimed |
| Webflow | `webflow` | Edge case | Medium | CNAME: webflow.io, webflow.com | Webflow page not found - can be claimed |
| Wix | `wix` | Edge case | Medium | CNAME: wixsite.com, wix.com | Wix site removed - can be claimed |
| Squarespace | `squarespace` | Not vulnerable | Low | CNAME: squarespace.com, sqsp.net | Squarespace page not found - can be claimed |
| Agile CRM | `agile_crm` | Vulnerable | High | CNAME: agilecrm.com | Agile CRM page not found - can be claimed |
| Anima | `anima` | Vulnerable | High | CNAME: animaapp.io | Anima page not found - can be claimed |
| Digital Ocean | `digitalocean` | Vulnerable | High | NS: digitalocean.com, ns1.digitalocean.com, ns2.digitalocean.com, ns3.digitalocean.com | Domain uses DO name servers with no records in DO |
| Discourse | `discourse` | Vulnerable | High | CNAME: trydiscourse.com | NXDOMAIN - Discourse site not found |
| Gemfury | `gemfury` | Vulnerable | High | CNAME: furyns.com | Gemfury page not found - can be claimed |
| HatenaBlog | `hatena_blog` | Vulnerable | High | CNAME: hatenablog.com | Hatena Blog not found - can be claimed |
| Help Juice | `help_juice` | Vulnerable | High | CNAME: helpjuice.com | Help Juice page not found - can be claimed |
| Help Scout | `help_scout` | Vulnerable | High | CNAME: helpscoutdocs.com | Help Scout docs not found - can be claimed |
| Helprace | `helprace` | Vulnerable | High | CNAME: helprace.com | Helprace redirect - can be claimed |
| JetBrains YouTrack | `jetbrains_youtrack` | Vulnerable | High | CNAME: youtrack.cloud | JetBrains YouTrack not registered - can be claimed |
| LaunchRock | `launchrock` | Vulnerable | High | CNAME: launchrock.com | LaunchRock error - can be claimed |
| Microsoft Azure | `microsoft_azure` | Vulnerable | High | CNAME: cloudapp.net, cloudapp.azure.com, azurewebsites.net, blob.core.windows.net, azure-api.net, azurehdinsight.net, azureedge.net, azurecontainer.io, database.windows.net, azuredatalakestore.net, search.windows.net, azurecr.io, redis.cache.windows.net, servicebus.windows.net, visualstudio.com, azurehdinsight.net | NXDOMAIN - Azure resource not found |
| Ngrok | `ngrok` | Vulnerable | High | CNAME: ngrok.io | Ngrok tunnel not found - can be claimed |
| Readme.io | `readme_io` | Vulnerable | High | CNAME: readme.io | Readme.io project not found - can be claimed |
| SmartJobBoard | `smartjobboard` | Vulnerable | High | CNAME: smartjobboard.com; A: 52.16.160.97 | SmartJobBoard expired - can be claimed |
| Strikingly | `strikingly` | Vulnerable | High | CNAME: s.strikinglydns.com | Strikingly page not found - can be claimed |
| SurveySparrow | `surveysparrow` | Vulnerable | High | CNAME: surveysparrow.com | SurveySparrow account not found - can be claimed |
| Uberflip | `uberflip` | Vulnerable | High | CNAME: read.uberflip.com | Uberflip hub not found - can be claimed |
| Uptimerobot | `uptimerobot` | Vulnerable | High | CNAME: stats.uptimerobot.com | Uptimerobot status page not found - can be claimed |
| WordPress | `wordpress` | Vulnerable | High | CNAME: wordpress.com | WordPress.com site not registered - can be claimed |
| Worksites | `worksites` | Vulnerable | High | CNAME: worksites.net; A: 69.164.223.206 | Worksites site not found - can be claimed |
| Airee.ru | `airee_ru` | Vulnerable | High | CNAME: airee.ru | Airee.ru service unpaid - can be claimed |
| JetBrains | `jetbrains` | Vulnerable | High | CNAME: youtrack.cloud | JetBrains YouTrack not registered - can be claimed |
## 📋 Configuration

### Wordlists

- **Default**: 5000 common subdomain names (SecLists top 1M - 5000 most common)
- **Extended**: Default + permutations, regional variations, numbered variants
- **Minimal**: 60 most common for quick scans
- Use `-w /path/to/wordlist.txt` for custom wordlist (one subdomain per line)

### Rate Limiting

- `--ct-rate-limit`: paces requests to the CT log sources (requests per second, default: 10; `0` disables pacing)
- Concurrency controlled via `-c` (DNS) and `--http-concurrency` (HTTP); both must be greater than 0
- BBOT timeout scales with mode (fast=5x, passive=10x, active=15x base timeout); unknown `--bbot-mode` values are rejected
- `--max-permutations`: cap on generated permutation candidates (default: 100000)
- `--dns-timeout`: per-attempt DNS query timeout in seconds (default: 2)
- `--dns-attempts`: DNS query attempts per lookup (default: 1)
- `--max-subdomains`: caps both reported results and candidate DNS work in brute force, permutation prefilter and recursive phases

### BBOT Requirements

```bash
# Install via pipx (recommended)
pipx install bbot

# Or via pip
pip install bbot
```

### Redirects and SSRF Protections

- Before every HTTP request/redirect hop the target host is resolved and rejected if any address is loopback, private, link-local, CGNAT, multicast, unspecified or another non-public range.
- With redirects enabled (default; disable with `--no-follow-redirects`), at most 10 hops are followed.
- A cross-host redirect is followed only when the destination is in the same registrable domain as the initial host (e.g. `example.com` → `www.example.com`) or is a known provider hostname, **and** resolves only to public IPs.
- Arbitrary cross-host, private/loopback/link-local, and non-HTTP(S) redirects are blocked.

## ⚙️ Performance

- Concurrent DNS resolution (default 100)
- DNS query timeout/attempts configurable (`--dns-timeout`, default 2s; `--dns-attempts`, default 1); fast-fail on NXDOMAIN/NODATA
- Brute-force/permutation prefilter queries only A/AAAA + CNAME per candidate
- `--max-subdomains` caps both output size and DNS candidate work for brute force/permutations/recursion
- Concurrent HTTP checks (default 50)
- Bounded task spawning (worker permits acquired before spawning) so memory stays bounded on large inputs
- Async/await with tokio for efficient I/O
- Wildcard DNS detected and filtered during brute force and resolution (A/AAAA IPs plus CNAME, MX, TXT and NS records; a wildcard must produce the same exact response signature on multiple random labels)
- Permutation candidates pre-filtered with a fast DNS existence check that also recognises dangling CNAMEs
- Target domains are validated as strict ASCII hostnames; CT log query values are URL-encoded
- Single HTTP request per subdomain (shared across all provider signature checks)
- HTTP fetching blocks private/loopback/link-local targets. Redirects are followed manually per hop: same-host, same registrable domain (e.g. `example.com` → `www.example.com`) and known cloud-provider hosts are allowed only if they resolve to public IPs; arbitrary cross-host, private-IP and non-HTTP(S) redirects are blocked
- Response bodies read with hard byte caps (100 KB for takeover checks, 16 MB for CT log API responses)
- CSV output is RFC 4180 escaped and formula-neutralised
- Progress bars with real-time counters
- Optimized release builds with LTO (Link Time Optimization)
- Release binary at `target/release/subtake`

Measured on `dsb.dk` (bounded QA runs, 2026-12-16, output under `/tmp/opencode/subtake-full-qa/`):

- 5 fake labels against wildcard MX with `--resolver 8.8.8.8 -c 20 --max-subdomains 20`: **0 found, 0 resolved, 0 checked** in **0.48s** (before fix: 5 found / 5 resolved).
- CT + brute force with `--resolver 8.8.8.8 --max-subdomains 1500 -c 50 --timeout 8`: **158** unique candidates checked, **110** resolved, **13** provider-matched, **0** vulnerable in **18.61s**.
- `--no-ct-logs --permute --max-permutations 1000 --max-subdomains 500 --resolver 8.8.8.8 -c 50 --timeout 8`: **34** unique checked, **34** resolved, **3** matched, **0** vulnerable in **17.62s** (23.35s with `1.1.1.1`).
- Brute-force/permutation prefilter now performs only A/AAAA + CNAME lookups per candidate (MX/TXT/NS are skipped there), and `--max-subdomains` caps candidate DNS work so bounded scans finish well under 60s in these runs.

## 📄 License

MIT License - See LICENSE file for details.

## ⚠️ Disclaimer

This tool is for authorized security testing only. Only scan domains you own or have explicit permission to test. Subdomain takeover detection may trigger security alerts on monitored infrastructure.
