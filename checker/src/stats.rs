//! Aggregate usage counters, served at /statistics and saved in the state directory.
//!
//! Only counts are kept: no hostnames, no client addresses, and no User-Agent strings (browsers
//! are reduced to a family name before counting).

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::probe::Report;

const KEEP_DAYS: usize = 90;
const SAVE_EVERY: Duration = Duration::from_secs(60);

type Counts = BTreeMap<String, u64>;

/// Browser checks: requests to /api/me, one per page view.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Browsers {
    pub checks: u64,
    pub verdicts: Counts,
    pub groups: Counts,
    pub tls_versions: Counts,
    /// How many were warned about a missing key share, by group.
    pub missing_key_share_warnings: Counts,
    /// Verdicts per browser family.
    pub by_browser: BTreeMap<String, Counts>,
}

/// Site checks: requests to /api/check.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Sites {
    pub requests: u64,
    pub invalid_hostnames: u64,
    pub served_from_cache: u64,
    pub rate_limited: u64,
    pub busy: u64,
    /// Probes actually made, and how they scored. "error" means the site gave no TLS answer.
    pub probes: u64,
    pub verdicts: Counts,
    pub groups: Counts,
    pub tls_versions: Counts,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Day {
    pub browser_checks: u64,
    pub site_checks: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Stats {
    /// When counting started (Unix time).
    pub since: u64,
    pub browsers: Browsers,
    pub sites: Sites,
    /// Requests per UTC day, for the last 90 days with any.
    pub daily: BTreeMap<String, Day>,
}

fn bump(counts: &mut Counts, key: &str) {
    *counts.entry(key.to_string()).or_default() += 1;
}

fn count_report(report: &Report, verdicts: &mut Counts, groups: &mut Counts, versions: &mut Counts) {
    bump(verdicts, &report.verdict);
    if let Some(group) = &report.group {
        bump(groups, group);
    }
    if let Some(version) = &report.tls_version {
        bump(versions, version);
    }
}

/// Reduce a User-Agent header to a browser family. The header itself is never kept.
pub fn browser_family(user_agent: Option<&str>) -> &'static str {
    let Some(ua) = user_agent else { return "none" };
    // Order matters: Edge and Opera also say Chrome, and Chrome also says Safari.
    for (needle, family) in [
        ("Edg/", "Edge"),
        ("EdgA/", "Edge"),
        ("EdgiOS/", "Edge"),
        ("OPR/", "Opera"),
        ("SamsungBrowser/", "Samsung Internet"),
        ("Firefox/", "Firefox"),
        ("FxiOS/", "Firefox"),
        ("Chrome/", "Chrome"),
        ("CriOS/", "Chrome"),
        ("Safari/", "Safari"),
        ("curl/", "curl"),
    ] {
        if ua.contains(needle) {
            return family;
        }
    }
    "other"
}

/// Days since the Unix epoch to a "YYYY-MM-DD" UTC date (the civil-from-days algorithm).
fn utc_date(unix: u64) -> String {
    let z = (unix / 86_400) as i64 + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!("{year:04}-{month:02}-{day:02}")
}

fn escape(text: &str) -> String {
    text.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;")
}

fn percent(part: u64, whole: u64) -> String {
    (100 * part + whole / 2).checked_div(whole).map_or_else(|| "–".into(), |p| format!("{p}%"))
}

/// A two-column table of counts, largest first, with each row's share of `total`.
fn counts_table(heading: &str, counts: &Counts, total: u64) -> String {
    let mut rows: Vec<(&String, &u64)> = counts.iter().collect();
    rows.sort_by(|a, b| b.1.cmp(a.1).then(a.0.cmp(b.0)));
    let mut html =
        format!("<table><thead><tr><th>{}</th><th>Count</th><th>Share</th></tr></thead><tbody>", escape(heading));
    for (name, count) in rows {
        html += &format!("<tr><td>{}</td><td>{count}</td><td>{}</td></tr>", escape(name), percent(*count, total));
    }
    if counts.is_empty() {
        html += "<tr><td colspan=\"3\">Nothing yet.</td></tr>";
    }
    html + "</tbody></table>"
}

/// The statistics as a self-contained page.
pub fn render(stats: &Stats) -> String {
    let b = &stats.browsers;
    let s = &stats.sites;
    let mut families: Vec<(&String, &Counts)> = b.by_browser.iter().collect();
    families.sort_by_key(|(name, counts)| (std::cmp::Reverse(counts.values().sum::<u64>()), name.to_string()));
    let mut by_browser = String::new();
    for (family, counts) in families {
        let get = |verdict: &str| counts.get(verdict).copied().unwrap_or(0);
        let total: u64 = counts.values().sum();
        by_browser += &format!(
            "<tr><td>{}</td><td>{total}</td><td>{} <small>({})</small></td><td>{} <small>({})</small></td><td>{} <small>({})</small></td></tr>",
            escape(family),
            percent(get("pass"), total),
            get("pass"),
            percent(get("moderate"), total),
            get("moderate"),
            percent(get("fail"), total),
            get("fail"),
        );
    }
    if b.by_browser.is_empty() {
        by_browser += "<tr><td colspan=\"5\">Nothing yet.</td></tr>";
    }
    let mut daily = String::new();
    for (date, day) in stats.daily.iter().rev() {
        daily +=
            &format!("<tr><td>{}</td><td>{}</td><td>{}</td></tr>", escape(date), day.browser_checks, day.site_checks);
    }
    if stats.daily.is_empty() {
        daily += "<tr><td colspan=\"3\">Nothing yet.</td></tr>";
    }
    format!(
        r#"<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <meta name="robots" content="noindex">
  <title>Checker statistics</title>
  <style>
    html {{ font: 15px/1.5 "Helvetica Neue", Helvetica, Arial, sans-serif; -webkit-font-smoothing: antialiased; }}
    @media (min-width: 30rem) {{ html {{ font-size: 18px; }} }}
    body {{ margin: 2rem 0 5rem; color: #333; }}
    .container {{ max-width: 50rem; margin: 0 auto; padding: 0 1rem; }}
    a {{ color: #0074d9; text-decoration: none; }}
    h1, h2 {{ margin: 0 0 1rem -0.1rem; line-height: 1; color: #111; }}
    h1 {{ font-size: 2rem; }}
    h2 {{ margin-top: 2.5rem; font-size: 1.2rem; }}
    p, table {{ margin-top: 0; margin-bottom: 1rem; }}
    table {{ width: 100%; border: 1px solid #ccc; border-collapse: collapse; }}
    td, th {{ padding: .25rem .5rem; border: 1px solid #ccc; text-align: left; vertical-align: top; }}
    th {{ background: #f5f5f5; font-weight: bold; }}
    small {{ color: #808080; }}
  </style>
</head>
<body>
<div class="container">
<h1>Checker statistics</h1>
<p>Counts for <a href="https://p256.we-have-a-problem.com/">p256.we-have-a-problem.com</a> since {since}. Only totals are kept: no hostnames, client addresses or User-Agent strings. Also available as <a href="/statistics.json">JSON</a>.</p>

<h2>Browser checks</h2>
<p>{browser_checks} checks, one per page view.</p>
{browser_verdicts}
<table><thead><tr><th>Browser</th><th>Checks</th><th>Pass</th><th>Moderate</th><th>Fail</th></tr></thead><tbody>{by_browser}</tbody></table>
{browser_groups}
{browser_versions}
{missing_shares}

<h2>Site checks</h2>
<p>{site_requests} requests: {probes} probed, {cached} answered from cache, {invalid} with an invalid hostname, {limited} rate limited, {busy} refused while busy.</p>
{site_verdicts}
{site_groups}
{site_versions}

<h2>Per day (UTC)</h2>
<table><thead><tr><th>Date</th><th>Browser checks</th><th>Site checks</th></tr></thead><tbody>{daily}</tbody></table>
</div>
</body>
</html>
"#,
        since = utc_date(stats.since),
        browser_checks = b.checks,
        browser_verdicts = counts_table("Browser result", &b.verdicts, b.checks),
        browser_groups = counts_table("Browser key exchange", &b.groups, b.checks),
        browser_versions = counts_table("Browser TLS version", &b.tls_versions, b.checks),
        missing_shares = counts_table("Warned: no key share for", &b.missing_key_share_warnings, b.checks),
        site_requests = s.requests,
        probes = s.probes,
        cached = s.served_from_cache,
        invalid = s.invalid_hostnames,
        limited = s.rate_limited,
        busy = s.busy,
        site_verdicts = counts_table("Site result", &s.verdicts, s.probes),
        site_groups = counts_table("Site key exchange", &s.groups, s.probes),
        site_versions = counts_table("Site TLS version", &s.tls_versions, s.probes),
    )
}

pub struct Recorder {
    stats: Mutex<Stats>,
    dirty: AtomicBool,
    file: PathBuf,
}

/// What became of a request to /api/check.
pub enum SiteCheck<'a> {
    InvalidHostname,
    ServedFromCache,
    RateLimited,
    Busy,
    Probed(&'a Report),
}

impl Recorder {
    /// Load saved counters, or start from zero.
    pub fn load(file: PathBuf) -> Arc<Self> {
        let mut stats = match std::fs::read(&file) {
            Ok(bytes) => serde_json::from_slice(&bytes).unwrap_or_else(|e| {
                eprintln!("statistics: ignoring unreadable {}: {e}", file.display());
                Stats::default()
            }),
            Err(_) => Stats::default(),
        };
        if stats.since == 0 {
            stats.since = crate::top::now();
        }
        Arc::new(Self { stats: Mutex::new(stats), dirty: AtomicBool::new(false), file })
    }

    fn update(&self, f: impl FnOnce(&mut Stats, &mut Day)) {
        let mut stats = self.stats.lock().unwrap();
        let today = utc_date(crate::top::now());
        let mut day = stats.daily.remove(&today).unwrap_or_default();
        f(&mut stats, &mut day);
        stats.daily.insert(today, day);
        while stats.daily.len() > KEEP_DAYS {
            stats.daily.pop_first();
        }
        self.dirty.store(true, Ordering::Relaxed);
    }

    pub fn browser_check(&self, report: &Report, missing_shares: &[&str], user_agent: Option<&str>) {
        let family = browser_family(user_agent);
        self.update(|stats, day| {
            let b = &mut stats.browsers;
            b.checks += 1;
            count_report(report, &mut b.verdicts, &mut b.groups, &mut b.tls_versions);
            for group in missing_shares {
                bump(&mut b.missing_key_share_warnings, group);
            }
            bump(b.by_browser.entry(family.to_string()).or_default(), &report.verdict);
            day.browser_checks += 1;
        });
    }

    pub fn site_check(&self, outcome: SiteCheck<'_>) {
        self.update(|stats, day| {
            let s = &mut stats.sites;
            s.requests += 1;
            day.site_checks += 1;
            match outcome {
                SiteCheck::InvalidHostname => s.invalid_hostnames += 1,
                SiteCheck::ServedFromCache => s.served_from_cache += 1,
                SiteCheck::RateLimited => s.rate_limited += 1,
                SiteCheck::Busy => s.busy += 1,
                SiteCheck::Probed(report) => {
                    s.probes += 1;
                    count_report(report, &mut s.verdicts, &mut s.groups, &mut s.tls_versions);
                }
            }
        });
    }

    pub fn snapshot(&self) -> Stats {
        self.stats.lock().unwrap().clone()
    }

    /// Write the counters to disk whenever they have changed, forever.
    pub async fn save_periodically(self: Arc<Self>) {
        loop {
            tokio::time::sleep(SAVE_EVERY).await;
            if !self.dirty.swap(false, Ordering::Relaxed) {
                continue;
            }
            let json = serde_json::to_vec_pretty(&self.snapshot()).expect("serializable");
            let tmp = self.file.with_extension("json.tmp");
            let saved = async {
                tokio::fs::write(&tmp, json).await?;
                tokio::fs::rename(&tmp, &self.file).await
            };
            if let Err(e) = saved.await {
                eprintln!("statistics: could not save {}: {e}", self.file.display());
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dates() {
        assert_eq!(utc_date(0), "1970-01-01");
        assert_eq!(utc_date(951_782_400), "2000-02-29");
        assert_eq!(utc_date(1_796_325_370), "2026-12-03");
        assert_eq!(utc_date(1_798_761_599), "2026-12-31");
        assert_eq!(utc_date(1_798_761_600), "2027-01-01");
    }

    #[test]
    fn browser_families() {
        let chrome =
            "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0.0.0 Safari/537.36";
        assert_eq!(browser_family(Some(chrome)), "Chrome");
        assert_eq!(browser_family(Some(&format!("{chrome} Edg/140.0.0.0"))), "Edge");
        assert_eq!(
            browser_family(Some("Mozilla/5.0 (X11; Linux x86_64; rv:145.0) Gecko/20100101 Firefox/145.0")),
            "Firefox"
        );
        let safari = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/26.0 Safari/605.1.15";
        assert_eq!(browser_family(Some(safari)), "Safari");
        assert_eq!(browser_family(Some("curl/8.5.0")), "curl");
        assert_eq!(browser_family(Some("python-requests/2.32")), "other");
        assert_eq!(browser_family(None), "none");
    }

    #[test]
    fn counters_add_up() {
        let recorder = Recorder::load(PathBuf::from("/nonexistent/stats.json"));
        let pass = Report::new(0x0304, Some(crate::probe::X25519MLKEM768), None, false);
        let fail = Report::new(0x0303, Some(crate::probe::X25519), None, false);
        recorder.browser_check(&pass, &[], Some("Firefox/145.0"));
        recorder.browser_check(&fail, &["X25519MLKEM768", "P-384"], Some("curl/8"));
        recorder.site_check(SiteCheck::Probed(&pass));
        recorder.site_check(SiteCheck::ServedFromCache);
        recorder.site_check(SiteCheck::InvalidHostname);
        let s = recorder.snapshot();
        assert_eq!((s.browsers.checks, s.browsers.verdicts["pass"], s.browsers.verdicts["fail"]), (2, 1, 1));
        assert_eq!(s.browsers.by_browser["Firefox"]["pass"], 1);
        assert_eq!(s.browsers.missing_key_share_warnings["P-384"], 1);
        assert_eq!(s.browsers.tls_versions["TLS 1.2"], 1);
        assert_eq!(
            (s.sites.requests, s.sites.probes, s.sites.served_from_cache, s.sites.invalid_hostnames),
            (3, 1, 1, 1)
        );
        let day = s.daily.values().next().unwrap();
        assert_eq!((s.daily.len(), day.browser_checks, day.site_checks), (1, 2, 3));
        let page = render(&s);
        assert!(page.contains("<td>Firefox</td><td>1</td><td>100% <small>(1)</small>"), "{page}");
        assert!(page.contains("<td>pass</td><td>1</td><td>50%</td>"));
    }
}
