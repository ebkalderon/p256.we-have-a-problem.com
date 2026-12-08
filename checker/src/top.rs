//! Probes the top of the Tranco list, counts how the sites score, and keeps the highest-ranked
//! ones that do not negotiate an ML-KEM hybrid. The result is cached on disk and refreshed
//! periodically.

use std::path::PathBuf;
use std::sync::{Arc, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use tokio::task::JoinSet;

use crate::probe::{self, Report};

const LATEST_LIST: &str = "https://tranco-list.eu/api/lists/date/latest";
const CONCURRENCY: usize = 16;
/// Report scores for the first this-many ranks, as well as for the whole scan.
const STAT_BUCKETS: [u32; 2] = [100, 1000];

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TopSite {
    pub rank: u32,
    /// The Tranco entry.
    pub domain: String,
    /// The host that answered: the domain itself, or www. in front of it.
    pub host: String,
    #[serde(flatten)]
    pub report: Report,
}

/// How the sites within the first `top` ranks scored.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Bucket {
    pub top: u32,
    /// Sites that answered a TLS handshake on port 443. The other counts add up to this.
    pub reached: u32,
    pub hybrid: u32,
    pub p384: u32,
    pub neither: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TopList {
    pub updated_at: u64,
    pub list_id: String,
    pub ranks_scanned: u32,
    /// Scores for the top 100, the top 1000 and so on, up to the scan limit.
    pub stats: Vec<Bucket>,
    /// The highest-ranked sites that did not negotiate the hybrid.
    pub sites: Vec<TopSite>,
}

pub struct Config {
    pub state_file: PathBuf,
    pub count: usize,
    pub scan_limit: u32,
    pub rescan: Duration,
}

pub type Shared = Arc<RwLock<Option<TopList>>>;

pub fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

async fn fetch_list(limit: u32) -> Result<(String, Vec<(u32, String)>), String> {
    #[derive(Deserialize)]
    struct Latest {
        list_id: String,
    }
    let client = reqwest::Client::builder()
        .user_agent("pqcheck")
        .timeout(Duration::from_secs(60))
        .build()
        .map_err(|e| e.to_string())?;
    let get = async |url: &str| -> Result<String, String> {
        let resp = client.get(url).send().await.map_err(|e| e.to_string())?;
        let resp = resp.error_for_status().map_err(|e| e.to_string())?;
        resp.text().await.map_err(|e| e.to_string())
    };
    let latest: Latest = serde_json::from_str(&get(LATEST_LIST).await?).map_err(|e| e.to_string())?;
    if !latest.list_id.chars().all(|c| c.is_ascii_alphanumeric()) {
        return Err("unexpected Tranco list id".into());
    }
    let csv = get(&format!("https://tranco-list.eu/download/{}/{limit}", latest.list_id)).await?;
    let entries: Vec<(u32, String)> = csv
        .lines()
        .filter_map(|line| {
            let (rank, domain) = line.trim().split_once(',')?;
            Some((rank.parse().ok()?, probe::normalize_host(domain).ok()?))
        })
        .collect();
    if entries.is_empty() {
        return Err("empty Tranco list".into());
    }
    Ok((latest.list_id, entries))
}

/// Tranco ranks registrable domains. Many only serve a site on www, so try that second.
async fn probe_domain(rank: u32, domain: String) -> Option<TopSite> {
    for host in [domain.clone(), format!("www.{domain}")] {
        if let (_, Ok(observed)) = probe::probe_host(&host, probe::DEFAULT_PORT).await {
            return Some(TopSite { rank, domain, host, report: Report::from_probe(&Ok(observed)) });
        }
    }
    // No TLS answer on either name (name servers, CDN-internal domains, ...): not a website we
    // can score, so it is skipped rather than listed.
    None
}

async fn scan(cfg: &Config) -> Result<TopList, String> {
    let (list_id, entries) = fetch_list(cfg.scan_limit).await?;
    let ranks_scanned = entries.last().map_or(0, |(rank, _)| *rank);
    let mut tops: Vec<u32> = STAT_BUCKETS.iter().copied().filter(|top| *top < ranks_scanned).collect();
    tops.push(ranks_scanned);
    let mut stats: Vec<Bucket> =
        tops.into_iter().map(|top| Bucket { top, reached: 0, hybrid: 0, p384: 0, neither: 0 }).collect();
    let mut sites = Vec::new();
    for chunk in entries.chunks(CONCURRENCY) {
        let mut tasks = JoinSet::new();
        for (rank, domain) in chunk.iter().cloned() {
            tasks.spawn(probe_domain(rank, domain));
        }
        for site in tasks.join_all().await.into_iter().flatten() {
            for bucket in stats.iter_mut().filter(|b| site.rank <= b.top) {
                bucket.reached += 1;
                match site.report.verdict.as_str() {
                    "pass" => bucket.hybrid += 1,
                    "moderate" => bucket.p384 += 1,
                    _ => bucket.neither += 1,
                }
            }
            if site.report.verdict != "pass" {
                sites.push(site);
            }
        }
    }
    sites.sort_by_key(|s| s.rank);
    sites.truncate(cfg.count);
    Ok(TopList { updated_at: now(), list_id, ranks_scanned, stats, sites })
}

/// Load the saved list, then keep it fresh forever.
pub async fn run(shared: Shared, cfg: Config) {
    if let Ok(bytes) = tokio::fs::read(&cfg.state_file).await {
        match serde_json::from_slice::<TopList>(&bytes) {
            Ok(list) => *shared.write().unwrap() = Some(list),
            Err(e) => eprintln!("top list: ignoring unreadable {}: {e}", cfg.state_file.display()),
        }
    }
    loop {
        let age = shared.read().unwrap().as_ref().map(|l| now().saturating_sub(l.updated_at));
        if age.is_none_or(|a| a >= cfg.rescan.as_secs()) {
            match scan(&cfg).await {
                Ok(list) => {
                    eprintln!("top list: scanned {} ranks, {} listed", list.ranks_scanned, list.sites.len());
                    let json = serde_json::to_vec_pretty(&list).expect("serializable");
                    let tmp = cfg.state_file.with_extension("json.tmp");
                    let saved = async {
                        tokio::fs::write(&tmp, json).await?;
                        tokio::fs::rename(&tmp, &cfg.state_file).await
                    };
                    if let Err(e) = saved.await {
                        eprintln!("top list: could not save {}: {e}", cfg.state_file.display());
                    }
                    *shared.write().unwrap() = Some(list);
                }
                Err(e) => eprintln!("top list: scan failed, will retry: {e}"),
            }
        }
        tokio::time::sleep(Duration::from_secs(15 * 60)).await;
    }
}
