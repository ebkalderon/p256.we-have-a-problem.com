//! pqcheck: an HTTPS JSON API that reports which TLS key exchange group a website picks, which
//! group the calling browser negotiated with this server, and the highest-ranked sites that do
//! not negotiate an ML-KEM hybrid.

mod probe;
mod stats;
mod top;

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use axum::extract::{Query, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Extension, Json, Router};
use clap::{Parser, Subcommand};
use hyper_util::rt::{TokioIo, TokioTimer};
use hyper_util::service::TowerToHyperService;
use rustls::crypto::SupportedKxGroup;
use rustls::crypto::aws_lc_rs;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::{ClientHello, NoServerSessionStorage, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use rustls::{HandshakeKind, NamedGroup, ServerConfig};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;
use tokio_rustls::LazyConfigAcceptor;

use probe::Report;
use stats::SiteCheck;

#[derive(Parser)]
#[command(version, about)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Run the API server.
    Serve(ServeArgs),
    /// Probe one host and print the result as JSON.
    Probe {
        /// A hostname, optionally with a port: example.com:8443.
        host: String,
        /// Connect to this address instead of resolving the host (for testing; no address checks).
        #[arg(long)]
        connect: Option<SocketAddr>,
    },
}

#[derive(Parser)]
struct ServeArgs {
    /// Address to listen on.
    #[arg(long, env = "PQCHECK_LISTEN", default_value = "127.0.0.1:8256")]
    listen: SocketAddr,
    /// Certificate chain (PEM, leaf first). Without it the server speaks plain HTTP, for local
    /// development: the browser check then has nothing to report.
    #[arg(long, env = "PQCHECK_TLS_CERT", requires = "tls_key")]
    tls_cert: Option<PathBuf>,
    /// Private key (PEM) for --tls-cert.
    #[arg(long, env = "PQCHECK_TLS_KEY", requires = "tls_cert")]
    tls_key: Option<PathBuf>,
    /// Value of Access-Control-Allow-Origin.
    #[arg(long, env = "PQCHECK_ALLOW_ORIGIN", default_value = "https://p256.we-have-a-problem.com")]
    allow_origin: String,
    /// Directory for the cached top list and the statistics.
    #[arg(long, env = "PQCHECK_STATE_DIR", default_value = ".")]
    state_dir: PathBuf,
    /// How many sites without an ML-KEM hybrid to list.
    #[arg(long, default_value_t = 15)]
    top_count: usize,
    /// How many Tranco ranks to scan. Scores are reported for the top 100, the top 1000, and
    /// this many.
    #[arg(long, default_value_t = 1000)]
    scan_limit: u32,
    /// Hours between rescans of the top list.
    #[arg(long, default_value_t = 24)]
    rescan_hours: u64,
    /// Site checks allowed per client address per minute.
    #[arg(long, default_value_t = 20)]
    checks_per_minute: u32,
}

const CACHE_TTL: Duration = Duration::from_secs(5 * 60);
const CACHE_MAX: usize = 20_000;
const MAX_CONCURRENT_PROBES: usize = 64;
const MAX_CONNECTIONS: usize = 2048;
const RELOAD_CERT_EVERY: Duration = Duration::from_secs(60 * 60);

#[derive(Clone, Serialize)]
struct CheckResponse {
    host: String,
    port: u16,
    /// The address that was probed. None if the name did not resolve to a public address.
    ip: Option<IpAddr>,
    checked_at: u64,
    #[serde(flatten)]
    report: Report,
}

struct AppState {
    cache: Mutex<HashMap<String, (Instant, CheckResponse)>>,
    /// Token buckets per client: (tokens, last refill).
    buckets: Mutex<HashMap<IpAddr, (f64, Instant)>>,
    checks_per_minute: f64,
    probes: Semaphore,
    top: top::Shared,
    stats: Arc<stats::Recorder>,
    allow_origin: HeaderValue,
}

/// What we know about the connection a request arrived on.
#[derive(Clone)]
struct ConnInfo {
    peer: IpAddr,
    /// None over plain HTTP.
    tls: Option<Report>,
    /// Groups the browser was warned it sent no key share for.
    missing_shares: Vec<&'static str>,
}

fn error(status: StatusCode, message: &str) -> Response {
    (status, Json(serde_json::json!({ "error": message }))).into_response()
}

/// Rate limit key: the address, or its /64 for IPv6, where one client holds a whole prefix.
fn client_key(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) if v6.to_ipv4_mapped().is_none() => {
            let s = v6.segments();
            IpAddr::V6([s[0], s[1], s[2], s[3], 0, 0, 0, 0].into())
        }
        other => other,
    }
}

fn cache_key(host: &str, port: u16) -> String {
    format!("{host}:{port}")
}

impl AppState {
    fn allow(&self, ip: IpAddr) -> bool {
        let mut buckets = self.buckets.lock().unwrap();
        let now = Instant::now();
        if buckets.len() > 50_000 {
            let rate = self.checks_per_minute;
            buckets.retain(|_, (tokens, at)| *tokens + now.duration_since(*at).as_secs_f64() / 60.0 * rate < rate);
        }
        let (tokens, at) = buckets.entry(client_key(ip)).or_insert((self.checks_per_minute, now));
        *tokens = (*tokens + now.duration_since(*at).as_secs_f64() / 60.0 * self.checks_per_minute)
            .min(self.checks_per_minute);
        *at = now;
        if *tokens < 1.0 {
            return false;
        }
        *tokens -= 1.0;
        true
    }

    fn cached(&self, host: &str, port: u16) -> Option<CheckResponse> {
        let cache = self.cache.lock().unwrap();
        cache.get(&cache_key(host, port)).filter(|(at, _)| at.elapsed() < CACHE_TTL).map(|(_, r)| r.clone())
    }

    fn store(&self, response: &CheckResponse) {
        let mut cache = self.cache.lock().unwrap();
        if cache.len() >= CACHE_MAX {
            cache.retain(|_, (at, _)| at.elapsed() < CACHE_TTL);
            if cache.len() >= CACHE_MAX {
                cache.clear();
            }
        }
        cache.insert(cache_key(&response.host, response.port), (Instant::now(), response.clone()));
    }
}

#[derive(Deserialize)]
struct CheckQuery {
    /// A hostname or URL, optionally with a port.
    host: String,
}

async fn check(
    State(state): State<Arc<AppState>>,
    Extension(conn): Extension<ConnInfo>,
    Query(q): Query<CheckQuery>,
) -> Response {
    let (host, port) = match probe::parse_target(&q.host) {
        Ok(t) => t,
        Err(e) => {
            state.stats.site_check(SiteCheck::InvalidHostname);
            return error(StatusCode::BAD_REQUEST, &e);
        }
    };
    if let Some(hit) = state.cached(&host, port) {
        state.stats.site_check(SiteCheck::ServedFromCache);
        return Json(hit).into_response();
    }
    if !state.allow(conn.peer) {
        state.stats.site_check(SiteCheck::RateLimited);
        return error(StatusCode::TOO_MANY_REQUESTS, "too many checks, try again in a minute");
    }
    let Ok(_permit) = state.probes.try_acquire() else {
        state.stats.site_check(SiteCheck::Busy);
        return error(StatusCode::SERVICE_UNAVAILABLE, "the checker is busy, try again shortly");
    };
    let (ip, observed) = probe::probe_host(&host, port).await;
    let report = Report::from_probe(&observed);
    state.stats.site_check(SiteCheck::Probed(&report));
    let response = CheckResponse { host, port, ip, checked_at: top::now(), report };
    state.store(&response);
    Json(response).into_response()
}

/// The key exchange this very connection negotiated: a check of the caller's browser.
async fn me(State(state): State<Arc<AppState>>, Extension(conn): Extension<ConnInfo>, headers: HeaderMap) -> Response {
    match conn.tls {
        Some(report) => {
            let user_agent = headers.get(header::USER_AGENT).and_then(|v| v.to_str().ok());
            state.stats.browser_check(&report, &conn.missing_shares, user_agent);
            Json(report).into_response()
        }
        None => error(StatusCode::NOT_IMPLEMENTED, "this server is running without TLS"),
    }
}

/// Aggregate counters as a page. Not linked from the site.
async fn statistics_page(State(state): State<Arc<AppState>>) -> Response {
    axum::response::Html(stats::render(&state.stats.snapshot())).into_response()
}

/// The same counters as JSON.
async fn statistics_json(State(state): State<Arc<AppState>>) -> Response {
    let json = serde_json::to_string_pretty(&state.stats.snapshot()).expect("serializable");
    ([(header::CONTENT_TYPE, "application/json")], json).into_response()
}

async fn top_list(State(state): State<Arc<AppState>>) -> Response {
    match state.top.read().unwrap().clone() {
        Some(list) => Json(list).into_response(),
        None => error(StatusCode::SERVICE_UNAVAILABLE, "the first scan is still running"),
    }
}

async fn headers(
    State(state): State<Arc<AppState>>,
    req: axum::extract::Request,
    next: axum::middleware::Next,
) -> Response {
    let mut resp = next.run(req).await;
    let h = resp.headers_mut();
    h.insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, state.allow_origin.clone());
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    // Each page load should make its own TLS handshake, not reuse one.
    h.insert(header::CONNECTION, HeaderValue::from_static("close"));
    resp
}

/// Serves the current certificate; `reload` swaps in a renewed one.
#[derive(Debug)]
struct Certificate(RwLock<Arc<CertifiedKey>>);

impl ResolvesServerCert for Certificate {
    fn resolve(&self, _: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        Some(self.0.read().unwrap().clone())
    }
}

fn load_certificate(
    provider: &rustls::crypto::CryptoProvider,
    cert: &Path,
    key: &Path,
) -> Result<CertifiedKey, String> {
    let chain: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(cert)
        .and_then(|certs| certs.collect())
        .map_err(|e| format!("{}: {e}", cert.display()))?;
    if chain.is_empty() {
        return Err(format!("{}: no certificates", cert.display()));
    }
    let key = PrivateKeyDer::from_pem_file(key).map_err(|e| format!("{}: {e}", key.display()))?;
    CertifiedKey::from_der(chain, key, provider).map_err(|e| e.to_string())
}

/// The server's TLS configurations, one per key exchange tier.
///
/// rustls picks the first group in the *client's* list that the server supports, and has no
/// switch for server preference. To put the ML-KEM hybrid first and P-384 second whatever the
/// client's order, each connection gets a configuration with only the best tier its ClientHello
/// offers. A browser without the hybrid is then asked (by HelloRetryRequest) for P-384 even if it
/// prefers X25519. X25519 and P-256 remain as the last tier so that every browser can connect
/// and be told its result.
struct TlsTiers {
    hybrid: Arc<ServerConfig>,
    p384: Arc<ServerConfig>,
    other: Arc<ServerConfig>,
    resolver: Arc<Certificate>,
}

impl TlsTiers {
    fn new(cert: &Path, key: &Path) -> Result<Self, String> {
        let certified = load_certificate(&aws_lc_rs::default_provider(), cert, key)?;
        let resolver = Arc::new(Certificate(RwLock::new(Arc::new(certified))));
        let config = |kx_groups: Vec<&'static dyn SupportedKxGroup>| -> Result<Arc<ServerConfig>, String> {
            let provider = rustls::crypto::CryptoProvider { kx_groups, ..aws_lc_rs::default_provider() };
            let mut config = ServerConfig::builder_with_provider(Arc::new(provider))
                .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
                .map_err(|e| e.to_string())?
                .with_no_client_auth()
                .with_cert_resolver(resolver.clone());
            config.alpn_protocols = vec![b"http/1.1".to_vec()];
            // No resumption: a resumed session would hide which group the browser negotiates today.
            config.session_storage = Arc::new(NoServerSessionStorage {});
            config.send_tls13_tickets = 0;
            Ok(Arc::new(config))
        };
        Ok(Self {
            hybrid: config(vec![aws_lc_rs::kx_group::X25519MLKEM768])?,
            p384: config(vec![aws_lc_rs::kx_group::SECP384R1])?,
            other: config(vec![aws_lc_rs::kx_group::X25519, aws_lc_rs::kx_group::SECP256R1])?,
            resolver,
        })
    }

    fn for_client(&self, hello: &ClientHello<'_>) -> Arc<ServerConfig> {
        let groups = hello.named_groups().unwrap_or_default();
        if groups.contains(&NamedGroup::X25519MLKEM768) {
            self.hybrid.clone()
        } else if groups.contains(&NamedGroup::secp384r1) {
            self.p384.clone()
        } else {
            self.other.clone()
        }
    }
}

/// Read the client's first TLS record without consuming it, to see which key shares it sent:
/// rustls does not expose them. None if it does not arrive whole within a few seconds.
async fn peek_first_record(tcp: &TcpStream) -> Option<Vec<u8>> {
    let mut buf = vec![0u8; 5 + 16384];
    let peek = async {
        loop {
            let n = tcp.peek(&mut buf).await.ok()?;
            if n == 0 {
                return None;
            }
            if n >= 5 {
                let total = 5 + u16::from_be_bytes([buf[3], buf[4]]) as usize;
                if total > buf.len() {
                    return None;
                }
                if n >= total {
                    return Some(total);
                }
            }
            // peek returns at once while data is buffered, so wait for more to arrive.
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    };
    let total = tokio::time::timeout(Duration::from_secs(5), peek).await.ok()??;
    buf.truncate(total);
    Some(buf)
}

/// Score the browser's connection. `shares` are the groups it sent key shares for, if known.
fn tls_report(conn: &rustls::ServerConnection, shares: Option<Vec<u16>>) -> (Report, Vec<&'static str>) {
    let version = conn.protocol_version().map_or(0, u16::from);
    let group = conn.negotiated_key_exchange_group().map(|g| u16::from(g.name()));
    let cipher = conn.negotiated_cipher_suite().map(|s| format!("{:?}", s.suite()));
    let hrr = conn.handshake_kind() == Some(HandshakeKind::FullWithHelloRetryRequest);
    let mut report = Report::new(version, group, cipher, hrr);
    let mut missing_shares = Vec::new();
    // This server asks for the hybrid or P-384 whenever the client lists them. Many servers
    // instead use a group the client sent a key share for, so a missing share is flagged, and
    // P-384 without a share fails. TLS 1.2 has no key shares.
    if version >= 0x0304 {
        let sent = |wanted: u16| match &shares {
            Some(sent) => Some(sent.contains(&wanted)),
            // Not seen directly: infer from the handshake where that is certain. A group that was
            // negotiated had a share unless a HelloRetryRequest was needed; this server always
            // negotiates the hybrid, then P-384, when the client lists them at all.
            None => match (group, wanted) {
                (Some(g), w) if g == w => Some(!hrr),
                (Some(probe::X25519MLKEM768), _) => None,
                _ => Some(false),
            },
        };
        for (wanted, name) in [(probe::X25519MLKEM768, "X25519MLKEM768"), (probe::SECP384R1, "P-384")] {
            // With the hybrid negotiated, a missing P-384 share is not worth a warning.
            if wanted == probe::SECP384R1 && group == Some(probe::X25519MLKEM768) {
                continue;
            }
            if sent(wanted) == Some(false) {
                if wanted == probe::SECP384R1 && group == Some(probe::SECP384R1) {
                    // P-384 was reached only because this server asked for it. Most servers pick
                    // from the key shares the client sent, so elsewhere this client ends up on a
                    // weaker group: that is a fail, not the warning that P-384 otherwise earns.
                    report.verdict = "fail".into();
                    report.warnings.push(
                        "Your browser accepts P-384 but did not send a key share for it. Sites typically won't \
                         select P-384 unless the client offers it proactively, so this counts as a fail."
                            .into(),
                    );
                } else {
                    report.warnings.push(format!("Your browser did not send a key share for {name}."));
                }
                missing_shares.push(name);
            }
        }
        if let Some(sent) = shares.as_ref().filter(|s| !s.is_empty() && !report.warnings.is_empty()) {
            let names = sent.iter().map(|g| probe::group_name(*g)).collect::<Vec<_>>().join(", ");
            report.warnings.push(format!("Key shares sent: {names}."));
        }
    }
    (report, missing_shares)
}

async fn serve_connection<IO>(io: IO, app: Router, info: ConnInfo)
where
    IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let service = TowerToHyperService::new(app.layer(Extension(info)));
    let mut http = hyper::server::conn::http1::Builder::new();
    http.timer(TokioTimer::new()).header_read_timeout(Duration::from_secs(10)).max_buf_size(16 * 1024);
    // Errors here are clients going away mid-request. Nothing to do, and nothing worth logging.
    let _ = http.serve_connection(TokioIo::new(io), service).await;
}

async fn serve(args: ServeArgs) -> Result<(), String> {
    let allow_origin = HeaderValue::from_str(&args.allow_origin).map_err(|e| format!("--allow-origin: {e}"))?;
    let tls = match (&args.tls_cert, &args.tls_key) {
        (Some(cert), Some(key)) => Some(Arc::new(TlsTiers::new(cert, key)?)),
        _ => None,
    };
    let state = Arc::new(AppState {
        cache: Mutex::new(HashMap::new()),
        buckets: Mutex::new(HashMap::new()),
        checks_per_minute: f64::from(args.checks_per_minute.max(1)),
        probes: Semaphore::new(MAX_CONCURRENT_PROBES),
        top: Arc::new(RwLock::new(None)),
        stats: stats::Recorder::load(args.state_dir.join("stats.json")),
        allow_origin,
    });
    tokio::spawn(state.stats.clone().save_periodically());
    tokio::spawn(top::run(
        state.top.clone(),
        top::Config {
            state_file: args.state_dir.join("top.json"),
            count: args.top_count,
            scan_limit: args.scan_limit,
            rescan: Duration::from_secs(args.rescan_hours.max(1) * 3600),
        },
    ));

    let app = Router::new()
        .route("/api/check", get(check))
        .route("/api/me", get(me))
        .route("/api/top", get(top_list))
        .route("/statistics", get(statistics_page))
        .route("/statistics.json", get(statistics_json))
        .route("/healthz", get(|| async { "ok" }))
        .layer(axum::middleware::from_fn_with_state(state.clone(), headers))
        .with_state(state);

    let listener = TcpListener::bind(args.listen).await.map_err(|e| format!("listen on {}: {e}", args.listen))?;
    eprintln!("listening on {} ({})", args.listen, if tls.is_some() { "https" } else { "plain http" });

    if let (Some(tiers), Some(cert), Some(key)) = (tls.clone(), args.tls_cert.clone(), args.tls_key.clone()) {
        // Pick up renewed certificates without a restart. A bad file keeps the old certificate.
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(RELOAD_CERT_EVERY).await;
                match load_certificate(&aws_lc_rs::default_provider(), &cert, &key) {
                    Ok(ck) => *tiers.resolver.0.write().unwrap() = Arc::new(ck),
                    Err(e) => eprintln!("certificate reload failed, keeping the current one: {e}"),
                }
            }
        });
    }

    let connections = Arc::new(Semaphore::new(MAX_CONNECTIONS));
    loop {
        let (tcp, peer) = match listener.accept().await {
            Ok(c) => c,
            Err(_) => {
                tokio::time::sleep(Duration::from_millis(50)).await;
                continue;
            }
        };
        let Ok(permit) = connections.clone().try_acquire_owned() else { continue };
        let app = app.clone();
        let tls = tls.clone();
        tokio::spawn(async move {
            let _permit = permit;
            let peer = peer.ip();
            let Some(tiers) = tls else {
                return serve_connection(tcp, app, ConnInfo { peer, tls: None, missing_shares: Vec::new() }).await;
            };
            let shares = peek_first_record(&tcp).await.and_then(|r| probe::client_key_share_groups(&r));
            let handshake = async {
                let start = LazyConfigAcceptor::new(rustls::server::Acceptor::default(), tcp).await.ok()?;
                let config = tiers.for_client(&start.client_hello());
                start.into_stream(config).await.ok()
            };
            let Ok(Some(stream)) = tokio::time::timeout(Duration::from_secs(10), handshake).await else {
                return;
            };
            let (report, missing_shares) = tls_report(stream.get_ref().1, shares);
            serve_connection(stream, app, ConnInfo { peer, tls: Some(report), missing_shares }).await;
        });
    }
}

#[tokio::main]
async fn main() {
    let result = match Cli::parse().command {
        Command::Serve(args) => serve(args).await,
        Command::Probe { host, connect } => match probe::parse_target(&host) {
            Ok((host, port)) => {
                let (ip, observed) = match connect {
                    Some(addr) => (Some(addr.ip()), probe::probe_addr(addr, &host).await),
                    None => probe::probe_host(&host, port).await,
                };
                let report = Report::from_probe(&observed);
                let response = CheckResponse { host, port, ip, checked_at: top::now(), report };
                println!("{}", serde_json::to_string_pretty(&response).expect("serializable"));
                Ok(())
            }
            Err(e) => Err(e),
        },
    };
    if let Err(e) = result {
        eprintln!("error: {e}");
        std::process::exit(1);
    }
}
