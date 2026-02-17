#![cfg(unix)]
//! Benchmarks [`ConnectionFilter`] rejection at different stages.
//!
//! Without arguments, runs direct-connection benchmarks by spawning server subprocesses:
//!
//! ```sh
//! cargo run --example connection-filter --features=test-utils --release
//! cargo run --example connection-filter --features=test-utils --release -- -n 200
//! cargo run --example connection-filter --features=test-utils --release -- -n 200 --no-relay
//! ```
use std::{
    fmt,
    net::SocketAddr,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

use iroh::{
    Endpoint, EndpointAddr, EndpointId, RelayMap, RelayMode, RelayUrl, SecretKey,
    endpoint::Connection,
    protocol::{
        AcceptAddrOutcome, AcceptAlpnOutcome, AcceptError, AcceptOutcome, ConnectionFilter,
        ProtocolHandler, Router,
    },
};
use clap::{Parser, Subcommand, ValueEnum};
use n0_error::{Result, StdResultExt};
use tokio::sync::Notify;

const ALPN: &[u8] = b"iroh-example/connection-filter/0";
const DEFAULT_N: usize = 100;
/// Initial burst size and sustained spawn rate (k/sec after burst).
const DEFAULT_K: usize = 100;

#[derive(Debug, Clone)]
struct Echo;

impl ProtocolHandler for Echo {
    async fn accept(&self, connection: Connection) -> Result<(), AcceptError> {
        let (mut send, mut recv) = connection.accept_bi().await?;
        tokio::io::copy(&mut recv, &mut send).await?;
        send.finish()?;
        Ok(())
    }
}

// -- Filters --

/// Ignore all connections at the socket address stage (silent drop, no response).
#[derive(Debug)]
struct IgnoreAddr;
impl ConnectionFilter for IgnoreAddr {
    fn accept_addr(&self, _addr: SocketAddr, _validated: bool) -> AcceptAddrOutcome {
        AcceptAddrOutcome::Ignore
    }
}

/// Reject all connections at the socket address stage (sends CONNECTION_REFUSED).
#[derive(Debug)]
struct RejectAddr;
impl ConnectionFilter for RejectAddr {
    fn accept_addr(&self, _addr: SocketAddr, _validated: bool) -> AcceptAddrOutcome {
        AcceptAddrOutcome::Reject
    }
}

/// Force address validation via retry, then reject the validated connection.
#[derive(Debug)]
struct RetryThenReject;
impl ConnectionFilter for RetryThenReject {
    fn accept_addr(&self, _addr: SocketAddr, validated: bool) -> AcceptAddrOutcome {
        if validated {
            AcceptAddrOutcome::Reject
        } else {
            AcceptAddrOutcome::Retry
        }
    }
}

/// Reject all connections at the endpoint ID stage.
#[derive(Debug)]
struct RejectEndpointId;
impl ConnectionFilter for RejectEndpointId {
    fn accept_endpoint_id(&self, _endpoint_id: EndpointId) -> AcceptOutcome {
        AcceptOutcome::Reject
    }
}

/// Reject all connections at the ALPN stage.
#[derive(Debug)]
struct RejectAlpn;
impl ConnectionFilter for RejectAlpn {
    fn accept_alpn(&self, _endpoint_id: EndpointId, _alpn: &[u8]) -> AcceptAlpnOutcome {
        AcceptAlpnOutcome::close(0u32, b"not allowed")
    }
}

/// Counting filter: wraps a filter and counts connections, notifying when N is reached.
#[derive(Debug)]
struct CountingFilter {
    inner: Option<Arc<dyn ConnectionFilter>>,
    count: AtomicUsize,
    target: usize,
    done: Arc<Notify>,
}

impl CountingFilter {
    fn new(inner: Option<Arc<dyn ConnectionFilter>>, target: usize, done: Arc<Notify>) -> Self {
        Self {
            inner,
            count: AtomicUsize::new(0),
            target,
            done,
        }
    }

    fn tick(&self) {
        let prev = self.count.fetch_add(1, Ordering::Relaxed);
        if prev + 1 >= self.target {
            self.done.notify_one();
        }
    }
}

impl ConnectionFilter for CountingFilter {
    fn accept_addr(&self, addr: SocketAddr, validated: bool) -> AcceptAddrOutcome {
        let outcome = self
            .inner
            .as_ref()
            .map(|f| f.accept_addr(addr, validated))
            .unwrap_or(AcceptAddrOutcome::Accept);
        // Count terminal rejections at the addr stage (they won't reach accept_alpn).
        // Retry is not terminal — the connection will come back validated.
        if matches!(outcome, AcceptAddrOutcome::Reject | AcceptAddrOutcome::Ignore) {
            self.tick();
        }
        outcome
    }

    fn accept_endpoint_id(&self, endpoint_id: EndpointId) -> AcceptOutcome {
        let outcome = self
            .inner
            .as_ref()
            .map(|f| f.accept_endpoint_id(endpoint_id))
            .unwrap_or(AcceptOutcome::Accept);
        if outcome != AcceptOutcome::Accept {
            self.tick();
        }
        outcome
    }

    fn accept_alpn(&self, endpoint_id: EndpointId, alpn: &[u8]) -> AcceptAlpnOutcome {
        let outcome = self
            .inner
            .as_ref()
            .map(|f| f.accept_alpn(endpoint_id, alpn))
            .unwrap_or(AcceptAlpnOutcome::Accept);
        // Count all connections that reach the ALPN stage (both accepted and rejected).
        self.tick();
        outcome
    }
}

// -- CLI --

#[derive(Clone, Copy, Debug, ValueEnum)]
enum FilterKind {
    None,
    IgnoreAddr,
    RejectAddr,
    RetryReject,
    RejectEndpointId,
    RejectAlpn,
}

impl FilterKind {
    fn label(self) -> &'static str {
        match self {
            Self::None => "no filter",
            Self::IgnoreAddr => "ignore addr",
            Self::RejectAddr => "reject addr",
            Self::RetryReject => "retry + reject",
            Self::RejectEndpointId => "reject endpoint id",
            Self::RejectAlpn => "reject alpn",
        }
    }

    fn make_filter(self) -> Option<Arc<dyn ConnectionFilter>> {
        match self {
            Self::None => None,
            Self::IgnoreAddr => Some(Arc::new(IgnoreAddr)),
            Self::RejectAddr => Some(Arc::new(RejectAddr)),
            Self::RetryReject => Some(Arc::new(RetryThenReject)),
            Self::RejectEndpointId => Some(Arc::new(RejectEndpointId)),
            Self::RejectAlpn => Some(Arc::new(RejectAlpn)),
        }
    }
}

impl fmt::Display for FilterKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::None => write!(f, "none"),
            Self::IgnoreAddr => write!(f, "ignore-addr"),
            Self::RejectAddr => write!(f, "reject-addr"),
            Self::RetryReject => write!(f, "retry-reject"),
            Self::RejectEndpointId => write!(f, "reject-endpoint-id"),
            Self::RejectAlpn => write!(f, "reject-alpn"),
        }
    }
}

#[derive(Parser)]
#[command(name = "connection-filter")]
struct Cli {
    /// Number of connections per benchmark phase.
    #[clap(short, long, default_value_t = DEFAULT_N)]
    n: usize,
    /// Initial burst and sustained rate (k/sec after burst).
    #[clap(short, long, default_value_t = DEFAULT_K)]
    k: usize,
    /// Skip relay connection benchmarks.
    #[clap(long)]
    no_relay: bool,
    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Subcommand)]
enum Command {
    /// Run as a benchmark server (used internally by the orchestrator).
    Server {
        /// Hex-encoded secret key.
        #[clap(long)]
        secret_key: String,
        /// UDP port to bind to.
        #[clap(long)]
        port: u16,
        /// Number of connections to process before exiting.
        #[clap(short, long, default_value_t = DEFAULT_N)]
        n: usize,
        /// Which filter to apply.
        #[clap(long, value_enum, default_value_t = FilterKind::None)]

        filter: FilterKind,
        /// Relay URL to use (enables relay transport on the server).
        #[clap(long)]
        relay_url: Option<RelayUrl>,
    },
}

// -- Server --

async fn run_server(
    secret_key: SecretKey,
    port: u16,
    n: usize,
    filter: FilterKind,
    relay_url: Option<RelayUrl>,
) -> Result<()> {
    let done = Arc::new(Notify::new());
    let inner_filter = filter.make_filter();
    let counting = Arc::new(CountingFilter::new(inner_filter, n, done.clone()));

    let relay_mode = match relay_url {
        Some(url) => RelayMode::Custom(RelayMap::from(url)),
        None => RelayMode::Disabled,
    };
    let bind_addr: SocketAddr = format!("0.0.0.0:{}", port).parse().unwrap();
    let ep = Endpoint::empty_builder(relay_mode)
        .secret_key(secret_key)
        .insecure_skip_relay_cert_verify(true)
        .bind_addr(bind_addr)
        .anyerr()?
        .bind()
        .await?;

    let router = Router::builder(ep)
        .connection_filter(counting)
        .accept(ALPN, Echo)
        .spawn();

    // Signal readiness to parent.
    println!("READY");

    let start = Instant::now();
    let cpu_start = cpu_time();

    // Wait for N connections to be processed.
    done.notified().await;
    let elapsed = start.elapsed();
    let cpu_used = cpu_time() - cpu_start;

    router.shutdown().await.anyerr()?;

    // Print stats for the parent to parse.
    println!("ELAPSED_US={}", elapsed.as_micros());
    println!("CPU_US={}", cpu_used.as_micros());
    Ok(())
}

// -- Client / orchestrator mode --

/// Outcome of a single connection attempt.
enum ConnOutcome {
    Accepted,
    Rejected,
    Closed,
}

struct BenchResult {
    n: usize,
    accepted: usize,
    rejected: usize,
    closed: usize,
    client_elapsed: Duration,
    server_elapsed: Option<Duration>,
    server_cpu: Option<Duration>,
}

impl fmt::Display for BenchResult {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{:>3} accepted, {:>3} rejected, {:>3} closed  (client: {:>7.2?}",
            self.accepted, self.rejected, self.closed, self.client_elapsed,
        )?;
        if let Some(cpu) = self.server_cpu {
            let cpu_secs = cpu.as_secs_f64();
            let ops = if cpu_secs > 0.0 {
                format!("{:.0}", self.n as f64 / cpu_secs)
            } else {
                "-".to_string()
            };
            write!(f, " | server: {:>7.2?} cpu, {:>8} ops/s", cpu, ops)?;
        }
        if let Some(wall) = self.server_elapsed {
            write!(f, ", {:>7.2?} wall", wall)?;
        }
        write!(f, ")")
    }
}

async fn run_bench(client: &Endpoint, addr: &EndpointAddr, n: usize, k: usize) -> BenchResult {
    let start = Instant::now();
    let mut tasks = tokio::task::JoinSet::new();
    let delay = Duration::from_secs_f64(1.0 / k as f64);
    for i in 0..n {
        // After the initial burst of k, rate-limit to k spawns/sec.
        if i >= k {
            tokio::time::sleep(delay).await;
        }
        let client = client.clone();
        let addr = addr.clone();
        tasks.spawn(async move {
            let result = tokio::time::timeout(
                std::time::Duration::from_secs(5),
                client.connect(addr, ALPN),
            )
            .await;
            let Ok(Ok(conn)) = result else {
                return ConnOutcome::Rejected;
            };
            let closed = tokio::time::timeout(
                std::time::Duration::from_millis(200),
                conn.closed(),
            )
            .await
            .is_ok();
            conn.close(0u32.into(), b"done");
            if closed {
                ConnOutcome::Closed
            } else {
                ConnOutcome::Accepted
            }
        });
    }
    let mut accepted = 0;
    let mut rejected = 0;
    let mut closed = 0;
    while let Some(res) = tasks.join_next().await {
        match res.unwrap_or(ConnOutcome::Rejected) {
            ConnOutcome::Accepted => accepted += 1,
            ConnOutcome::Rejected => rejected += 1,
            ConnOutcome::Closed => closed += 1,
        }
    }
    BenchResult {
        n,
        accepted,
        rejected,
        closed,
        client_elapsed: start.elapsed(),
        server_elapsed: None,
        server_cpu: None,
    }
}

/// Spawn a server subprocess, run the bench, collect results.
async fn bench_with_subprocess(
    filter: FilterKind,
    n: usize,
    k: usize,
    relay_url: Option<&RelayUrl>,
) -> Result<BenchResult> {
    use std::io::BufRead;

    let secret_key = SecretKey::generate(&mut rand::rng());
    let endpoint_id = secret_key.public();

    // Find a free port by binding temporarily.
    let tmp = std::net::UdpSocket::bind("127.0.0.1:0").anyerr()?;
    let port = tmp.local_addr().anyerr()?.port();
    drop(tmp);

    let exe = std::env::current_exe().anyerr()?;
    let secret_hex = bytes_to_hex(&secret_key.to_bytes());

    let mut args = vec![
        "server".to_string(),
        "--secret-key".to_string(),
        secret_hex,
        "--port".to_string(),
        port.to_string(),
        "--n".to_string(),
        n.to_string(),
        "--filter".to_string(),
        filter.to_string(),
    ];
    if let Some(url) = &relay_url {
        args.push("--relay-url".to_string());
        args.push(url.to_string());
    }

    let mut child = std::process::Command::new(&exe)
        .args(&args)
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::inherit())
        .spawn()
        .anyerr()?;

    // Wait for "READY" line from the server.
    let stdout = child.stdout.take().unwrap();
    let mut reader = std::io::BufReader::new(stdout);
    let mut line = String::new();
    loop {
        line.clear();
        reader.read_line(&mut line).anyerr()?;
        if line.trim() == "READY" {
            break;
        }
    }

    // Build the server address.
    let mut addr = EndpointAddr::new(endpoint_id);
    if let Some(url) = relay_url {
        addr = addr.with_relay_url(url.clone());
    } else {
        addr = addr.with_ip_addr(SocketAddr::from(([127, 0, 0, 1], port)));
    }

    // Create client and run bench.
    let relay_mode = match relay_url {
        Some(url) => RelayMode::Custom(RelayMap::from(url.clone())),
        None => RelayMode::Disabled,
    };
    let client = Endpoint::empty_builder(relay_mode)
        .insecure_skip_relay_cert_verify(true)
        .bind()
        .await?;
    let mut result = run_bench(&client, &addr, n, k).await;
    client.close().await;

    // Read remaining output from server to get timing stats.
    let mut server_elapsed = None;
    let mut server_cpu = None;
    loop {
        line.clear();
        if reader.read_line(&mut line).anyerr()? == 0 {
            break;
        }
        let trimmed = line.trim();
        if let Some(us_str) = trimmed.strip_prefix("ELAPSED_US=") {
            if let Ok(us) = us_str.parse::<u64>() {
                server_elapsed = Some(Duration::from_micros(us));
            }
        } else if let Some(us_str) = trimmed.strip_prefix("CPU_US=") {
            if let Ok(us) = us_str.parse::<u64>() {
                server_cpu = Some(Duration::from_micros(us));
            }
        }
    }
    result.server_elapsed = server_elapsed;
    result.server_cpu = server_cpu;

    child.wait().anyerr()?;
    Ok(result)
}

async fn run_orchestrator(n: usize, k: usize, relay: bool) -> Result<()> {
    println!("Connection filter benchmark, {n} attempts per filter\n");

    // Direct: addr filters are meaningful, endpoint ID is unknown before TLS.
    let direct_filters = [
        FilterKind::None,
        FilterKind::IgnoreAddr,
        FilterKind::RejectAddr,
        FilterKind::RetryReject,
        FilterKind::RejectAlpn,
    ];

    println!("Direct connections:\n");
    for filter in direct_filters {
        let result = bench_with_subprocess(filter, n, k, None).await?;
        println!("  {:>20}: {result}", filter.label());
    }

    if relay {
        // Relay: endpoint ID is known from the relay frame (pre-TLS), addr filters are no-ops.
        let relay_filters = [
            FilterKind::None,
            FilterKind::RejectEndpointId,
            FilterKind::RejectAlpn,
        ];

        let (_relay_map, relay_url, _server) =
            iroh::test_utils::run_relay_server().await.anyerr()?;
        println!("\nRelay connections ({relay_url}):\n");
        for filter in relay_filters {
            let result = bench_with_subprocess(filter, n, k, Some(&relay_url)).await?;
            println!("  {:>20}: {result}", filter.label());
        }
    }

    Ok(())
}

// -- Hex helpers --

fn bytes_to_hex(bytes: &[u8]) -> String {
    data_encoding::HEXLOWER.encode(bytes)
}

fn hex_to_bytes(hex: &str) -> [u8; 32] {
    let mut bytes = [0u8; 32];
    data_encoding::HEXLOWER
        .decode_mut(hex.as_bytes(), &mut bytes)
        .expect("invalid hex");
    bytes
}

// -- CPU time via getrusage (works on macOS and Linux) --

/// Returns the process's own CPU time (user + system).
fn cpu_time() -> Duration {
    unsafe {
        let mut usage = std::mem::MaybeUninit::<libc::rusage>::zeroed();
        libc::getrusage(libc::RUSAGE_SELF, usage.as_mut_ptr());
        let usage = usage.assume_init();
        let user = Duration::new(
            usage.ru_utime.tv_sec as u64,
            usage.ru_utime.tv_usec as u32 * 1000,
        );
        let sys = Duration::new(
            usage.ru_stime.tv_sec as u64,
            usage.ru_stime.tv_usec as u32 * 1000,
        );
        user + sys
    }
}

// -- Main --

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    match cli.command {
        Some(Command::Server {
            secret_key,
            port,
            n,
            filter,
            relay_url,
        }) => {
            let bytes = hex_to_bytes(&secret_key);
            run_server(SecretKey::from_bytes(&bytes), port, n, filter, relay_url).await
        }
        None => run_orchestrator(cli.n, cli.k, !cli.no_relay).await,
    }
}
