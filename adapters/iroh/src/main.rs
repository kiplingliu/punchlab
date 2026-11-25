//! PunchLab adapter for iroh: one side of an iroh connection, driven by the
//! `PUNCHLAB_*` environment variables, reporting one JSON line.
//!
//! 1. Bind an iroh endpoint that knows only our relay (no n0 servers, no
//!    DNS discovery) and trusts only our test CA.
//! 2. Swap endpoint IDs through PunchLab's signaling server.
//! 3. Side `a` dials side `b` using **only the relay URL**. Finding a direct
//!    path (address discovery, hole punching) is entirely up to iroh.
//! 4. Exchange a message, then watch the connection's selected path until it
//!    is a direct IP path or time runs out.
//! 5. Tell the other side we're done (so neither closes early) and report.

use anyhow::{Context, Result, anyhow, bail};
use iroh::endpoint::{Connection, presets};
use iroh::tls::CaTlsConfig;
use iroh::{Endpoint, EndpointAddr, EndpointId, RelayMode, RelayUrl, TransportAddr};
use rustls_pki_types::CertificateDer;
use rustls_pki_types::pem::PemObject;
use serde_json::{Value, json};
use std::time::{Duration, Instant};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader, Lines};
use tokio::net::TcpStream;
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};

const ALPN: &[u8] = b"punchlab/iroh-test/0";

fn env(k: &str) -> Result<String> {
    std::env::var(k).with_context(|| format!("missing env var {k}"))
}

#[tokio::main]
async fn main() {
    let start = Instant::now();
    let mut report = json!({"connected": false, "direct": false});
    if let Err(e) = run(start, &mut report).await {
        eprintln!("iroh adapter: {e:#}");
        report["error"] = json!(format!("{e:#}"));
    }
    if report.get("time_ms").is_none() {
        report["time_ms"] = json!(start.elapsed().as_millis() as u64);
    }
    println!("{report}");
    let ok = report["connected"].as_bool().unwrap_or(false);
    std::process::exit(if ok { 0 } else { 1 });
}

struct Signal {
    lines: Lines<BufReader<OwnedReadHalf>>,
    write: OwnedWriteHalf,
}

impl Signal {
    async fn send(&mut self, v: Value) -> Result<()> {
        self.write.write_all(format!("{v}\n").as_bytes()).await?;
        Ok(())
    }

    /// Next message whose `type` is `kind`, skipping others.
    async fn recv(&mut self, kind: &str, deadline: Instant) -> Result<Value> {
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            let line = tokio::time::timeout(left, self.lines.next_line())
                .await
                .map_err(|_| anyhow!("timed out waiting for `{kind}` from the other peer"))??
                .ok_or_else(|| anyhow!("signal server closed the connection"))?;
            let v: Value = serde_json::from_str(&line)?;
            if v["type"] == kind || v["data"] == kind {
                return Ok(v);
            }
        }
    }
}

async fn run(start: Instant, report: &mut Value) -> Result<()> {
    let role = env("PUNCHLAB_ROLE")?;
    let session = env("PUNCHLAB_SESSION")?;
    let timeout = Duration::from_millis(env("PUNCHLAB_TIMEOUT_MS")?.parse()?);
    let deadline = start + timeout;
    let relay_url: RelayUrl = format!("https://{}", env("PUNCHLAB_SERVICE_IP")?).parse()?;
    let ca_path = format!("{}/certs/ca.crt", env("PUNCHLAB_APP_DIR")?);
    let ca = CertificateDer::from_pem_file(&ca_path).with_context(|| format!("read {ca_path}; did you run setup.sh?"))?;

    // 1. Endpoint: our relay only, our CA only, no discovery services.
    let ep = Endpoint::builder(presets::Minimal)
        .relay_mode(RelayMode::custom([relay_url.clone()]))
        .ca_tls_config(CaTlsConfig::custom_roots([ca]))
        .alpns(vec![ALPN.to_vec()])
        .bind()
        .await?;
    tokio::time::timeout(deadline.saturating_duration_since(Instant::now()), ep.online())
        .await
        .map_err(|_| anyhow!("endpoint never came online (relay unreachable?)"))?;
    report["online_ms"] = json!(start.elapsed().as_millis() as u64);
    let my_addrs: Vec<String> = ep.addr().ip_addrs().map(|a| a.to_string()).collect();
    eprintln!("iroh adapter {role}: id {} addrs {my_addrs:?}", ep.id());
    report["own_addrs"] = json!(my_addrs);

    // 2. Signaling: swap endpoint IDs.
    let tcp = TcpStream::connect(env("PUNCHLAB_SIGNAL")?).await.context("connect to signal server")?;
    let (r, w) = tcp.into_split();
    let mut sig = Signal {
        lines: BufReader::new(r).lines(),
        write: w,
    };
    sig.send(json!({"type": "hello", "session": session, "id": role, "info": {"endpoint_id": ep.id().to_string()}}))
        .await?;
    let peer = sig.recv("peer", deadline).await?;
    let peer_id: EndpointId = peer["info"]["endpoint_id"]
        .as_str()
        .ok_or_else(|| anyhow!("peer sent no endpoint_id"))?
        .parse()?;

    // 3. Connect via the relay only; iroh has to find the direct path itself.
    let remaining = deadline.saturating_duration_since(Instant::now());
    let conn = tokio::time::timeout(remaining, async {
        if role == "a" {
            let addr = EndpointAddr::from_parts(peer_id, [TransportAddr::Relay(relay_url)]);
            Ok::<Connection, anyhow::Error>(ep.connect(addr, ALPN).await?)
        } else {
            let incoming = ep.accept().await.ok_or_else(|| anyhow!("endpoint closed"))?;
            Ok(incoming.await?)
        }
    })
    .await
    .map_err(|_| anyhow!("no connection before the deadline"))??;
    if conn.remote_id() != peer_id {
        bail!("connected to an unexpected endpoint");
    }
    let connected_ms = start.elapsed().as_millis() as u64;
    report["connect_ms"] = json!(connected_ms);

    // 4. Prove data flows, then wait for a direct path.
    if role == "a" {
        let (mut send, mut recv) = conn.open_bi().await?;
        send.write_all(b"ping").await?;
        send.finish()?;
        let reply = recv.read_to_end(16).await?;
        if reply != b"pong" {
            bail!("unexpected reply {reply:?}");
        }
    } else {
        let (mut send, mut recv) = conn.accept_bi().await?;
        let msg = recv.read_to_end(16).await?;
        if msg != b"ping" {
            bail!("unexpected message {msg:?}");
        }
        send.write_all(b"pong").await?;
        send.finish()?;
    }
    report["connected"] = json!(true);
    report["time_ms"] = json!(connected_ms);

    // Leave a second at the end for the done-handshake below.
    let path_deadline = deadline.checked_sub(Duration::from_secs(1)).unwrap_or(deadline);
    let mut selected = String::new();
    while Instant::now() < path_deadline {
        let paths = conn.paths();
        if let Some(p) = paths.iter().find(|p| p.is_selected()) {
            selected = format!("{:?}", p.remote_addr());
            if p.is_ip() {
                report["direct"] = json!(true);
                report["time_ms"] = json!(start.elapsed().as_millis() as u64);
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    report["selected_path"] = json!(selected);
    let all: Vec<String> = conn.paths().iter().map(|p| format!("{:?}", p.remote_addr())).collect();
    report["paths"] = json!(all);

    // 5. Don't close until the other side has made up its mind too.
    sig.send(json!({"type": "relay", "data": "done"})).await?;
    let _ = sig.recv("done", deadline).await;
    conn.close(0u32.into(), b"bye");
    ep.close().await;
    Ok(())
}
