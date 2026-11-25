//! Runs apps across NAT pairs and reports the results.
//!
//! # App contract
//!
//! For each trial, the runner builds a fresh topology with two NATs and
//! starts the app once in each host namespace with these variables set:
//!
//! | variable                  | example                |
//! |---------------------------|------------------------|
//! | `PUNCHLAB_ROLE`           | `a` or `b`             |
//! | `PUNCHLAB_PEER_ROLE`      | `b` or `a`             |
//! | `PUNCHLAB_SESSION`        | unique per trial       |
//! | `PUNCHLAB_STUN`           | `198.51.100.2:3478`    |
//! | `PUNCHLAB_STUN_ALT`       | `198.51.100.3:3478`    |
//! | `PUNCHLAB_SIGNAL`         | `198.51.100.1:7000`    |
//! | `PUNCHLAB_LOCAL_IP`       | `10.0.1.2`             |
//! | `PUNCHLAB_PEER_LOCAL_IP`  | `10.0.2.2`             |
//! | `PUNCHLAB_NAT`            | profile name           |
//! | `PUNCHLAB_TIMEOUT_MS`     | `8000`                 |
//! | `PUNCHLAB_STRATEGY`       | built-in peer only     |
//! | `PUNCHLAB_STATE_DIR`      | a private scratch dir  |
//! | `PUNCHLAB_SERVICE_IP`     | `198.51.100.4`         |
//! | `PUNCHLAB_APP_DIR`        | dir of the app config  |
//! | `PUNCHLAB_SHARED_DIR`     | one dir per trial, shared by both sides and all services |
//!
//! Servers listed as `[[app.service]]` are started in the WAN namespace
//! first (with `PUNCHLAB_SERVICE_IP`, `PUNCHLAB_APP_DIR`, `PUNCHLAB_SHARED_DIR`
//! and their own `PUNCHLAB_STATE_DIR`), and killed when the trial ends.
//! A service can hand data to the apps (e.g. a login key) by writing a file
//! into the shared dir; apps should wait for it to appear.
//!
//! The app's last stdout line that parses as a JSON object with a
//! `connected` field is its result: `{"connected":true,"direct":true,"time_ms":412}`.
//! Without one, exit code 0 means "connected, method unknown".

use crate::ns::NetNs;
use crate::peer::Strategy;
use crate::probe::{self, Behavior};
use crate::config::ServiceConfig;
use crate::router::NatStats;
use crate::signal::SignalServer;
use crate::stun::StunServer;
use crate::topology::{self, Host, RouterSpec, Topology};
use anyhow::{Context, Result};
use serde::Serialize;
use serde_json::Value;
use std::fs::File;
use std::io::Write;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Stdio};
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

/// STUN + signaling servers running in the WAN namespace.
pub struct Services {
    _stun: StunServer,
    _signal: SignalServer,
}

impl Services {
    pub fn start(wan: &NetNs) -> Result<Self> {
        wan.handle()?
            .spawn("services", || {
                Ok(Services {
                    _stun: StunServer::start(
                        topology::STUN_IP,
                        topology::STUN_ALT_IP,
                        topology::STUN_PORT,
                        topology::STUN_ALT_PORT,
                    )?,
                    _signal: SignalServer::start(topology::signal_addr())?,
                })
            })
            .join()
            .expect("services thread panicked")
    }
}

/// The app under test.
#[derive(Debug, Clone)]
pub struct App {
    /// Shell command, or `None` for the built-in reference peer.
    pub cmd: Option<String>,
    pub name: String,
    /// Servers to run on the WAN for every trial.
    pub services: Vec<ServiceConfig>,
    /// Directory the app's config came from (`PUNCHLAB_APP_DIR`), so
    /// adapters can find their scripts and files.
    pub dir: PathBuf,
}

/// App services running in the WAN namespace. Killed on drop, so they're
/// cleaned up even when a trial fails half-way.
struct AppServices(Vec<Child>);

impl Drop for AppServices {
    fn drop(&mut self) {
        for c in &mut self.0 {
            kill_group(c);
            let _ = c.wait();
        }
    }
}

/// The per-trial directory that services and both app sides all see.
fn shared_dir(trial_dir: &Path) -> PathBuf {
    trial_dir.join("shared")
}

fn start_app_services(wan: &NetNs, app: &App, dir: &Path) -> Result<AppServices> {
    let mut running = AppServices(Vec::new());
    for svc in &app.services {
        let state = dir.join(format!("service-{}-state", svc.name));
        std::fs::create_dir_all(&state)?;
        let log = dir.join(format!("service-{}.log", svc.name));
        let child = wan
            .command("sh")
            .arg("-c")
            .arg(&svc.cmd)
            .env("PUNCHLAB_SERVICE_IP", topology::SERVICE_IP.to_string())
            .env("PUNCHLAB_APP_DIR", &app.dir)
            .env("PUNCHLAB_STATE_DIR", state.canonicalize()?)
            .env("PUNCHLAB_SHARED_DIR", shared_dir(dir).canonicalize()?)
            .stdin(Stdio::null())
            .stdout(File::create(&log)?)
            .stderr(File::create(&log)?.try_clone()?)
            .process_group(0)
            .spawn()
            .with_context(|| format!("start service `{}`", svc.name))?;
        running.0.push(child);

        if let Some(port) = svc.ready_port()? {
            let addr = std::net::SocketAddr::from((topology::SERVICE_IP, port));
            let limit = Duration::from_secs(svc.ready_timeout_secs);
            let ready = wan
                .handle()?
                .spawn("ready", move || {
                    let deadline = Instant::now() + limit;
                    while Instant::now() < deadline {
                        if std::net::TcpStream::connect_timeout(&addr, Duration::from_millis(200)).is_ok() {
                            return Ok(true);
                        }
                        std::thread::sleep(Duration::from_millis(50));
                    }
                    Ok(false)
                })
                .join()
                .expect("ready thread panicked")?;
            if !ready {
                let tail = std::fs::read_to_string(&log).unwrap_or_default();
                let tail: Vec<&str> = tail.lines().rev().take(5).collect();
                anyhow::bail!(
                    "service `{}` not ready on {addr} after {limit:?}; log ends:\n{}",
                    svc.name,
                    tail.into_iter().rev().collect::<Vec<_>>().join("\n")
                );
            }
        }
    }
    Ok(running)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Outcome {
    Direct,
    Relay,
    /// Connected, but the app didn't say how.
    Connected,
    Failed,
}

impl Outcome {
    fn letter(self) -> &'static str {
        match self {
            Outcome::Direct => "D",
            Outcome::Relay => "R",
            Outcome::Connected => "C",
            Outcome::Failed => "F",
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct SideResult {
    pub connected: bool,
    pub direct: Option<bool>,
    pub time_ms: Option<u64>,
    pub exit_code: Option<i32>,
    pub timed_out: bool,
    pub report: Option<Value>,
}

#[derive(Debug, Clone, Serialize)]
pub struct TrialResult {
    pub nat_a: String,
    pub nat_b: String,
    pub app: String,
    pub strategy: Option<Strategy>,
    pub trial: u32,
    pub outcome: Outcome,
    pub time_ms: Option<u64>,
    pub a: Option<SideResult>,
    pub b: Option<SideResult>,
    pub nat_stats: Vec<Option<NatStats>>,
    pub error: Option<String>,
}

pub struct RunOptions {
    pub app: App,
    /// One matrix per entry. `None` = let the app decide (external apps).
    pub strategies: Vec<Option<Strategy>>,
    pub trials: u32,
    pub jobs: usize,
    pub timeout: Duration,
    pub out_dir: PathBuf,
}

struct TrialSpec {
    index: usize,
    a: usize,
    b: usize,
    trial: u32,
    strategy: Option<Strategy>,
}

/// Run every unordered pair of profiles (including each with itself).
pub fn run_matrix(profiles: &[(String, RouterSpec)], opts: &RunOptions) -> Result<Vec<TrialResult>> {
    let n = profiles.len();
    let mut specs = Vec::new();
    for &strategy in &opts.strategies {
        for a in 0..n {
            for b in a..n {
                for trial in 0..opts.trials {
                    specs.push(TrialSpec {
                        index: specs.len(),
                        a,
                        b,
                        trial,
                        strategy,
                    });
                }
            }
        }
    }
    let total = specs.len();
    let next = AtomicUsize::new(0);
    let done = AtomicUsize::new(0);
    let results: Mutex<Vec<(usize, TrialResult)>> = Mutex::new(Vec::new());

    std::thread::scope(|s| {
        for _ in 0..opts.jobs.min(total).max(1) {
            s.spawn(|| {
                loop {
                    let i = next.fetch_add(1, Ordering::Relaxed);
                    let Some(spec) = specs.get(i) else { break };
                    let r = run_trial(profiles, spec, opts);
                    let k = done.fetch_add(1, Ordering::Relaxed) + 1;
                    eprintln!(
                        "[{k:>3}/{total}] {:<20} x {:<20} {:<8} {:?}{}{}",
                        r.nat_a,
                        r.nat_b,
                        r.strategy.map_or(String::new(), |s| s.to_string()),
                        r.outcome,
                        r.time_ms.map_or(String::new(), |t| format!(" {t}ms")),
                        r.error.as_ref().map_or(String::new(), |e| format!("  ({e})")),
                    );
                    results.lock().unwrap().push((spec.index, r));
                }
            });
        }
    });

    let mut results = results.into_inner().unwrap();
    results.sort_by_key(|(i, _)| *i);
    Ok(results.into_iter().map(|(_, r)| r).collect())
}

fn run_trial(profiles: &[(String, RouterSpec)], spec: &TrialSpec, opts: &RunOptions) -> TrialResult {
    let (name_a, spec_a) = &profiles[spec.a];
    let (name_b, spec_b) = &profiles[spec.b];
    let mut result = TrialResult {
        nat_a: name_a.clone(),
        nat_b: name_b.clone(),
        app: opts.app.name.clone(),
        strategy: spec.strategy,
        trial: spec.trial,
        outcome: Outcome::Failed,
        time_ms: None,
        a: None,
        b: None,
        nat_stats: Vec::new(),
        error: None,
    };
    let dir = opts
        .out_dir
        .join(spec.strategy.map_or("app".into(), |s| s.to_string()))
        .join(format!("{name_a}__{name_b}"))
        .join(spec.trial.to_string());
    if let Err(e) = trial_inner(spec, &[spec_a.clone(), spec_b.clone()], &[name_a, name_b], opts, &dir, &mut result) {
        result.error = Some(format!("{e:#}"));
    }
    if let Ok(mut f) = File::create(dir.join("result.json")) {
        let _ = serde_json::to_writer_pretty(&mut f, &result);
    }
    result
}

fn trial_inner(
    spec: &TrialSpec,
    specs: &[RouterSpec; 2],
    names: &[&String; 2],
    opts: &RunOptions,
    dir: &Path,
    result: &mut TrialResult,
) -> Result<()> {
    std::fs::create_dir_all(shared_dir(dir))?;
    let mut topo = Topology::build(&format!("t{}", spec.index), specs, Some(dir))?;
    let services = Services::start(&topo.wan)?;
    let app_services = start_app_services(&topo.wan, &opts.app, dir)?;
    let session = format!("trial-{}", spec.index);

    let roles = ["a", "b"];
    let mut children = Vec::new();
    for i in 0..2 {
        let mut env = app_env(&topo, i, &roles, &session, names[i], spec.strategy, opts.timeout, dir)?;
        env.push(("PUNCHLAB_SERVICE_IP".into(), topology::SERVICE_IP.to_string()));
        env.push(("PUNCHLAB_APP_DIR".into(), opts.app.dir.display().to_string()));
        env.push(("PUNCHLAB_SHARED_DIR".into(), shared_dir(dir).canonicalize()?.display().to_string()));
        children.push(launch(&topo.hosts[i], &opts.app, &env, dir, roles[i])?);
    }
    let deadline = Instant::now() + opts.timeout + Duration::from_secs(5);
    let sides: Vec<SideResult> = children
        .iter_mut()
        .zip(roles)
        .map(|(c, role)| wait_side(c, deadline, &dir.join(format!("{role}.out"))))
        .collect::<Result<_>>()?;

    drop(app_services);
    drop(services);
    result.nat_stats = topo.stop_nats();
    let [a, b]: [SideResult; 2] = sides.try_into().unwrap();
    result.outcome = match (a.connected && b.connected, a.direct, b.direct) {
        (false, ..) => Outcome::Failed,
        (true, Some(true), Some(true)) => Outcome::Direct,
        (true, Some(_), Some(_)) => Outcome::Relay,
        (true, ..) => Outcome::Connected,
    };
    result.time_ms = a.time_ms.max(b.time_ms);
    result.a = Some(a);
    result.b = Some(b);
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn app_env(
    topo: &Topology,
    i: usize,
    roles: &[&str; 2],
    session: &str,
    nat: &str,
    strategy: Option<Strategy>,
    timeout: Duration,
    dir: &Path,
) -> Result<Vec<(String, String)>> {
    let state = dir.join(format!("{}-state", roles[i]));
    std::fs::create_dir_all(&state)?;
    let mut env = vec![
        ("PUNCHLAB_ROLE", roles[i].to_string()),
        ("PUNCHLAB_PEER_ROLE", roles[1 - i].to_string()),
        ("PUNCHLAB_SESSION", session.to_string()),
        ("PUNCHLAB_STUN", topology::stun_addr().to_string()),
        ("PUNCHLAB_STUN_ALT", topology::stun_alt_addr().to_string()),
        ("PUNCHLAB_SIGNAL", topology::signal_addr().to_string()),
        ("PUNCHLAB_LOCAL_IP", topo.hosts[i].ip.to_string()),
        ("PUNCHLAB_PEER_LOCAL_IP", topo.hosts[1 - i].ip.to_string()),
        ("PUNCHLAB_NAT", nat.to_string()),
        ("PUNCHLAB_TIMEOUT_MS", timeout.as_millis().to_string()),
        ("PUNCHLAB_STATE_DIR", state.canonicalize()?.display().to_string()),
    ];
    if let Some(s) = strategy {
        env.push(("PUNCHLAB_STRATEGY", s.to_string()));
    }
    Ok(env.into_iter().map(|(k, v)| (k.to_string(), v)).collect())
}

fn launch(host: &Host, app: &App, env: &[(String, String)], dir: &Path, role: &str) -> Result<Child> {
    let mut cmd = match &app.cmd {
        Some(sh) => {
            let mut c = host.ns.command("sh");
            c.arg("-c").arg(sh);
            c
        }
        None => {
            let mut c = host.ns.command(std::env::current_exe()?);
            c.arg("peer");
            c
        }
    };
    cmd.envs(env.iter().map(|(k, v)| (k, v)))
        .stdin(Stdio::null())
        .stdout(File::create(dir.join(format!("{role}.out")))?)
        .stderr(File::create(dir.join(format!("{role}.log")))?)
        // Own process group, so we can kill any daemons the app starts.
        .process_group(0);
    cmd.spawn().with_context(|| format!("start app {role}"))
}

fn kill_group(child: &Child) {
    unsafe { libc::kill(-(child.id() as i32), libc::SIGKILL) };
}

fn wait_side(child: &mut Child, deadline: Instant, out: &Path) -> Result<SideResult> {
    let mut timed_out = false;
    let status = loop {
        if let Some(st) = child.try_wait()? {
            break Some(st);
        }
        if Instant::now() >= deadline {
            timed_out = true;
            kill_group(child);
            break child.wait().ok();
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    kill_group(child);
    let exit_code = status.and_then(|s| s.code());
    let report = std::fs::read_to_string(out).ok().and_then(|text| {
        text.lines()
            .rev()
            .filter_map(|l| serde_json::from_str::<Value>(l.trim()).ok())
            .find(|v| v.get("connected").is_some())
    });
    let connected = match &report {
        Some(r) => r["connected"].as_bool().unwrap_or(false),
        None => exit_code == Some(0),
    };
    Ok(SideResult {
        connected,
        direct: report.as_ref().and_then(|r| r["direct"].as_bool()),
        time_ms: report.as_ref().and_then(|r| r["time_ms"].as_u64()),
        exit_code,
        timed_out,
        report,
    })
}

// ---------------------------------------------------------------- reports

fn cell(results: &[&TrialResult]) -> String {
    if results.is_empty() {
        return String::new();
    }
    let first = results[0].outcome;
    if results.iter().all(|r| r.outcome == first) {
        let mut times: Vec<u64> = results.iter().filter_map(|r| r.time_ms).collect();
        times.sort();
        return match (first, times.get(times.len() / 2)) {
            (Outcome::Failed, _) | (_, None) => first.letter().to_string(),
            (o, Some(t)) => format!("{} {t}ms", o.letter()),
        };
    }
    [Outcome::Direct, Outcome::Relay, Outcome::Connected, Outcome::Failed]
        .iter()
        .filter_map(|o| {
            let c = results.iter().filter(|r| r.outcome == *o).count();
            (c > 0).then(|| format!("{}{c}", o.letter()))
        })
        .collect::<Vec<_>>()
        .join(" ")
}

fn grid(names: &[String], mut f: impl FnMut(&str, &str) -> String) -> String {
    let w0 = names.iter().map(|n| n.len()).max().unwrap_or(4);
    let cells: Vec<Vec<String>> = names.iter().map(|a| names.iter().map(|b| f(a, b)).collect()).collect();
    let w = names
        .iter()
        .map(|n| n.len())
        .chain(cells.iter().flatten().map(|c| c.chars().count()))
        .max()
        .unwrap_or(4);
    let mut out = format!("{:w0$}", "");
    for n in names {
        out += &format!("  {n:>w$}");
    }
    out += "\n";
    for (a, row) in names.iter().zip(&cells) {
        out += &format!("{a:w0$}");
        for c in row {
            out += &format!("  {:>w$}", c);
        }
        out += "\n";
    }
    out
}

fn pick<'a>(results: &'a [TrialResult], s: Option<Strategy>, a: &str, b: &str) -> Vec<&'a TrialResult> {
    results
        .iter()
        .filter(|r| r.strategy == s && ((r.nat_a == a && r.nat_b == b) || (r.nat_a == b && r.nat_b == a)))
        .collect()
}

/// Human-readable matrices (one per strategy, plus a diff when there are two).
pub fn render(names: &[String], results: &[TrialResult], strategies: &[Option<Strategy>]) -> String {
    let mut out = String::new();
    for &s in strategies {
        let label = s.map_or("app".into(), |s| s.to_string());
        let rs: Vec<_> = results.iter().filter(|r| r.strategy == s).collect();
        let count = |o| rs.iter().filter(|r| r.outcome == o).count();
        out += &format!(
            "\n== {label}: {} direct, {} relay, {} connected (method unknown), {} failed of {} trials ==\n",
            count(Outcome::Direct),
            count(Outcome::Relay),
            count(Outcome::Connected),
            count(Outcome::Failed),
            rs.len()
        );
        out += &grid(names, |a, b| cell(&pick(results, s, a, b)));
    }
    if let [x, y] = strategies {
        out += &format!(
            "\n== changes from {} to {} ==\n",
            x.map_or("app".into(), |s| s.to_string()),
            y.map_or("app".into(), |s| s.to_string())
        );
        out += &grid(names, |a, b| {
            let before = cell(&pick(results, *x, a, b));
            let after = cell(&pick(results, *y, a, b));
            let short = |c: &str| c.split(' ').next().unwrap_or("").to_string();
            if short(&before) == short(&after) {
                "·".into()
            } else {
                format!("{}→{}", short(&before), short(&after))
            }
        });
    }
    out += "\nD = direct, R = relayed, C = connected (method unknown), F = failed; times are medians.\n";
    out
}

pub fn write_reports(out_dir: &Path, results: &[TrialResult], text: &str) -> Result<()> {
    std::fs::create_dir_all(out_dir)?;
    serde_json::to_writer_pretty(File::create(out_dir.join("results.json"))?, results)?;
    let mut csv = File::create(out_dir.join("results.csv"))?;
    writeln!(csv, "app,strategy,nat_a,nat_b,trial,outcome,time_ms,remote_kind_a,remote_kind_b")?;
    for r in results {
        let kind = |s: &Option<SideResult>| {
            s.as_ref()
                .and_then(|s| s.report.as_ref())
                .and_then(|r| r["remote_kind"].as_str().map(str::to_string))
                .unwrap_or_default()
        };
        writeln!(
            csv,
            "{},{},{},{},{},{},{},{},{}",
            r.app,
            r.strategy.map_or(String::new(), |s| s.to_string()),
            r.nat_a,
            r.nat_b,
            r.trial,
            serde_json::to_value(r.outcome)?.as_str().unwrap(),
            r.time_ms.map_or(String::new(), |t| t.to_string()),
            kind(&r.a),
            kind(&r.b),
        )?;
    }
    std::fs::write(out_dir.join("summary.txt"), text)?;
    Ok(())
}

// ---------------------------------------------------------------- probe

#[derive(Debug, Serialize)]
pub struct ProbeResult {
    pub nat: String,
    pub expected: Option<Behavior>,
    pub observed: Option<Behavior>,
    pub error: Option<String>,
    pub tool_output: Option<String>,
}

impl ProbeResult {
    pub fn ok(&self) -> bool {
        self.observed.is_some() && (self.expected.is_none() || self.expected == self.observed)
    }
}

/// Probe every profile at once (one site each), optionally also running an
/// external NAT detection tool in each host namespace.
pub fn run_probe(profiles: &[(String, RouterSpec)], tool: Option<&str>, out_dir: &Path) -> Result<Vec<ProbeResult>> {
    std::fs::create_dir_all(out_dir)?;
    let specs: Vec<RouterSpec> = profiles.iter().map(|(_, s)| s.clone()).collect();
    let topo = Topology::build("probe", &specs, Some(out_dir))?;
    let _services = Services::start(&topo.wan)?;

    let handles: Vec<_> = topo
        .hosts
        .iter()
        .map(|h| Ok(h.ns.handle()?.spawn("probe", || probe::probe(topology::stun_addr()))))
        .collect::<Result<_>>()?;

    let mut results = Vec::new();
    for (((name, spec), handle), host) in profiles.iter().zip(handles).zip(&topo.hosts) {
        let observed = handle.join().expect("probe thread panicked");
        let tool_output = match tool {
            None => None,
            Some(t) => Some(run_tool(host, t)?),
        };
        results.push(ProbeResult {
            nat: name.clone(),
            expected: probe::expected(spec),
            error: observed.as_ref().err().map(|e| format!("{e:#}")),
            observed: observed.ok(),
            tool_output,
        });
    }
    serde_json::to_writer_pretty(File::create(out_dir.join("probe.json"))?, &results)?;
    Ok(results)
}

fn run_tool(host: &Host, tool: &str) -> Result<String> {
    let out = host
        .ns
        .command("sh")
        .arg("-c")
        .arg(tool)
        .env("PUNCHLAB_STUN", topology::stun_addr().to_string())
        .env("PUNCHLAB_STUN_ALT", topology::stun_alt_addr().to_string())
        .stdin(Stdio::null())
        .output()
        .with_context(|| format!("run probe tool `{tool}`"))?;
    Ok(String::from_utf8_lossy(&out.stdout).into_owned() + &String::from_utf8_lossy(&out.stderr))
}

pub fn render_probe(results: &[ProbeResult]) -> String {
    let w = results.iter().map(|r| r.nat.len()).max().unwrap_or(4).max(3);
    let mut out = format!("{:w$}  {:<28}  {:<28}  ok\n", "NAT", "expected (map filt ports)", "observed");
    for r in results {
        let show = |b: &Option<Behavior>| b.as_ref().map_or("-".to_string(), |b| b.to_string());
        let mark = match (&r.observed, &r.expected) {
            (None, _) => "ERROR",
            (Some(_), None) => "(no expectation)",
            _ if r.ok() => "yes",
            _ => "NO",
        };
        out += &format!("{:w$}  {:<28}  {:<28}  {mark}\n", r.nat, show(&r.expected), show(&r.observed));
        if let Some(e) = &r.error {
            out += &format!("{:w$}  error: {e}\n", "");
        }
        if let Some(t) = &r.tool_output {
            for line in t.lines() {
                out += &format!("{:w$}  | {line}\n", "");
            }
        }
    }
    out
}

// ---------------------------------------------------------------- shell

/// Build a topology and hand the user an interactive shell to poke at it.
pub fn run_shell(profiles: &[(String, RouterSpec)]) -> Result<()> {
    let specs: Vec<RouterSpec> = profiles.iter().map(|(_, s)| s.clone()).collect();
    let log_dir = std::env::temp_dir().join(format!("punchlab-shell-{}", std::process::id()));
    std::fs::create_dir_all(&log_dir)?;
    let topo = Topology::build("lab", &specs, Some(&log_dir))?;
    let _services = Services::start(&topo.wan)?;

    eprintln!("PunchLab shell. Namespaces:");
    eprintln!("  lab-wan   STUN {} / {}, signal {}", topology::stun_addr(), topology::stun_alt_addr(), topology::signal_addr());
    for (i, ((name, _), (r, h))) in profiles.iter().zip(topo.routers.iter().zip(&topo.hosts)).enumerate() {
        let idx = i + 1;
        eprintln!("  lab-r{idx}    NAT `{name}` public {}  (log: {}/nat-{idx}.log)", r.public_ip, log_dir.display());
        eprintln!("  lab-h{idx}    host {}", h.ip);
    }
    eprintln!("Try:  ip netns exec lab-h1 ping -c1 198.51.100.1   (ICMP is dropped by userspace NATs: UDP only)");
    eprintln!("      PUNCHLAB_ROLE=a ip netns exec lab-h1 punchlab peer &  PUNCHLAB_ROLE=b ip netns exec lab-h2 punchlab peer");
    eprintln!("Exit the shell to tear everything down.\n");

    let shell = std::env::var("SHELL").unwrap_or_else(|_| "/bin/sh".into());
    let exe_dir = std::env::current_exe()?.parent().unwrap().to_path_buf();
    let path = format!("{}:{}", exe_dir.display(), std::env::var("PATH").unwrap_or_default());
    std::process::Command::new(shell)
        .env("PATH", path)
        .env("PS1", "[punchlab] \\w$ ")
        .env("PUNCHLAB_STUN", topology::stun_addr().to_string())
        .env("PUNCHLAB_STUN_ALT", topology::stun_alt_addr().to_string())
        .env("PUNCHLAB_SIGNAL", topology::signal_addr().to_string())
        .env("PUNCHLAB_SESSION", "shell")
        .env("PUNCHLAB_TIMEOUT_MS", "8000")
        .status()?;
    Ok(())
}
