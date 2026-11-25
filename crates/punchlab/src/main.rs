use anyhow::{Result, bail};
use clap::{Parser, Subcommand};
use punchlab::config::{AppFile, Config};
use punchlab::peer::{self, PeerEnv, Strategy};
use punchlab::runner::{self, App, RunOptions};
use punchlab::{ns, topology::RouterSpec};
use std::path::PathBuf;
use std::time::Duration;

#[derive(Parser)]
#[command(version, about = "Test P2P hole punching across emulated NATs (rootless, Linux)")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
enum StrategyArg {
    Basic,
    Predict,
    /// Run both and show what prediction changed.
    Both,
}

#[derive(Subcommand)]
enum Cmd {
    /// Run an app across every pair of NAT profiles and print a matrix.
    Run {
        #[arg(short, long, default_value = "punchlab.toml")]
        config: PathBuf,
        /// Only these profiles (comma-separated), in this order.
        #[arg(long, value_delimiter = ',')]
        only: Vec<String>,
        /// Reference peer strategy (ignored when an external app is used).
        #[arg(long, value_enum, default_value = "basic")]
        strategy: StrategyArg,
        /// Shell command of the app under test (overrides [app].cmd).
        #[arg(long)]
        app: Option<String>,
        /// A TOML file with an [app] table (command + services), used
        /// instead of the config's own [app].
        #[arg(long)]
        app_config: Option<PathBuf>,
        #[arg(long)]
        trials: Option<u32>,
        #[arg(long)]
        jobs: Option<usize>,
        /// Per-trial timeout in seconds.
        #[arg(long)]
        timeout: Option<u64>,
        /// Where to write logs and results (default: punchlab-results/<time>).
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Check that each NAT profile behaves as configured (RFC 5780 probe).
    Probe {
        #[arg(short, long, default_value = "punchlab.toml")]
        config: PathBuf,
        #[arg(long, value_delimiter = ',')]
        only: Vec<String>,
        /// Also run this external tool in each host namespace, e.g.
        /// 'stun-nat-behaviour -server $PUNCHLAB_STUN'.
        #[arg(long)]
        tool: Option<String>,
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Build a topology and open a shell to experiment in it.
    Shell {
        #[arg(short, long, default_value = "punchlab.toml")]
        config: PathBuf,
        /// Profiles to place (default: the first two).
        #[arg(value_delimiter = ',')]
        nats: Vec<String>,
    },
    /// Check that this machine can run PunchLab.
    Check,
    /// The built-in reference peer (configured by PUNCHLAB_* variables;
    /// normally started by `run`).
    Peer,
}

fn default_out(kind: &str) -> PathBuf {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    PathBuf::from("punchlab-results").join(format!("{kind}-{secs}"))
}

fn main() {
    if let Err(e) = real_main() {
        eprintln!("error: {e:#}");
        std::process::exit(2);
    }
}

fn real_main() -> Result<()> {
    let cli = Cli::parse();
    // The sandbox has to be entered while we're still single-threaded.
    if !matches!(cli.cmd, Cmd::Peer) {
        ns::enter_sandbox()?;
    }
    match cli.cmd {
        Cmd::Peer => {
            let env = PeerEnv::from_env()?;
            std::process::exit(if peer::run(&env) { 0 } else { 1 });
        }
        Cmd::Check => check(),
        Cmd::Run {
            config,
            only,
            strategy,
            app,
            app_config,
            trials,
            jobs,
            timeout,
            out,
        } => {
            let cfg = Config::load(&config)?;
            let profiles = cfg.profiles(&only)?;
            let (app_cfg, app_dir) = match &app_config {
                Some(path) => (
                    AppFile::load(path)?,
                    path.canonicalize()?.parent().unwrap().to_path_buf(),
                ),
                None => (cfg.app.clone(), config.canonicalize()?.parent().unwrap().to_path_buf()),
            };
            let cmd = app.or(app_cfg.cmd.clone());
            let strategies = match (&cmd, strategy) {
                (Some(_), _) => vec![None],
                (None, StrategyArg::Basic) => vec![Some(Strategy::Basic)],
                (None, StrategyArg::Predict) => vec![Some(Strategy::Predict)],
                (None, StrategyArg::Both) => vec![Some(Strategy::Basic), Some(Strategy::Predict)],
            };
            let opts = RunOptions {
                app: App {
                    name: app_cfg.name.clone().unwrap_or_else(|| {
                        if cmd.is_some() { "app".into() } else { "reference-peer".into() }
                    }),
                    cmd,
                    services: app_cfg.service.clone(),
                    dir: app_dir,
                },
                strategies: strategies.clone(),
                trials: trials.unwrap_or(cfg.run.trials),
                jobs: jobs.unwrap_or(cfg.run.jobs),
                timeout: Duration::from_secs(timeout.unwrap_or(cfg.run.timeout_secs)),
                out_dir: out.unwrap_or_else(|| default_out("run")),
            };
            let results = runner::run_matrix(&profiles, &opts)?;
            let names: Vec<String> = profiles.iter().map(|(n, _)| n.clone()).collect();
            let text = runner::render(&names, &results, &strategies);
            print!("{text}");
            runner::write_reports(&opts.out_dir, &results, &text)?;
            eprintln!("\nresults: {}", opts.out_dir.display());
            Ok(())
        }
        Cmd::Probe { config, only, tool, out } => {
            let cfg = Config::load(&config)?;
            let profiles = cfg.profiles(&only)?;
            let out = out.unwrap_or_else(|| default_out("probe"));
            let results = runner::run_probe(&profiles, tool.as_deref(), &out)?;
            print!("{}", runner::render_probe(&results));
            eprintln!("\nresults: {}", out.display());
            if !results.iter().all(|r| r.ok()) {
                std::process::exit(1);
            }
            Ok(())
        }
        Cmd::Shell { config, nats } => {
            let cfg = Config::load(&config)?;
            let mut profiles = cfg.profiles(&nats)?;
            if nats.is_empty() {
                profiles.truncate(2);
            }
            runner::run_shell(&profiles)
        }
    }
}

fn check() -> Result<()> {
    use punchlab_nat::NatConfig;
    use punchlab::topology::Topology;
    let mut ok = true;
    for tool in ["ip", "sysctl", "nft"] {
        let found = std::process::Command::new(tool)
            .arg("-V")
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .is_ok();
        println!("{:<34} {}", format!("`{tool}` installed"), if found { "ok" } else { "MISSING" });
        ok &= found || tool == "nft";
    }
    let r = Topology::build("check", &[RouterSpec::Userspace(NatConfig::default().into())], None);
    println!("{:<34} {}", "namespaces + veth + TUN NAT", match &r {
        Ok(_) => "ok".into(),
        Err(e) => format!("FAILED: {e:#}"),
    });
    ok &= r.is_ok();
    drop(r);
    let k = Topology::build("checkk", &[RouterSpec::Kernel(punchlab::topology::Masquerade::Default)], None);
    println!("{:<34} {}", "kernel NAT (nftables masquerade)", match &k {
        Ok(_) => "ok".into(),
        Err(e) => format!("unavailable ({e:#}); kind = \"kernel\" profiles won't work"),
    });
    if !ok {
        bail!("this machine can't run PunchLab");
    }
    Ok(())
}
