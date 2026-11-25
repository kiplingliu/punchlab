//! End-to-end tests: build real namespaces and push real packets.
//!
//! They need unprivileged user namespaces. Where those are unavailable (some
//! CI containers), `punchlab check` fails and the tests skip themselves.

use std::path::PathBuf;
use std::process::Command;

fn bin() -> Command {
    Command::new(env!("CARGO_BIN_EXE_punchlab"))
}

fn sandbox_available() -> bool {
    let ok = bin().arg("check").output().map(|o| o.status.success()).unwrap_or(false);
    if !ok {
        eprintln!("skipping: `punchlab check` failed (no user namespaces?)");
    }
    ok
}

fn example_config() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../examples/punchlab.toml")
}

fn out_dir(name: &str) -> PathBuf {
    let d = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(name);
    let _ = std::fs::remove_dir_all(&d);
    d
}

#[test]
fn probe_matches_every_userspace_profile() {
    if !sandbox_available() {
        return;
    }
    let out = bin()
        .args(["probe", "-c"])
        .arg(example_config())
        .args(["--only", "full-cone,restricted,port-restricted,sym-preserve-strict,sym-sequential,sym-random"])
        .arg("--out")
        .arg(out_dir("probe"))
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(out.status.success(), "probe mismatch:\n{stdout}\n{}", String::from_utf8_lossy(&out.stderr));
}

#[test]
fn prediction_beats_sequential_symmetric_nat() {
    if !sandbox_available() {
        return;
    }
    let dir = out_dir("run");
    let out = bin()
        .args(["run", "-c"])
        .arg(example_config())
        .args(["--only", "port-restricted,sym-sequential,sym-random", "--strategy", "both", "--jobs", "6"])
        .arg("--out")
        .arg(&dir)
        .output()
        .unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let csv = std::fs::read_to_string(dir.join("results.csv")).unwrap();
    let outcome = |strategy: &str, a: &str, b: &str| {
        csv.lines()
            .map(|l| l.split(',').collect::<Vec<_>>())
            .find(|f| f[1] == strategy && f[2] == a && f[3] == b)
            .map(|f| f[5].to_string())
            .unwrap_or_else(|| panic!("no row for {strategy} {a} {b}\n{csv}"))
    };
    assert_eq!(outcome("basic", "port-restricted", "port-restricted"), "direct");
    assert_eq!(outcome("basic", "port-restricted", "sym-sequential"), "relay");
    assert_eq!(outcome("predict", "port-restricted", "sym-sequential"), "direct");
    assert_eq!(outcome("predict", "port-restricted", "sym-random"), "relay");
}
