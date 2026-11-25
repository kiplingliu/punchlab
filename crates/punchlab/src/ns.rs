//! Rootless sandbox and network namespace helpers.
//!
//! [`enter_sandbox`] moves the whole process into fresh user, mount and
//! network namespaces. Inside, we are uid 0 with full capabilities over
//! anything we create, so we can build namespaces, veth pairs and TUN devices
//! without sudo. A tmpfs is mounted over `/run` so the stock `ip netns` tool
//! works. When the process exits, every namespace it built disappears with it:
//! nothing leaks onto the host.

use anyhow::{Context, Result, bail};
use std::ffi::CString;
use std::fs::File;
use std::io::Write;
use std::os::fd::AsRawFd;
use std::os::unix::process::CommandExt;
use std::process::{Command, Stdio};

/// Set in the environment once we are inside the sandbox.
pub const SANDBOX_ENV: &str = "PUNCHLAB_SANDBOX";

/// Enter fresh user + mount + network namespaces. Must be called while the
/// process is still single-threaded (the kernel refuses otherwise).
pub fn enter_sandbox() -> Result<()> {
    if std::env::var_os(SANDBOX_ENV).is_some() {
        return Ok(());
    }
    let uid = unsafe { libc::geteuid() };
    let gid = unsafe { libc::getegid() };
    let flags = libc::CLONE_NEWUSER | libc::CLONE_NEWNS | libc::CLONE_NEWNET;
    if unsafe { libc::unshare(flags) } != 0 {
        return Err(std::io::Error::last_os_error()).context(
            "unshare(user+mount+net) failed; are unprivileged user namespaces enabled? \
             (see `sysctl kernel.unprivileged_userns_clone` and \
             `kernel.apparmor_restrict_unprivileged_userns`)",
        );
    }
    std::fs::write("/proc/self/setgroups", "deny").context("write setgroups")?;
    std::fs::write("/proc/self/uid_map", format!("0 {uid} 1")).context("write uid_map")?;
    std::fs::write("/proc/self/gid_map", format!("0 {gid} 1")).context("write gid_map")?;

    // Keep our mounts from propagating back to the host, then give ourselves
    // a writable /run for /run/netns (and for apps like tailscaled).
    mount(None, "/", None, libc::MS_REC | libc::MS_PRIVATE, None).context("make / private")?;
    mount(Some("tmpfs"), "/run", Some("tmpfs"), 0, Some("mode=755")).context("mount tmpfs on /run")?;

    // SAFETY: still single-threaded.
    unsafe { std::env::set_var(SANDBOX_ENV, "1") };
    Ok(())
}

fn mount(src: Option<&str>, target: &str, fstype: Option<&str>, flags: libc::c_ulong, data: Option<&str>) -> Result<()> {
    let c = |s: &str| CString::new(s).unwrap();
    let src = src.map(c);
    let target = c(target);
    let fstype = fstype.map(c);
    let data = data.map(c);
    let ptr = |o: &Option<CString>| o.as_ref().map_or(std::ptr::null(), |s| s.as_ptr());
    let rc = unsafe {
        libc::mount(
            ptr(&src),
            target.as_ptr(),
            ptr(&fstype),
            flags,
            data.as_ref().map_or(std::ptr::null(), |s| s.as_ptr().cast()),
        )
    };
    if rc != 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    Ok(())
}

/// Run a command to completion, turning a non-zero exit into an error that
/// includes stderr.
pub fn run(cmd: &mut Command) -> Result<()> {
    run_with_input(cmd, None)
}

fn run_with_input(cmd: &mut Command, input: Option<&str>) -> Result<()> {
    let desc = format!("{cmd:?}");
    cmd.stdin(if input.is_some() { Stdio::piped() } else { Stdio::null() })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = cmd.spawn().with_context(|| format!("spawn {desc}"))?;
    if let Some(input) = input {
        child.stdin.take().unwrap().write_all(input.as_bytes())?;
    }
    let out = child.wait_with_output()?;
    if !out.status.success() {
        bail!(
            "{desc} failed ({}):\n{}{}",
            out.status,
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    }
    Ok(())
}

/// A named network namespace (`/run/netns/<name>`). Deleted on drop.
pub struct NetNs {
    pub name: String,
    file: File,
}

impl NetNs {
    pub fn create(name: &str) -> Result<Self> {
        run(Command::new("ip").args(["netns", "add", name]))?;
        let file = File::open(format!("/run/netns/{name}")).with_context(|| format!("open netns {name}"))?;
        let ns = NetNs { name: name.to_string(), file };
        ns.ip(&["link set lo up"])?;
        // Keep IPv6 noise (router solicitations, DAD) out of the experiment.
        ns.sysctl(&["net.ipv6.conf.all.disable_ipv6=1", "net.ipv6.conf.default.disable_ipv6=1"])?;
        Ok(ns)
    }

    /// Run several `ip` commands inside this namespace in one process.
    pub fn ip(&self, lines: &[&str]) -> Result<()> {
        let script = lines.join("\n") + "\n";
        run_with_input(
            Command::new("ip").args(["-n", &self.name, "-batch", "-"]),
            Some(&script),
        )
        .with_context(|| format!("in netns {}:\n{script}", self.name))
    }

    pub fn sysctl(&self, settings: &[&str]) -> Result<()> {
        run(self.command("sysctl").arg("-qw").args(settings))
    }

    /// Feed an nftables script to `nft -f -` inside this namespace.
    pub fn nft(&self, script: &str) -> Result<()> {
        run_with_input(self.command("nft").args(["-f", "-"]), Some(script))
    }

    /// A `Command` whose child process starts inside this namespace.
    pub fn command(&self, program: impl AsRef<std::ffi::OsStr>) -> Command {
        let fd = self.file.as_raw_fd();
        let mut cmd = Command::new(program);
        // SAFETY: setns is async-signal-safe; the fd stays open in the parent
        // for the duration of the spawn.
        unsafe {
            cmd.pre_exec(move || {
                if libc::setns(fd, libc::CLONE_NEWNET) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
        cmd
    }

    /// A handle that can move the *current thread* into this namespace.
    /// Network namespaces are per-thread, so this never affects other threads.
    pub fn handle(&self) -> Result<NsHandle> {
        Ok(NsHandle(self.file.try_clone()?))
    }
}

impl Drop for NetNs {
    fn drop(&mut self) {
        let _ = Command::new("ip")
            .args(["netns", "del", &self.name])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
}

/// An open reference to a network namespace that can be sent to a thread.
pub struct NsHandle(File);

impl NsHandle {
    /// Move the calling thread into the namespace. Sockets and TUN devices
    /// created afterwards belong to it, and keep belonging to it.
    pub fn enter(&self) -> Result<()> {
        if unsafe { libc::setns(self.0.as_raw_fd(), libc::CLONE_NEWNET) } != 0 {
            return Err(std::io::Error::last_os_error()).context("setns");
        }
        Ok(())
    }

    /// Spawn a thread that runs `f` inside the namespace.
    pub fn spawn<T: Send + 'static>(
        self,
        name: &str,
        f: impl FnOnce() -> Result<T> + Send + 'static,
    ) -> std::thread::JoinHandle<Result<T>> {
        std::thread::Builder::new()
            .name(name.to_string())
            .spawn(move || {
                self.enter()?;
                f()
            })
            .expect("spawn thread")
    }
}
