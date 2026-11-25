//! The TOML config file: named NAT profiles plus run settings.
//!
//! ```toml
//! [run]
//! timeout_secs = 8
//!
//! [nat.cgnat-preserve]
//! mapping   = "apdm"        # eim | adm | apdm
//! filtering = "apdf"        # eif | adf | apdf
//! ports     = "preserve"    # preserve | sequential | random
//! overload  = true          # preserve only
//! fallback  = "sequential"  # preserve only
//!
//! [nat.linux]
//! kind = "kernel"           # use the kernel's nftables masquerade instead
//! masquerade = "default"    # default | random | fully-random | persistent
//! ```

use crate::topology::{Masquerade, RouterSpec};
use anyhow::{Context, Result, bail};
use indexmap::IndexMap;
use punchlab_nat::{Fallback, FilteringBehavior, MappingBehavior, NatConfig, PortAllocation};
use serde::Deserialize;
use std::path::Path;
use std::time::Duration;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    #[serde(default)]
    pub run: RunConfig,
    #[serde(default)]
    pub app: AppConfig,
    pub nat: IndexMap<String, NatProfile>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct RunConfig {
    /// Per-trial time limit given to the app.
    pub timeout_secs: u64,
    /// Repetitions of each NAT pair.
    pub trials: u32,
    /// Trials to run at once.
    pub jobs: usize,
}

impl Default for RunConfig {
    fn default() -> Self {
        RunConfig {
            timeout_secs: 8,
            trials: 1,
            jobs: 4,
        }
    }
}

#[derive(Debug, Default, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppConfig {
    /// Shell command for the app under test. Omit to use the built-in
    /// reference peer.
    pub cmd: Option<String>,
    /// Name shown in reports.
    pub name: Option<String>,
    /// Servers the app needs on the internet side (relays, control servers).
    #[serde(default)]
    pub service: Vec<ServiceConfig>,
}

/// A server started in the WAN namespace for every trial, reachable at
/// `PUNCHLAB_SERVICE_IP`.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServiceConfig {
    pub name: String,
    /// Shell command; runs in the WAN namespace.
    pub cmd: String,
    /// `"tcp:<port>"`: wait until this port accepts connections before
    /// starting the apps. Omit to start the apps right away.
    pub ready: Option<String>,
    #[serde(default = "default_ready_timeout")]
    pub ready_timeout_secs: u64,
}

fn default_ready_timeout() -> u64 {
    10
}

impl ServiceConfig {
    pub fn ready_port(&self) -> Result<Option<u16>> {
        let Some(r) = &self.ready else { return Ok(None) };
        let port = r
            .strip_prefix("tcp:")
            .and_then(|p| p.parse().ok())
            .with_context(|| format!("service `{}`: ready must look like \"tcp:443\", got {r:?}", self.name))?;
        Ok(Some(port))
    }
}

/// A file containing only an `[app]` table, so an app's settings can live
/// next to its adapter and be combined with any NAT config.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppFile {
    pub app: AppConfig,
}

impl AppFile {
    pub fn load(path: &Path) -> Result<AppConfig> {
        let text = std::fs::read_to_string(path).with_context(|| format!("read {}", path.display()))?;
        let f: AppFile = toml::from_str(&text).with_context(|| format!("in {}", path.display()))?;
        for s in &f.app.service {
            s.ready_port()?;
        }
        Ok(f.app)
    }
}

#[derive(Debug, Clone, Copy, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    #[default]
    Userspace,
    Kernel,
}

#[derive(Debug, Clone, Copy, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Behavior {
    #[serde(alias = "endpoint-independent")]
    Eim,
    #[serde(alias = "address-dependent")]
    Adm,
    #[serde(alias = "address-and-port-dependent")]
    Apdm,
}

#[derive(Debug, Clone, Copy, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Filtering {
    #[serde(alias = "endpoint-independent")]
    Eif,
    #[serde(alias = "address-dependent")]
    Adf,
    #[serde(alias = "address-and-port-dependent")]
    Apdf,
}

#[derive(Debug, Clone, Copy, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Ports {
    Preserve,
    Sequential,
    Random,
}

#[derive(Debug, Clone, Copy, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum FallbackName {
    Sequential,
    Random,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NatProfile {
    #[serde(default)]
    pub kind: Kind,
    pub mapping: Option<Behavior>,
    pub filtering: Option<Filtering>,
    pub ports: Option<Ports>,
    pub overload: Option<bool>,
    pub fallback: Option<FallbackName>,
    pub step: Option<u16>,
    pub port_range: Option<(u16, u16)>,
    pub timeout_secs: Option<u64>,
    pub inbound_refresh: Option<bool>,
    pub seed: Option<u64>,
    pub masquerade: Option<Masquerade>,
    /// Free-form note shown in reports.
    pub description: Option<String>,
}

impl NatProfile {
    pub fn to_spec(&self) -> Result<RouterSpec> {
        if self.kind == Kind::Kernel {
            let userspace_only = [
                ("mapping", self.mapping.is_some()),
                ("filtering", self.filtering.is_some()),
                ("ports", self.ports.is_some()),
                ("overload", self.overload.is_some()),
                ("fallback", self.fallback.is_some()),
                ("step", self.step.is_some()),
                ("port_range", self.port_range.is_some()),
                ("timeout_secs", self.timeout_secs.is_some()),
                ("inbound_refresh", self.inbound_refresh.is_some()),
                ("seed", self.seed.is_some()),
            ];
            if let Some((k, _)) = userspace_only.iter().find(|(_, set)| *set) {
                bail!("`{k}` has no effect with kind = \"kernel\"");
            }
            return Ok(RouterSpec::Kernel(self.masquerade.unwrap_or(Masquerade::Default)));
        }
        if self.masquerade.is_some() {
            bail!("`masquerade` only applies to kind = \"kernel\"");
        }

        let ports = self.ports.unwrap_or(Ports::Preserve);
        if !matches!(ports, Ports::Preserve) && (self.overload.is_some() || self.fallback.is_some()) {
            bail!("`overload` and `fallback` only apply to ports = \"preserve\"");
        }
        if !matches!(ports, Ports::Sequential) && self.step.is_some() {
            bail!("`step` only applies to ports = \"sequential\"");
        }
        let defaults = NatConfig::default();
        let port_range = self.port_range.unwrap_or(defaults.port_range);
        if port_range.0 == 0 || port_range.0 > port_range.1 {
            bail!("port_range must be [low, high] with 0 < low <= high");
        }
        Ok(RouterSpec::Userspace(NatConfig {
            mapping: match self.mapping.unwrap_or(Behavior::Eim) {
                Behavior::Eim => MappingBehavior::EndpointIndependent,
                Behavior::Adm => MappingBehavior::AddressDependent,
                Behavior::Apdm => MappingBehavior::AddressAndPortDependent,
            },
            filtering: match self.filtering.unwrap_or(Filtering::Eif) {
                Filtering::Eif => FilteringBehavior::EndpointIndependent,
                Filtering::Adf => FilteringBehavior::AddressDependent,
                Filtering::Apdf => FilteringBehavior::AddressAndPortDependent,
            },
            ports: match ports {
                Ports::Preserve => PortAllocation::Preserve {
                    overload: self.overload.unwrap_or(true),
                    fallback: match self.fallback.unwrap_or(FallbackName::Sequential) {
                        FallbackName::Sequential => Fallback::Sequential,
                        FallbackName::Random => Fallback::Random,
                    },
                },
                Ports::Sequential => {
                    let step = self.step.unwrap_or(1);
                    if step == 0 {
                        bail!("step must be at least 1");
                    }
                    PortAllocation::Sequential { step }
                }
                Ports::Random => PortAllocation::Random,
            },
            port_range,
            timeout: self.timeout_secs.map(Duration::from_secs).unwrap_or(defaults.timeout),
            inbound_refresh: self.inbound_refresh.unwrap_or(defaults.inbound_refresh),
            seed: self.seed.unwrap_or(defaults.seed),
        }))
    }
}

impl Config {
    pub fn load(path: &Path) -> Result<Self> {
        let text = std::fs::read_to_string(path).with_context(|| format!("read {}", path.display()))?;
        Self::parse(&text).with_context(|| format!("in {}", path.display()))
    }

    pub fn parse(text: &str) -> Result<Self> {
        let cfg: Config = toml::from_str(text)?;
        if cfg.nat.is_empty() {
            bail!("no [nat.<name>] profiles defined");
        }
        for (name, p) in &cfg.nat {
            p.to_spec().with_context(|| format!("[nat.{name}]"))?;
        }
        for s in &cfg.app.service {
            s.ready_port()?;
        }
        if cfg.run.jobs == 0 || cfg.run.trials == 0 {
            bail!("run.jobs and run.trials must be at least 1");
        }
        Ok(cfg)
    }

    /// The profiles to use, optionally restricted to `only` (in that order).
    pub fn profiles(&self, only: &[String]) -> Result<Vec<(String, RouterSpec)>> {
        let names: Vec<&String> = if only.is_empty() {
            self.nat.keys().collect()
        } else {
            only.iter().collect()
        };
        names
            .into_iter()
            .map(|n| {
                let p = self.nat.get(n).with_context(|| format!("no NAT profile named `{n}`"))?;
                Ok((n.clone(), p.to_spec()?))
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_example_config() {
        let text = include_str!("../../../examples/punchlab.toml");
        let cfg = Config::parse(text).unwrap();
        assert!(cfg.nat.len() >= 5);
    }

    #[test]
    fn rejects_meaningless_options() {
        let bad = [
            "[nat.x]\nports = \"random\"\noverload = true\n",
            "[nat.x]\nports = \"preserve\"\nstep = 2\n",
            "[nat.x]\nkind = \"kernel\"\nmapping = \"eim\"\n",
            "[nat.x]\nmasquerade = \"random\"\n",
            "[nat.x]\nmaping = \"eim\"\n",
            "[nat.x]\nport_range = [100, 50]\n",
        ];
        for b in bad {
            assert!(Config::parse(b).is_err(), "should reject:\n{b}");
        }
    }

    #[test]
    fn parses_services() {
        let cfg = Config::parse(
            "[nat.x]\n[app]\ncmd = \"x\"\n[[app.service]]\nname = \"relay\"\ncmd = \"r\"\nready = \"tcp:443\"\n",
        )
        .unwrap();
        assert_eq!(cfg.app.service[0].ready_port().unwrap(), Some(443));
        assert!(Config::parse("[nat.x]\n[[app.service]]\nname = \"r\"\ncmd = \"r\"\nready = \"443\"\n").is_err());
    }

    #[test]
    fn defaults_are_easy_nat() {
        let cfg = Config::parse("[nat.x]\n").unwrap();
        let RouterSpec::Userspace(c) = cfg.nat["x"].to_spec().unwrap() else { panic!() };
        assert_eq!(c.mapping, MappingBehavior::EndpointIndependent);
        assert_eq!(c.filtering, FilteringBehavior::EndpointIndependent);
    }
}
