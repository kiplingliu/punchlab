# Results, 2026-11-24

All four runs use the nine NAT profiles in
[`examples/punchlab.toml`](../../examples/punchlab.toml): every unordered pair,
45 cells, one trial per cell.

| files | app | command (from the repo root) |
|---|---|---|
| `reference.*` | built-in reference peer, `basic` and `predict` | `punchlab run -c examples/punchlab.toml --strategy both --timeout 10 --jobs 6` |
| `tailscale-single.*` | Tailscale 1.104.7 + headscale 0.29.7, one STUN server | `punchlab run -c examples/punchlab.toml --app-config adapters/tailscale/app.toml --timeout 30 --jobs 6` |
| `tailscale-multistun.*` | same, three STUN servers | `punchlab run -c examples/punchlab.toml --app-config adapters/tailscale/app-multistun.toml --timeout 30 --jobs 6` |
| `iroh.*` | iroh 1.5.0 (`iroh-relay` 1.5.0) | `punchlab run -c examples/punchlab.toml --app-config adapters/iroh/app.toml --timeout 30 --jobs 6` |

Each run writes `results.json` (one record per trial, including each side's
full JSON report: advertised endpoints, selected path, `up_ms`, …),
`results.csv` and `summary.txt` (the matrix). The per-trial logs (~67 MB) are
not kept.

## Summary

| app | direct | relayed | failed |
|---|---|---|---|
| reference `basic` | 23 | 22 | 0 |
| reference `predict` | 29 | 16 | 0 |
| Tailscale, single STUN | 23 | 22 | 0 |
| Tailscale, multi-STUN | 23 | 22 | 0 |
| iroh 1.5 | 23 | 22 | 0 |

Tailscale (both configs) and iroh match reference `basic` in every cell.
`predict` additionally gets through on these 6 pairs:
`sym-sequential` or `sym-preserve-strict` against `port-restricted`,
`sym-preserve` or `linux`.

## Environment

* PunchLab commit `552438c` (release build)
* Linux 6.18.33.2-microsoft-standard-WSL2, AMD Ryzen 7 7840HS (16 threads)
* rustc 1.99.1
* Rootless (unprivileged user namespaces), no other load besides `--jobs 6`

## Reading the numbers

The outcomes (direct / relayed / failed) are deterministic for these
profiles and should reproduce on any machine. Times depend on the machine and
on `--jobs`: treat them as indicative. Tailscale and iroh times are dominated
by daemon startup and registration, not by hole punching.
