# Results, 2026-11-24: NATs where the local-port guess can win

NAT profiles: [`examples/hard-nat.toml`](../../examples/hard-nat.toml)
(`port-restricted`, `sym-sequential`, `cgnat-tuple`, `cgnat-busy`,
`sym-sequential-fwd`).

| files | app | command (from the repo root) |
|---|---|---|
| `reference.*` | reference peer, `basic` and `predict` | `punchlab run -c examples/hard-nat.toml --strategy both --timeout 10 --jobs 6` |
| `tailscale-single.*` | Tailscale 1.104.7 + headscale 0.29.7, one STUN server | `punchlab run -c examples/hard-nat.toml --app-config adapters/tailscale/app.toml --timeout 30 --jobs 6` |
| `tailscale-multistun.*` | same, three STUN servers | `... --app-config adapters/tailscale/app-multistun.toml ...` |
| `tailscale-{single,multistun}-x5.*` | the 3-profile core, 5 trials per pair | add `--only port-restricted,cgnat-busy,sym-sequential-fwd --trials 5` |

## Summary

Core cells, 5 trials each (`*-x5`):

| pair | single STUN | multi-STUN |
|---|---|---|
| port-restricted × port-restricted (control) | 5/5 direct | 5/5 direct |
| port-restricted × cgnat-busy | 0/5 | **5/5** |
| cgnat-busy × cgnat-busy | 0/5 | **5/5** |
| port-restricted × sym-sequential-fwd | 0/5 | **4/5** |
| cgnat-busy × sym-sequential-fwd | 0/5 | **3/5** |
| sym-sequential-fwd × sym-sequential-fwd | 0/5 | **5/5** |
| total | 5/30 | 27/30 |

Full 15-cell matrix, 1 trial: single STUN 3 direct, multi-STUN 9 direct.

* `cgnat-busy`: a neighbor's :41641 holds every STUN server's tuple, so all
  STUN servers see fallback ports, but the flow to the peer keeps 41641. With
  three STUN servers Tailscale sees a hard NAT, advertises `public-IP:41641`,
  and that guess is right every time.
* `sym-sequential-fwd`: the guess reaches the host through the forward, but
  it's a race. If the host has already sent to the peer's exact endpoint (a
  sequential port, e.g. `:20004`), replies keep leaving from that port and the
  peer's filtering drops them. Against peers whose source port is new to
  the NAT (`sym-sequential`, `cgnat-tuple`), it wins.
* The reference peer binds a random port, so `occupied` (41641) never touches
  it: `cgnat-busy` behaves like `cgnat-tuple`, an EIM-looking NAT, for it.
  `predict` still rescues the forwarded and sequential NATs by stride guessing.

## Environment

Same machine and toolchain as [`../2026-11-24`](../2026-11-24/MANIFEST.md);
PunchLab commit `62f06d9` (release build).

Outcomes are deterministic except for the `sym-sequential-fwd` race; times
are indicative.
