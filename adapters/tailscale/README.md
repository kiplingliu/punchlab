# Tailscale adapter

Tests unmodified [Tailscale](https://github.com/tailscale/tailscale) 1.104
hole punching with PunchLab, using [headscale](https://github.com/juanfont/headscale)
0.29 as the control server.

```sh
adapters/tailscale/setup.sh     # once: downloads tailscale(d) + headscale, makes TLS certs
punchlab run -c examples/punchlab.toml --app-config adapters/tailscale/app.toml --timeout 30
punchlab run -c examples/punchlab.toml --app-config adapters/tailscale/app-multistun.toml --timeout 30
```

Needs `curl`, `openssl`, `jq` and `bash`.

## What runs

* **WAN:** headscale at `198.51.100.4`, fresh per trial (`[[app.service]]`),
  serving the control plane and its embedded DERP relay on HTTPS 443 and
  STUN on UDP 3478. It writes a reusable pre-auth key to
  `$PUNCHLAB_SHARED_DIR/authkey`.
* **Each host:** `peer.sh` starts `tailscaled --tun=userspace-networking
  --port=41641`, trusting only the test CA (`SSL_CERT_FILE`), joins with the key,
  then runs `tailscale ping --until-direct` against the other side. A pong
  `via DERP(...)` means connected through the relay; a pong via an `ip:port`
  means direct. The JSON result also records the peer's advertised
  endpoints and current address, so you can see which candidate won.

Userspace networking skips the TUN device and firewall rules but uses the same
magicsock/disco code for path discovery, so hole-punching results carry over
to kernel-TUN mode.

## Two configurations

| config | STUN vantage points | what it shows |
|---|---|---|
| `app.toml` | 1 (headscale's DERP) | a minimal self-hosted setup; comparable to the iroh adapter |
| `app-multistun.toml` | 3 (three DERP regions, each with its own STUN server) | close to production Tailscale, which probes many DERP regions |

With one STUN server, netcheck can never see that the NAT maps per destination,
so magicsock's hard-NAT heuristic (advertising `public IP:41641` when
`MappingVariesByDestIP` is true and the port is fixed) never runs. The
multi-STUN config turns it on. Comparing the two matrices isolates what that
heuristic buys.

All three regions share headscale's one embedded DERP relay; only their STUN
servers differ (`stuntestip`). They can't be STUN-only regions: Tailscale may
pick any measured region as its home relay (the deprecated `avoid` flag is
ignored), and a STUN-only home leaves that peer unreachable even via DERP.

## Results (PunchLab example NATs, 30 s, 1 trial per pair)

| app | direct | relayed | failed |
|---|---|---|---|
| reference peer `basic` | 23 | 22 | 0 |
| reference peer `predict` | 29 | 16 | 0 |
| Tailscale, single STUN | 23 | 22 | 0 |
| Tailscale, multi-STUN | 23 | 22 | 0 |
| iroh 1.5 (see `../iroh`) | 23 | 22 | 0 |

**Both Tailscale configs match the reference peer's `basic` strategy in all 45
cells**, like iroh. The 6 pairs that `predict` rescues (a sequential or
non-overloading preserving symmetric NAT against a port-restricted cone,
`sym-preserve` or `linux`) stay relayed.

The hard-NAT heuristic behaves exactly as the code says. With multi-STUN,
Tailscale added `public-IP:41641` to its endpoints on exactly the four
destination-dependent NATs (`sym-preserve-strict`, `sym-sequential`,
`sym-random`, `linux-random`) and on none of the others; with a single STUN
server it never did. It still rescued no cell, because on none of these NATs
does the flow *to the peer* get public port 41641:

```
sym-sequential:       :20000 (STUN 1)  :20001 (STUN 2)  :20002 (peer)    41641 never allocated
sym-preserve-strict:  :41641 (first destination)  :1024, :1025 ... (others, peer)
```

The guess targets a NAT that keeps the local port for a *new* destination while
varying it for some others: a static port forward, or Linux-style port
overloading under contention from another host behind the same NAT. Neither is
in the example profiles yet.

Connect times are about 5–7 s, almost all of it tailscaled startup and
registration (`up_ms` in each side's report); once both sides are in the
netmap, the direct path is usually found within 1–2 s.

Raw results: [`results/2026-11-24`](../../results/2026-11-24/MANIFEST.md).
