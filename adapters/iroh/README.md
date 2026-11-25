# iroh adapter

Tests [iroh](https://github.com/n0-computer/iroh) 1.5 hole punching with PunchLab.

```sh
adapters/iroh/setup.sh     # once: builds iroh-relay + the test peer, makes TLS certs
punchlab run -c examples/punchlab.toml --app-config adapters/iroh/app.toml --timeout 15
```

## What runs

* **WAN:** the official `iroh-relay` 1.5.0 at `198.51.100.4` (HTTPS 443, QUIC
  address discovery 7842), started per trial by `[[app.service]]`.
* **Each host:** `punchlab-iroh` (this crate). It binds an endpoint that knows
  only that relay and trusts only the test CA in `certs/`, swaps endpoint IDs
  through PunchLab's signaling server, and side `a` dials `b` **by relay URL
  only**: discovering and punching a direct path is left entirely to iroh. It
  reports `direct: true` once the connection's selected path is an IP path.

Why TLS: iroh 1.5 learns its public address only through QUIC Address
Discovery (QAD) on the relay; there is no STUN. QAD requires TLS, so the relay
can't run in plain-HTTP `--dev` mode. Without it, iroh would only know its
private `10.0.x.2` address and could never punch through.

No n0 infrastructure is used (preset `Minimal`, no DNS/pkarr address lookup).

## Results (PunchLab example NATs, 15 s, then 30 s x 3 trials for the hard pairs)

Re-run 2026-11-24 at 30 s with the same outcome in every cell; raw results in
[`results/2026-11-24`](../../results/2026-11-24/MANIFEST.md).

All 45 pairs connected; 23 direct, 22 relayed. Cell for cell this is
**identical to the reference peer's `basic` strategy**, i.e. iroh does no
port prediction in this setup. The 6 pairs where the reference peer's
`predict` strategy gets through (sequential / non-overloading preserving
symmetric NAT vs a port-restricted cone) stay relayed, even with 30 s.

The NAT log shows why (`sym-sequential` side):

```
map 10.0.2.2:51372 -> 198.51.100.4:7842  (relay QAD) as :20000   <- advertised
map 10.0.2.2:51372 -> 10.0.1.2:55893     (peer LAN)  as :20001   <- wasted
map 10.0.2.2:51372 -> 198.51.100.11:55893 (peer)     as :20002   <- actually used
```

The peer only ever sends to `:20000`, so its port-restricted NAT drops `:20002`.

iroh's one hard-NAT heuristic (`Qad4LocalPort`, from Tailscale) advertises
`public IP:local port` when QAD results vary by destination *and* the socket
is bound to a fixed port. With a single relay and an ephemeral port neither
holds, so these results describe iroh's default setup. Testing that heuristic
needs two relays and a fixed bind port.
