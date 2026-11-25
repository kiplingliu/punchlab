# PunchLab

Test peer-to-peer hole punching across realistic NATs, including the
**predictable symmetric NATs** (port-preserving and sequential) that are common
in cellular and carrier networks and that existing emulators can't build.

PunchLab builds a virtual network out of Linux network namespaces, puts each
peer behind a NAT you describe in a config file, runs your P2P app across
every pairing of NATs, and reports whether each pair connected directly,
through a relay, or not at all.

```
$ punchlab run -c examples/punchlab.toml --strategy both
== changes from basic to predict ==
                     full-cone  port-restricted  sym-preserve-strict  sym-sequential  sym-random  linux
port-restricted              ·                ·                  R→D             R→D           ·      ·
sym-sequential               ·              R→D                    ·               ·           ·    R→D
...
```

**No root required.** PunchLab enters its own user namespace, so it runs as a
normal user (and in CI). Everything it builds disappears when it exits.

## Requirements

* Linux with unprivileged user namespaces (most distros; WSL2 works)
* `iproute2` (`ip`), `sysctl`, and `nft` (nftables, for TCP and kernel NAT profiles)
* Rust 1.85+ to build

```sh
cargo build --release
./target/release/punchlab check
```

If `check` fails on Ubuntu 24.04+, AppArmor may be restricting user
namespaces: see `sysctl kernel.apparmor_restrict_unprivileged_userns`.

## Commands

| command | what it does |
|---|---|
| `punchlab run -c cfg.toml` | Run the app across every NAT pair; print a matrix; write `results.{json,csv}` and logs |
| `punchlab probe -c cfg.toml` | Check each NAT profile with an RFC 5780 probe and compare with its config |
| `punchlab shell -c cfg.toml a,b` | Build a two-NAT network and open a shell inside it |
| `punchlab check` | Verify this machine can run PunchLab |
| `punchlab peer` | The built-in reference peer (normally started by `run`) |

Useful `run` flags: `--only a,b,c`, `--strategy basic|predict|both`,
`--trials N`, `--jobs N`, `--timeout SECS`, `--app 'CMD'`, `--app-config FILE`, `--out DIR`.

## Describing NATs

```toml
[nat.cgnat]
mapping   = "apdm"        # eim | adm | apdm        (RFC 4787 section 4.1)
filtering = "apdf"        # eif | adf | apdf        (RFC 4787 section 5)
ports     = "sequential"  # preserve | sequential | random
step      = 1             # sequential: stride between new mappings
port_range = [20000, 60000]
timeout_secs = 120        # idle mapping lifetime
inbound_refresh = false   # do inbound packets keep a mapping alive?

[nat.cgnat-preserve]
mapping  = "apdm"
filtering = "apdf"
ports    = "preserve"
overload = false          # true: one internal port keeps its number for every destination
fallback = "sequential"   # when the internal port is taken: sequential | random

[nat.cgnat-busy]
mapping   = "apdm"
filtering = "apdf"
ports     = "preserve"
overload  = "tuple"       # Linux-style: reuse a port unless that exact (port, remote) is taken
occupied  = [{ port = 41641, remotes = ["stun", "stun-alt", "service:3478"] }]

[nat.forwarded]
mapping   = "apdm"
filtering = "apdf"
ports     = "sequential"
port_forward = [41641]    # forward to the same port on the host

[nat.linux]
kind = "kernel"           # Linux's own nftables masquerade, for comparison
masquerade = "default"    # default | random | fully-random | persistent
```

Unknown or meaningless keys (e.g. `step` with `ports = "random"`) are errors.
See [`examples/punchlab.toml`](examples/punchlab.toml) for a full set from
"full cone" to random symmetric.

A note on `overload = true`: a NAT that gives one internal endpoint the same
public port for *every* destination is, to any outside observer,
endpoint-independent. `punchlab probe` reports it as `eim`, which is correct
per RFC 4787. The difference only shows when two internal hosts compete for
the same port.

Three options model what a NAT has seen before the trial, which is what
decides whether an app's "public IP + my local port" guess (Tailscale, iroh)
can work. See [`examples/hard-nat.toml`](examples/hard-nat.toml):

* `overload = "tuple"`: port clashes are judged per (public port, remote
  ip:port), as in Linux conntrack, so different hosts can share a public port
  while talking to different remotes. Requires `apdm` + `apdf`.
* `occupied`: mappings a neighbor (`10.0.x.99`, which doesn't exist) holds
  from the start and never lets go of. Remotes are `ip:port` or `stun`,
  `stun-alt`, `signal`, `service:<port>`. Entries the NAT couldn't reach by its
  own rules are config errors.
* `port_forward`: inbound packets to the port reach the host whatever the
  filtering says. Like conntrack, the first one from a remote creates a mapping
  so replies keep the port; but if the host already sent to that exact remote
  through another port, replies keep using that one (Linux drops such packets
  as a conntrack clash; either way the punch fails).

## Testing your own app

Point `--app` (or `[app] cmd`) at a shell command. PunchLab starts it once in
each peer's namespace with these variables:

| variable | meaning |
|---|---|
| `PUNCHLAB_ROLE`, `PUNCHLAB_PEER_ROLE` | `a` / `b` |
| `PUNCHLAB_SESSION` | unique per trial |
| `PUNCHLAB_STUN`, `PUNCHLAB_STUN_ALT` | RFC 5780 STUN server (two IPs) |
| `PUNCHLAB_SIGNAL` | JSON-lines rendezvous/relay server (TCP) |
| `PUNCHLAB_LOCAL_IP`, `PUNCHLAB_PEER_LOCAL_IP` | private addresses of both peers |
| `PUNCHLAB_NAT` | this side's NAT profile name |
| `PUNCHLAB_TIMEOUT_MS` | how long the app has |
| `PUNCHLAB_STATE_DIR` | private scratch directory |
| `PUNCHLAB_SHARED_DIR` | per-trial directory shared by both sides and all services |

The app reports by printing a JSON line to stdout (the last one wins):

```json
{"connected": true, "direct": true, "time_ms": 412}
```

Without one, exit status 0 counts as "connected, method unknown". When a
trial ends, PunchLab kills the app's whole process group, so daemons it
started don't leak. See [`adapters/template.sh`](adapters/template.sh).

### Servers your app needs

If the app needs its own servers on the internet side (a relay, a control
server), list them as services. PunchLab starts them in the WAN namespace
before each trial, waits until `ready` accepts TCP connections, and kills
them afterwards. They and the app see `PUNCHLAB_SERVICE_IP` (`198.51.100.4`),
`PUNCHLAB_APP_DIR` (the directory of the file the `[app]` table came from) and
`PUNCHLAB_SHARED_DIR`. A service hands data to the peers (say, a login key)
by writing a file there; the peers wait for it to appear.

```toml
[app]
name = "iroh-1.5"
cmd = "exec \"$PUNCHLAB_APP_DIR/target/release/punchlab-iroh\""

[[app.service]]
name = "iroh-relay"
cmd = "exec \"$PUNCHLAB_APP_DIR/run-relay.sh\""
ready = "tcp:443"
```

An `[app]` table can live in its own file next to the adapter and be combined
with any NAT config: `punchlab run -c nats.toml --app-config adapters/iroh/app.toml`.
See [`adapters/iroh`](adapters/iroh) and [`adapters/tailscale`](adapters/tailscale)
(Tailscale + headscale) for complete examples, with results.

The servers on the WAN live at fixed addresses: signaling `198.51.100.1:7000`,
STUN `198.51.100.2:3478` and `198.51.100.3:3479` (all four combinations),
app services `198.51.100.4`.
Peer `i` sits at `10.0.i.2` behind a router whose public IP is
`198.51.100.(10+i)`.

## The reference peer

`punchlab peer` is a small, library-independent hole puncher used to
validate the NATs:

1. Get its public address from STUN (with `predict`, from both STUN IPs, which
   shows whether and by how much its mapping changes per destination).
2. Exchange addresses through the signaling server.
3. Send PUNCH packets to every candidate; answer any PUNCH with an ACK. A PUNCH
   from an unknown address becomes a new candidate (peer-reflexive, as in
   ICE), so only one side has to guess right.
4. With `predict`, also guess the other side's next ports: its local port
   (port preservation) and the next `24` ports along its observed stride.
5. Fall back to relaying through the signaling server.

## How it works

```
  host1 10.0.1.2 ─ lan0 [router1] wan0 198.51.100.11 ─┐
                          │ tun0                       ├─ br0 [wan]  signal .1, STUN .2/.3
  host2 10.0.2.2 ─ lan0 [router2] wan0 198.51.100.12 ─┘
                          │ tun0
                   userspace NAT thread (punchlab-nat)
```

* `punchlab` calls `unshare(CLONE_NEWUSER|CLONE_NEWNS|CLONE_NEWNET)`, maps
  itself to root, and mounts a tmpfs on `/run` so `ip netns` works. Each box
  in the diagram is a network namespace.
* In each router, policy routing sends all **UDP** arriving on `lan0` or
  `wan0` into `tun0`. The NAT thread reads it, asks
  [`punchlab-nat`](crates/punchlab-nat) what to do, rewrites addresses and
  checksums, and writes it back. The `local` routing table is moved below the
  TUN rules so even packets for the router's public IP reach the NAT.
* The rules match only UDP because the kernel answers ARP only when a routing
  lookup *from that interface* says the address is local. A catch-all rule
  silences ARP.
* UDP is marked `notrack` so conntrack never rewrites ports behind the NAT's
  back. TCP (signaling, control planes, relays) goes through the kernel's
  masquerade, so apps can still reach their servers.
* Every router drops unsolicited WAN traffic to itself, as real routers do.
  Without this, the Linux kernel NAT profiles fail to hole punch for an
  interesting reason: an early PUNCH from the other side, accepted locally,
  creates a confirmed conntrack entry that clashes with the router's own
  outbound flow, and masquerade silently picks a different source port.

The crates:

* [`punchlab-nat`](crates/punchlab-nat): pure NAT logic (mapping, filtering,
  port allocation, timeouts) with one unit test per RFC 4787 behavior. No I/O,
  so it can be embedded elsewhere (e.g. in patchbay).
* [`punchlab`](crates/punchlab): namespaces, TUN, STUN, signaling, reference
  peer, probe, runner, and CLI.

## Limitations

UDP over IPv4 only (TCP is NATed by the kernel, not emulated). No hairpinning,
no IPv6, no fragmented UDP, one NAT layer, one public IP per NAT, one real host
per NAT (`occupied` stands in for neighbors). Mapping
timeouts work but are not exercised by the probe (it would take minutes).

## License

MIT or Apache-2.0, at your option.
