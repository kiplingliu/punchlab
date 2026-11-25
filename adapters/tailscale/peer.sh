#!/bin/bash
# One side of a Tailscale connection under PunchLab.
#
# 1. Start an unmodified tailscaled (userspace networking, default port 41641)
#    that trusts only our test CA.
# 2. Join headscale with the pre-auth key the service left in the shared dir.
# 3. Wait for the other side to appear in our netmap.
# 4. `tailscale ping` it until the path is direct or time runs out. Finding
#    the path is entirely up to tailscaled: DERP first, then disco/hole punching.
# 5. Report one JSON line; wait for the other side to finish first.
set -euo pipefail

now_ms() { date +%s%3N; }
START=$(now_ms)
DEADLINE=$((START + PUNCHLAB_TIMEOUT_MS))
PING_DEADLINE=$((DEADLINE - 1500))   # leave time for the done-handshake
T=$PUNCHLAB_APP_DIR/.tools/bin
S=$PUNCHLAB_STATE_DIR
SHARED=$PUNCHLAB_SHARED_DIR
ME=punchlab-$PUNCHLAB_ROLE
PEER=punchlab-$PUNCHLAB_PEER_ROLE
# Unix sockets need a path under 108 bytes; /run is PunchLab's private tmpfs.
SOCK=$(mktemp -d /run/ts.XXXXXX 2>/dev/null || mktemp -d /tmp/ts.XXXXXX)/tailscaled.sock
ts() { "$T/tailscale" --socket="$SOCK" "$@"; }

connected=false direct=false time_ms= up_ms=null error= via=
report() {
    local ms=${time_ms:-$(($(now_ms) - START))}
    local status
    local status netmap
    status=$(ts status --json 2>/dev/null || echo '{}')
    # The netmap holds the endpoints each node advertised (STUN, local, and
    # guesses such as public-IP:41641); `status` doesn't show them.
    netmap=$(ts debug netmap 2>/dev/null | jq -c . 2>/dev/null || echo '{}')
    jq -cn --argjson c "$connected" --argjson d "$direct" --argjson ms "$ms" --argjson up "$up_ms" \
        --arg err "$error" --arg via "$via" --arg peer "$PEER" --argjson st "$status" --argjson nm "$netmap" '
        ($st.Peer // {} | to_entries | map(.value) | map(select(.HostName == $peer)) | first) as $p
        | {connected: $c, direct: $d, time_ms: $ms, up_ms: $up, via: $via,
           own_endpoints: ($nm.SelfNode.Endpoints // []),
           peer_endpoints: ([$nm.Peers[]? | .Endpoints // []] | first // []),
           cur_addr: ($p.CurAddr // ""), relay: ($p.Relay // "")}
        + (if $err == "" then {} else {error: $err} end)'
}
fail() { error=$1; echo "tailscale adapter: $1" >&2; report; exit 1; }
wait_until() {   # wait_until DEADLINE_MS CMD... : poll CMD every 100 ms
    local limit=$1; shift
    until "$@"; do
        [ "$(now_ms)" -lt "$limit" ] || return 1
        sleep 0.1
    done
}

# 1. tailscaled. SSL_CERT_FILE makes Go trust only our CA, for control and DERP.
SSL_CERT_FILE=$PUNCHLAB_APP_DIR/certs/ca.crt "$T/tailscaled" \
    --tun=userspace-networking --port=41641 --no-logs-no-support \
    --statedir="$S" --socket="$SOCK" >"$S/tailscaled.log" 2>&1 &
wait_until "$DEADLINE" ts status --json >/dev/null 2>&1 || fail "tailscaled did not start"

# 2. Join.
wait_until "$DEADLINE" test -s "$SHARED/authkey" || fail "no pre-auth key from headscale"
ts up --login-server="https://$PUNCHLAB_SERVICE_IP" --authkey="$(cat "$SHARED/authkey")" \
    --hostname="$ME" --accept-dns=false --timeout=$(((DEADLINE - $(now_ms)) / 1000))s >&2 \
    || fail "tailscale up failed"

# 3. Find the other side.
peer_ip() { ts status --json | jq -er --arg p "$PEER" '.Peer // {} | to_entries[].value | select(.HostName == $p) | .TailscaleIPs[0]'; }
wait_until "$DEADLINE" peer_ip >/dev/null 2>&1 || fail "$PEER never appeared in the netmap"
PEER_IP=$(peer_ip)
up_ms=$(($(now_ms) - START))
echo "tailscale adapter $PUNCHLAB_ROLE: up, peer $PEER at $PEER_IP" >&2

# 4. Ping until direct. Lines look like
#    pong from punchlab-b (100.64.0.2) via DERP(punchlab) in 4ms
#    pong from punchlab-b (100.64.0.2) via 198.51.100.12:41641 in 1ms
budget=$(((PING_DEADLINE - $(now_ms)) / 1000))
if [ "$budget" -gt 0 ]; then
    while read -r line; do
        echo "$line" >&2
        [[ $line == pong* ]] || continue
        via=$(sed -E 's/.* via (.*) in [0-9.]+m?s$/\1/' <<<"$line")
        if ! $connected; then connected=true; time_ms=$(($(now_ms) - START)); fi
        if [[ $via != DERP* ]]; then direct=true; time_ms=$(($(now_ms) - START)); break; fi
    done < <(timeout "$budget" "$T/tailscale" --socket="$SOCK" \
                 ping --until-direct --c=0 --timeout=1s "$PEER_IP" 2>&1 || true)
fi

# 5. Stay up until the other side has decided too, so it isn't cut off mid-ping.
touch "$SHARED/done-$PUNCHLAB_ROLE"
wait_until "$DEADLINE" test -e "$SHARED/done-$PUNCHLAB_PEER_ROLE" || true
report
$connected
