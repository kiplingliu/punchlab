#!/bin/sh
# Runs headscale (control server + embedded DERP relay + STUN) in PunchLab's
# WAN namespace, started fresh for every trial by [[app.service]].
#
# PUNCHLAB_TS_STUN=single (default): one DERP region, whose STUN server is
#   the only address-discovery vantage point. Same setup as the iroh adapter.
# PUNCHLAB_TS_STUN=multi: adds two more DERP regions whose STUN servers are
#   PunchLab's (198.51.100.2 and .3), so Tailscale's netcheck can see its
#   mapping vary by destination (a "hard NAT") and magicsock's hard-NAT
#   heuristics run. Production Tailscale gets this from its many regions.
#
# Once headscale is up, a reusable pre-auth key is written to
# $PUNCHLAB_SHARED_DIR/authkey for the peers.
set -eu
S=$PUNCHLAB_STATE_DIR
IP=$PUNCHLAB_SERVICE_IP
HS=$PUNCHLAB_APP_DIR/.tools/bin/headscale
# Unix sockets need a path under 108 bytes; /run is PunchLab's private tmpfs.
SOCK_DIR=$(mktemp -d /run/hs.XXXXXX 2>/dev/null || mktemp -d /tmp/hs.XXXXXX)

derp_paths="[]"
if [ "${PUNCHLAB_TS_STUN:-single}" = multi ]; then
    # Not STUN-only nodes: Tailscale may pick any measured region as its
    # home relay, and a STUN-only home has no relay. Instead every region is
    # a full DERP region served by headscale's embedded relay at $IP, and
    # `stuntestip` points its STUN probes at a different PunchLab server.
    cat > "$S/derp-stun.yaml" <<YAML
regions:
  901:
    regionid: 901
    regioncode: punchlab2
    regionname: PunchLab DERP 2
    nodes:
      - name: 901a
        regionid: 901
        hostname: $IP
        ipv4: $IP
        derpport: 443
        stuntestip: 198.51.100.2
        stunport: 3478
  902:
    regionid: 902
    regioncode: punchlab3
    regionname: PunchLab DERP 3
    nodes:
      - name: 902a
        regionid: 902
        hostname: $IP
        ipv4: $IP
        derpport: 443
        stuntestip: 198.51.100.3
        stunport: 3478
YAML
    derp_paths="[\"$S/derp-stun.yaml\"]"
fi

cat > "$S/config.yaml" <<YAML
server_url: https://$IP:443
listen_addr: $IP:443
metrics_listen_addr: 127.0.0.1:9090
grpc_listen_addr: 127.0.0.1:50443
grpc_allow_insecure: false
tls_cert_path: $PUNCHLAB_APP_DIR/certs/server.crt
tls_key_path: $PUNCHLAB_APP_DIR/certs/server.key
noise:
  private_key_path: $S/noise_private.key
prefixes:
  v4: 100.64.0.0/10
  v6: fd7a:115c:a1e0::/48
  allocation: sequential
derp:
  server:
    enabled: true
    region_id: 900
    region_code: punchlab
    region_name: PunchLab DERP
    verify_clients: true
    stun_listen_addr: $IP:3478
    private_key_path: $S/derp_server_private.key
    automatically_add_embedded_derp_region: true
    ipv4: $IP
  urls: []                 # never fetch Tailscale's public DERP map
  paths: $derp_paths
  auto_update_enabled: false
  update_frequency: 24h
disable_check_updates: true
database:
  type: sqlite
  sqlite:
    path: $S/db.sqlite
    write_ahead_log: true
log:
  level: info
  format: text
dns:
  magic_dns: false
  override_local_dns: false
  base_domain: punchlab.test
  nameservers:
    global: []
unix_socket: $SOCK_DIR/headscale.sock
unix_socket_permission: "0770"
logtail:
  enabled: false
YAML

"$HS" -c "$S/config.yaml" serve &
pid=$!
trap 'kill $pid 2>/dev/null' EXIT INT TERM

# Wait for the CLI socket, then mint a key for both peers.
i=0
until "$HS" -c "$S/config.yaml" users list >/dev/null 2>&1; do
    i=$((i + 1))
    [ $i -lt 100 ] || { echo "headscale never came up" >&2; exit 1; }
    sleep 0.1
done
uid=$("$HS" -c "$S/config.yaml" users create punchlab -o json | jq -r .id)
"$HS" -c "$S/config.yaml" preauthkeys create --user "$uid" --reusable --expiration 1h -o json \
    | jq -r .key > "$PUNCHLAB_SHARED_DIR/authkey.tmp"
mv "$PUNCHLAB_SHARED_DIR/authkey.tmp" "$PUNCHLAB_SHARED_DIR/authkey"   # atomic: peers never see half a key
echo "headscale ready; pre-auth key written" >&2
wait $pid
