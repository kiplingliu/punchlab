#!/bin/sh
# Runs iroh-relay in PunchLab's WAN namespace (started by [[app.service]]).
set -eu
cat > "$PUNCHLAB_STATE_DIR/relay.toml" <<TOML
enable_relay = true
enable_quic_addr_discovery = true
enable_metrics = false
http_bind_addr = "$PUNCHLAB_SERVICE_IP:80"

[tls]
cert_mode = "Manual"
manual_cert_path = "$PUNCHLAB_APP_DIR/certs/relay.crt"
manual_key_path = "$PUNCHLAB_APP_DIR/certs/relay.key"
https_bind_addr = "$PUNCHLAB_SERVICE_IP:443"
quic_bind_addr = "$PUNCHLAB_SERVICE_IP:7842"
TOML
RUST_LOG=${RUST_LOG:-info} exec "$PUNCHLAB_APP_DIR/.tools/bin/iroh-relay" --config-path "$PUNCHLAB_STATE_DIR/relay.toml"
