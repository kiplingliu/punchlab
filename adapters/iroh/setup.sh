#!/bin/sh
# One-time setup for the iroh adapter:
#   1. builds the official iroh-relay server into .tools/
#   2. creates a private CA and a TLS certificate for the relay's IP
#   3. builds the test peer
set -eu
cd "$(dirname "$0")"
IROH_VERSION=1.5.0
RELAY_IP=198.51.100.4   # topology::SERVICE_IP

if [ ! -x .tools/bin/iroh-relay ]; then
    cargo install "iroh-relay@$IROH_VERSION" --features server --locked --root .tools
fi

# iroh learns its public address only via QUIC Address Discovery, which
# needs TLS, so the relay can't run in plain-HTTP --dev mode. We sign a cert
# for the relay's IP with our own CA, and the peers trust exactly that CA.
if [ ! -f certs/relay.crt ]; then
    mkdir -p certs
    openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out certs/ca.key
    openssl req -x509 -new -key certs/ca.key -days 3650 -subj "/CN=PunchLab test CA" \
        -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign" \
        -out certs/ca.crt
    openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out certs/relay.key
    openssl req -new -key certs/relay.key -subj "/CN=$RELAY_IP" -out certs/relay.csr
    printf "basicConstraints=CA:FALSE\nkeyUsage=digitalSignature\nextendedKeyUsage=serverAuth\nsubjectAltName=IP:%s\n" "$RELAY_IP" > certs/relay.ext
    openssl x509 -req -in certs/relay.csr -CA certs/ca.crt -CAkey certs/ca.key -CAcreateserial \
        -days 3650 -extfile certs/relay.ext -out certs/relay.crt
    rm certs/relay.csr certs/relay.ext
fi

cargo build --release
echo "iroh adapter ready. Run from the repo root:"
echo "  punchlab run -c examples/punchlab.toml --app-config adapters/iroh/app.toml"
