#!/bin/sh
# One-time setup for the Tailscale adapter:
#   1. downloads the official tailscale/tailscaled and headscale binaries
#      (pinned versions, checked against their published SHA-256 sums)
#   2. creates a private CA and a TLS certificate for the headscale IP
set -eu
cd "$(dirname "$0")"
TS_VERSION=1.104.7
HS_VERSION=0.29.7
SERVER_IP=198.51.100.4   # topology::SERVICE_IP

for tool in curl sha256sum openssl jq; do
    command -v "$tool" >/dev/null || { echo "setup: need $tool" >&2; exit 1; }
done
mkdir -p .tools/bin

if [ ! -x .tools/bin/tailscaled ]; then
    tgz=tailscale_${TS_VERSION}_amd64.tgz
    curl -fsSL -o ".tools/$tgz" "https://pkgs.tailscale.com/stable/$tgz"
    want=$(curl -fsSL "https://pkgs.tailscale.com/stable/$tgz.sha256")
    echo "$want  .tools/$tgz" | sha256sum -c -
    tar -xzf ".tools/$tgz" -C .tools
    cp ".tools/tailscale_${TS_VERSION}_amd64/tailscale" ".tools/tailscale_${TS_VERSION}_amd64/tailscaled" .tools/bin/
    rm -rf ".tools/$tgz" ".tools/tailscale_${TS_VERSION}_amd64"
fi

if [ ! -x .tools/bin/headscale ]; then
    bin=headscale_${HS_VERSION}_linux_amd64
    base=https://github.com/juanfont/headscale/releases/download/v$HS_VERSION
    curl -fsSL -o ".tools/$bin" "$base/$bin"
    curl -fsSL "$base/checksums.txt" | grep " $bin\$" | sed "s| $bin\$| .tools/$bin|" | sha256sum -c -
    mv ".tools/$bin" .tools/bin/headscale
    chmod +x .tools/bin/headscale
fi

# headscale serves both the control plane and the embedded DERP relay over
# HTTPS. tailscaled trusts our CA through SSL_CERT_FILE (see peer.sh).
if [ ! -f certs/server.crt ]; then
    mkdir -p certs
    openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out certs/ca.key
    openssl req -x509 -new -key certs/ca.key -days 3650 -subj "/CN=PunchLab test CA" \
        -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign" \
        -out certs/ca.crt
    openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out certs/server.key
    openssl req -new -key certs/server.key -subj "/CN=$SERVER_IP" -out certs/server.csr
    printf "basicConstraints=CA:FALSE\nkeyUsage=digitalSignature\nextendedKeyUsage=serverAuth\nsubjectAltName=IP:%s\n" "$SERVER_IP" > certs/server.ext
    openssl x509 -req -in certs/server.csr -CA certs/ca.crt -CAkey certs/ca.key -CAcreateserial \
        -days 3650 -extfile certs/server.ext -out certs/server.crt
    rm certs/server.csr certs/server.ext
fi

.tools/bin/tailscale version | head -1
.tools/bin/headscale version
echo "Tailscale adapter ready. Run from the repo root:"
echo "  punchlab run -c examples/punchlab.toml --app-config adapters/tailscale/app.toml --timeout 30"
