#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
umask 077
mkdir -p .secrets/local/tls .state/local-verifier
if [ ! -f .secrets/local/tls/cert.pem ]; then
 openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:secp384r1 -noenc -keyout .secrets/local/tls/ca-key.pem -out .secrets/local/tls/ca.pem -days 30 -subj '/CN=did.org.nz local development CA' -addext 'basicConstraints=critical,CA:TRUE' -addext 'keyUsage=critical,keyCertSign,cRLSign'
 openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:secp384r1 -noenc -keyout .secrets/local/tls/key.pem -out .secrets/local/tls/leaf.csr -subj '/CN=localhost'
 printf '%s\n' 'subjectAltName=DNS:localhost,DNS:host.docker.internal,IP:127.0.0.1' 'basicConstraints=critical,CA:FALSE' 'keyUsage=critical,digitalSignature' 'extendedKeyUsage=serverAuth' > .secrets/local/tls/leaf.ext
 openssl x509 -req -in .secrets/local/tls/leaf.csr -CA .secrets/local/tls/ca.pem -CAkey .secrets/local/tls/ca-key.pem -CAcreateserial -out .secrets/local/tls/cert.pem -days 14 -extfile .secrets/local/tls/leaf.ext
fi
node scripts/operator.mjs init
# Match the non-root container user, without changing any unrelated directory.
if [ "$(id -u)" = 0 ]; then chown -R 1000:1000 .state/local .state/local-verifier .secrets/local; else export CONTAINER_UID="$(id -u)" CONTAINER_GID="$(id -g)"; fi
docker compose up -d --build
printf '%s\n' 'Running at https://localhost:8780 / :8781 / :8782. Install the generated public CA into your browser trust store deliberately; never bypass warnings. Owner account bootstrap is manual; see README.md.'
