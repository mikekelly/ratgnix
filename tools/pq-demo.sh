#!/usr/bin/env bash
# Post-quantum TLS, end to end: makes an ML-DSA-65 CA and a leaf for
# localhost with OpenSSL (3.5 or later), serves them from ratgnix on a free
# port of 127.0.0.1, over TCP and over QUIC, then asks curl and openssl
# s_client to connect with the hybrid key exchange X25519MLKEM768 and prints
# what they report. Over QUIC it is OpenSSL's own QUIC client, which shakes
# hands with ALPN h3 but does not speak HTTP/3.
#
#   tools/pq-demo.sh                 # uses bazel-bin/ratgnix, the checked build
#   RATGNIX=build/ratgnix-dev tools/pq-demo.sh
#   ALGORITHM=ML-DSA-87 GROUP=SecP384r1MLKEM1024 tools/pq-demo.sh
set -euo pipefail
algorithm=${ALGORITHM:-ML-DSA-65}
group=${GROUP:-X25519MLKEM768}

root=$(cd "$(dirname "$0")/.." && pwd)
ratgnix=${RATGNIX:-$root/bazel-bin/ratgnix}
openssl=${OPENSSL:-openssl}
curl=${CURL:-curl}
[ -x "$ratgnix" ] || { echo "no executable at $ratgnix: run bazel build //:ratgnix first" >&2; exit 1; }

dir=$(mktemp -d "${TMPDIR:-/tmp}/ratgnix-pq-demo.XXXXXX")
server=
cleanup() {
    [ -n "$server" ] && kill "$server" 2>/dev/null && wait "$server" 2>/dev/null
    rm -rf "$dir"
}
trap cleanup EXIT
cd "$dir"

echo "== $("$openssl" version), $("$curl" --version | head -n 1 | cut -d' ' -f1-2)"
echo "== certificates: an $algorithm CA, and a leaf it signs for localhost and 127.0.0.1"
"$openssl" req -x509 -newkey "$algorithm" -keyout ca.key -out ca.crt -nodes -days 2 -subj "/CN=ratgnix demo CA" \
    -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign" 2>/dev/null
"$openssl" req -new -newkey "$algorithm" -keyout leaf.key -out leaf.csr -nodes -subj "/CN=localhost" 2>/dev/null
printf '%s\n' "subjectAltName=DNS:localhost,IP:127.0.0.1" "basicConstraints=CA:FALSE" \
    "keyUsage=critical,digitalSignature" "extendedKeyUsage=serverAuth" > leaf.ext
"$openssl" x509 -req -in leaf.csr -CA ca.crt -CAkey ca.key -CAcreateserial -out leaf.crt -days 2 \
    -extfile leaf.ext 2>/dev/null
cat leaf.crt ca.crt > chain.pem
"$openssl" x509 -in leaf.crt -noout -subject -ext subjectAltName | sed 's/^/   /'
"$openssl" x509 -in leaf.crt -noout -text | grep -E "Public Key Algorithm|Signature Algorithm" | sed "s/^ */   /" | sort -u

port=$(python3 -c 'import socket; s = socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1])')
cat > pq.conf <<EOF
worker_processes 1;
events { worker_connections 64; }
http {
    server {
        listen 127.0.0.1:$port ssl;
        listen 127.0.0.1:$port quic;
        http2 on;
        server_name localhost;
        ssl_certificate chain.pem;
        ssl_certificate_key leaf.key;
        location = / { return 200 "hello over post-quantum TLS\n"; }
    }
}
EOF
echo "== ratgnix on 127.0.0.1:$port"
"$ratgnix" -c pq.conf > server.log 2>&1 &
server=$!
for _ in $(seq 100); do
    (exec 3<>"/dev/tcp/127.0.0.1/$port") 2>/dev/null && break
    sleep 0.05
done

echo "== curl --curves $group (HTTP/2 by ALPN, then HTTP/1.1)"
for version in --http2 --http1.1; do
    "$curl" -sS --cacert ca.crt --curves "$group" "$version" --resolve "localhost:$port:127.0.0.1" \
        -w '   status=%{http_code} http_version=%{http_version} ssl_verify_result=%{ssl_verify_result}\n' \
        -o body "https://localhost:$port/"
    sed 's/^/   body: /' body
done

echo "== openssl s_client -groups $group"
"$openssl" s_client -connect "127.0.0.1:$port" -servername localhost -verify_hostname localhost \
    -groups "$group" -CAfile ca.crt < /dev/null 2>&1 \
    | grep -E "^(Negotiated TLS1.3 group|Peer signature type|Verification|New, TLSv1.3)" | sed 's/^/   /'

echo "== openssl s_client -groups X25519 (a client without the hybrid)"
"$openssl" s_client -connect "127.0.0.1:$port" -servername localhost -verify_hostname localhost \
    -groups X25519 -CAfile ca.crt < /dev/null 2>&1 \
    | grep -E "^(Peer Temp Key|Peer signature type|Verification)" | sed 's/^/   /'

echo "== openssl s_client -quic -alpn h3 -groups $group"
# Over QUIC s_client does not print the group; its trace shows the
# ServerHello's key_share, the second one in the trace.
"$openssl" s_client -quic -alpn h3 -connect "127.0.0.1:$port" -servername localhost -verify_hostname localhost \
    -groups "$group" -CAfile ca.crt -trace < /dev/null > quic.txt 2>&1 || true
grep -E "^(Protocol|ALPN protocol|Peer signature type|Verification)" quic.txt | sed 's/^/   /'
grep -A1 "key_share(51)" quic.txt | grep NamedGroup | sed -n 2p | sed 's/^ */   ServerHello key_share /'
