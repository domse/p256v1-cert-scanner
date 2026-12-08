#!/usr/bin/env bash
# Integration tests for the standalone Bash scanner. No Python or Internet needed.
set -euo pipefail
export LC_ALL=C
SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
SCANNER="$SCRIPT_DIR/scan-certs.sh"
TEST_DIR=$(mktemp -d "${TMPDIR:-/tmp}/cert-scanner-tests.XXXXXXXX")
SERVER_PID=""
TEST_COUNT=0
cleanup() {
    if [[ -n $SERVER_PID ]]; then
        kill "$SERVER_PID" 2>/dev/null || true
        wait "$SERVER_PID" 2>/dev/null || true
    fi
    rm -rf -- "$TEST_DIR"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

make_cert() {
    local name=$1 curve=$2 ca=$3 issuer=${4:-} hostname=${5:-localhost}
    local subject="/CN=$name"
    [[ $name != empty_subject ]] || subject=/
    openssl req -new -newkey ec -pkeyopt "ec_paramgen_curve:$curve" -nodes \
        -keyout "$TEST_DIR/$name.key" -out "$TEST_DIR/$name.csr" \
        -subj "$subject" >"$TEST_DIR/openssl.log" 2>&1
    if [[ $ca == yes ]]; then
        printf 'basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\n' > "$TEST_DIR/extensions"
    else
        printf 'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:%s,IP:127.0.0.1\n' \
            "$hostname" > "$TEST_DIR/extensions"
    fi
    printf 'subjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid:always\n' >> "$TEST_DIR/extensions"
    local signer=(-signkey "$TEST_DIR/$name.key")
    if [[ -n $issuer ]]; then signer=(-CA "$TEST_DIR/$issuer.pem" -CAkey "$TEST_DIR/$issuer.key" -CAcreateserial); fi
    openssl x509 -req -in "$TEST_DIR/$name.csr" "${signer[@]}" -days 1 \
        -extfile "$TEST_DIR/extensions" -out "$TEST_DIR/$name.pem" >"$TEST_DIR/openssl.log" 2>&1
}

start_server() {
    if [[ -n $SERVER_PID ]]; then
        kill "$SERVER_PID" 2>/dev/null || true
        wait "$SERVER_PID" 2>/dev/null || true
        SERVER_PID=""
    fi
    local name=$1 chain=${2:-} attempt
    local args=(-cert "$TEST_DIR/$name.pem" -key "$TEST_DIR/$name.key" -quiet)
    [[ -z $chain ]] || args+=(-cert_chain "$TEST_DIR/$chain.pem")
    for attempt in 1 2 3 4 5; do
        PORT=$((20000 + RANDOM))
        openssl s_server -accept "127.0.0.1:$PORT" "${args[@]}" \
            </dev/null >"$TEST_DIR/server.log" 2>&1 &
        SERVER_PID=$!
        sleep 0.2
        if kill -0 "$SERVER_PID" 2>/dev/null; then
            printf 'localhost:%s\n' "$PORT" > "$TEST_DIR/targets.txt"
            return 0
        fi
        wait "$SERVER_PID" 2>/dev/null || true
        SERVER_PID=""
    done
    cat "$TEST_DIR/server.log" >&2
    exit 1
}

run_scan() {
    STATUS=0
    OUTPUT=$(/bin/bash "$SCANNER" "$@" 2>&1) || STATUS=$?
}
assert_status() {
    if [[ $STATUS != "$1" ]]; then
        printf 'FAIL: expected exit %s, got %s\n%s\n' "$1" "$STATUS" "$OUTPUT" >&2
        exit 1
    fi
}
assert_contains() {
    if [[ $OUTPUT != *"$1"* ]]; then
        printf 'FAIL: missing %s\n%s\n' "$1" "$OUTPUT" >&2
        exit 1
    fi
}
assert_absent() {
    if [[ $OUTPUT == *"$1"* ]]; then
        printf 'FAIL: unexpected %s\n%s\n' "$1" "$OUTPUT" >&2
        exit 1
    fi
}
passed() { TEST_COUNT=$((TEST_COUNT+1)); printf 'ok %s - %s\n' "$TEST_COUNT" "$1"; }

make_cert root256 prime256v1 yes
make_cert root384 secp384r1 yes
make_cert intermediate prime256v1 yes root384
make_cert leaf256 prime256v1 no root384
make_cert leaf384 secp384r1 no root384
make_cert root_only secp384r1 no root256
make_cert both256 prime256v1 no root256
make_cert via_intermediate secp384r1 no intermediate
make_cert wrong_host secp384r1 no root384 elsewhere.invalid
make_cert empty_subject prime256v1 no root384

run_scan --help
assert_status 0; assert_contains --fullchain
passed 'help without scanning'

run_scan --unknown
assert_status 2; assert_contains 'Unknown option'
run_scan --timeout 0
assert_status 2
run_scan --ca-file
assert_status 2
passed 'invalid arguments'

run_scan "$TEST_DIR/missing.txt"
assert_status 1; assert_contains 'Cannot read URL list'
printf '# comments only\n\n' > "$TEST_DIR/empty.txt"
run_scan "$TEST_DIR/empty.txt"
assert_status 1; assert_contains 'contains no hosts'
passed 'missing and empty lists'

start_server root_only
run_scan --ca-file "$TEST_DIR/root256.pem" "$TEST_DIR/targets.txt"
assert_status 0
assert_contains 'prime256v1 in root CA (1)'
assert_contains 'Server certificate uses prime256v1: no'
assert_contains 'Root CA: CN=root256'
assert_absent 'Server certificate: CN=root_only'
passed 'trusted root omitted by server; signing curve does not count as server key'

start_server both256
run_scan "$TEST_DIR/targets.txt" --ca-file "$TEST_DIR/root256.pem"
assert_status 0
assert_contains 'prime256v1 in root CA (1)'
assert_contains 'Server certificate uses prime256v1: yes'
assert_contains 'Server certificate: CN=both256'
passed 'root priority with a P-256 server certificate'

start_server leaf256
run_scan --ca-file "$TEST_DIR/root384.pem" "$TEST_DIR/targets.txt"
assert_status 0
assert_contains 'prime256v1 in certificate chain (1)'
assert_contains 'Server certificate uses prime256v1: yes'
passed 'P-256 server certificate with a different root curve'

start_server via_intermediate intermediate
run_scan --fullchain --ca-file "$TEST_DIR/root384.pem" "$TEST_DIR/targets.txt"
assert_status 0
assert_contains 'prime256v1 in certificate chain (1)'
assert_contains 'Server certificate uses prime256v1: no'
assert_contains '1. Server certificate'
assert_contains '2. Intermediate CA'
assert_contains '3. Root CA'
assert_contains 'Issuer: CN=intermediate'
assert_contains 'Subject: CN=root384'
assert_contains 'Uses prime256v1: yes'
case "$OUTPUT" in
    *'Subject: CN=via_intermediate'*'Subject: CN=intermediate'*'Subject: CN=root384'*) ;;
    *) printf 'FAIL: chain is out of order\n%s\n' "$OUTPUT" >&2; exit 1 ;;
esac
passed 'full chain includes non-P-256 certificates in server-to-root order'

start_server leaf384
run_scan --ca-file "$TEST_DIR/root384.pem" "$TEST_DIR/targets.txt"
assert_status 0
assert_contains 'prime256v1 not in use (1)'
assert_absent 'Verified certificate chain'
passed 'no match and compact output'

# BOM, CRLF, duplicate entries, whitespace, and no trailing newline.
printf '\357\273\277 # comment\r\n localhost:%s \r\n\r\nlocalhost:%s' "$PORT" "$PORT" > "$TEST_DIR/targets.txt"
run_scan --ca-file "$TEST_DIR/root384.pem" "$TEST_DIR/targets.txt"
assert_status 0; assert_contains 'prime256v1 not in use (1)'
passed 'target list normalization and deduplication'

printf 'https://127.0.0.1:%s/path?ignored=true\n' "$PORT" > "$TEST_DIR/targets.txt"
run_scan --ca-file "$TEST_DIR/root384.pem" "$TEST_DIR/targets.txt"
assert_status 0
passed 'HTTPS URL, custom port, and IP subject alternative name'

start_server leaf384 root384
run_scan --ca-file "$TEST_DIR/root256.pem" "$TEST_DIR/targets.txt"
assert_status 1
assert_contains 'Unclassified / Errors (1)'
assert_contains 'prime256v1 not in use (0)'
passed 'a server-sent root does not become trusted'

start_server wrong_host
run_scan --ca-file "$TEST_DIR/root384.pem" "$TEST_DIR/targets.txt"
assert_status 1; assert_contains 'ERROR'
passed 'hostname verification'

start_server via_intermediate
run_scan --ca-file "$TEST_DIR/root384.pem" "$TEST_DIR/targets.txt"
assert_status 1; assert_contains 'Unclassified / Errors (1)'
passed 'missing intermediate is an error'

printf 'http://localhost\nlocalhost:0\nlocalhost:99999999999999999999999\n' > "$TEST_DIR/targets.txt"
run_scan --ca-file "$TEST_DIR/root384.pem" "$TEST_DIR/targets.txt"
assert_status 1; assert_contains 'Unclassified / Errors (3)'
passed 'invalid scheme and ports'

# The script can execute with a PATH that contains no Python interpreter.
mkdir "$TEST_DIR/no-python"
for tool in openssl awk mktemp cat sleep dirname mkdir rm; do
    ln -s "$(command -v "$tool")" "$TEST_DIR/no-python/$tool"
done
start_server leaf384
STATUS=0
OUTPUT=$(PATH="$TEST_DIR/no-python" /bin/bash "$SCANNER" --ca-file "$TEST_DIR/root384.pem" "$TEST_DIR/targets.txt" 2>&1) || STATUS=$?
assert_status 0; assert_contains 'prime256v1 not in use (1)'
passed 'standalone Bash execution without Python on PATH'

cp "$SCANNER" "$TEST_DIR/default-scan.sh"
cp "$TEST_DIR/targets.txt" "$TEST_DIR/url-list.txt"
STATUS=0
OUTPUT=$(cd /; SSL_CERT_FILE="$TEST_DIR/root384.pem" /bin/bash "$TEST_DIR/default-scan.sh" --fullchain 2>&1) || STATUS=$?
assert_status 0; assert_contains 'Verified certificate chain'
passed 'default list is resolved next to script; SSL_CERT_FILE selects trust bundle'

start_server empty_subject
run_scan --ca-file "$TEST_DIR/root384.pem" "$TEST_DIR/targets.txt"
assert_status 0; assert_contains 'Server certificate uses prime256v1: yes'
passed 'a SAN-only server certificate may have an empty subject'

# Simulate a connection that never completes. The watchdog must kill it promptly.
mkdir "$TEST_DIR/stalled-openssl"
{
    printf '#!/bin/bash\n'
    printf 'if [[ $1 == s_client ]]; then exec sleep 30; fi\n'
    printf 'exec %q "$@"\n' "$(command -v openssl)"
} > "$TEST_DIR/stalled-openssl/openssl"
chmod +x "$TEST_DIR/stalled-openssl/openssl"
STATUS=0
START_SECONDS=$SECONDS
OUTPUT=$(PATH="$TEST_DIR/stalled-openssl:$PATH" /bin/bash "$SCANNER" --timeout 1 \
    --ca-file "$TEST_DIR/root384.pem" "$TEST_DIR/targets.txt" 2>&1) || STATUS=$?
assert_status 1; assert_contains 'timeout: 1s'
if (( SECONDS - START_SECONDS > 5 )); then printf 'FAIL: timeout did not stop the connection\n' >&2; exit 1; fi
passed 'stalled connections are terminated within the configured timeout'

printf '\nAll %s Bash integration tests passed.\n' "$TEST_COUNT"
