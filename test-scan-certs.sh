#!/usr/bin/env bash
# Integration tests for the standalone Bash scanner. No Python or Internet needed.
set -euo pipefail
export LC_ALL=C
export OPENSSL_BIN=${OPENSSL_BIN:-openssl}
SERVER_HELP=$("$OPENSSL_BIN" s_server -help 2>&1 || true)
SERVER_VERSION=$("$OPENSSL_BIN" version)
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
    local subject=${8:-/CN=$name} san=${6:-DNS:$hostname,IP:127.0.0.1} purpose=${7:-serverAuth} days=${9:-1}
    local key_args=(-newkey ec -pkeyopt "ec_paramgen_curve:$curve" -pkeyopt ec_param_enc:named_curve)
    [[ $curve != rsa ]] || key_args=(-newkey rsa:2048)
    [[ $name != empty_subject ]] || subject=/
    "$OPENSSL_BIN" req -new "${key_args[@]}" -nodes -sha256 \
        -keyout "$TEST_DIR/$name.key" -out "$TEST_DIR/$name.csr" \
        -subj "$subject" >"$TEST_DIR/openssl.log" 2>&1 || { cat "$TEST_DIR/openssl.log" >&2; return 1; }
    if [[ $ca == yes ]]; then
        printf 'basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\n' > "$TEST_DIR/extensions"
    else
        printf 'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=%s\n' \
            "$purpose" > "$TEST_DIR/extensions"
        [[ $san == - ]] || printf 'subjectAltName=%s\n' "$san" >> "$TEST_DIR/extensions"
    fi
    if [[ $name == constrained ]]; then
        printf 'nameConstraints=critical,permitted;DNS:.example.invalid\n' >> "$TEST_DIR/extensions"
    fi
    printf 'subjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid:always\n' >> "$TEST_DIR/extensions"
    local signer=(-signkey "$TEST_DIR/$name.key")
    if [[ -n $issuer ]]; then signer=(-CA "$TEST_DIR/$issuer.pem" -CAkey "$TEST_DIR/$issuer.key" -CAcreateserial); fi
    if [[ $days == 0 ]]; then
        mkdir "$TEST_DIR/issued"
        : > "$TEST_DIR/expired-db"
        printf '01\n' > "$TEST_DIR/expired-serial"
        cat > "$TEST_DIR/expired-ca.cnf" <<EOF
[ca]
default_ca = issuer
[issuer]
database = $TEST_DIR/expired-db
new_certs_dir = $TEST_DIR/issued
certificate = $TEST_DIR/$issuer.pem
private_key = $TEST_DIR/$issuer.key
serial = $TEST_DIR/expired-serial
default_md = sha256
policy = subject_policy
[subject_policy]
commonName = supplied
EOF
        "$OPENSSL_BIN" ca -batch -notext -config "$TEST_DIR/expired-ca.cnf" \
            -in "$TEST_DIR/$name.csr" -out "$TEST_DIR/$name.pem" -extfile "$TEST_DIR/extensions" \
            -startdate 20000101000000Z -enddate 20000102000000Z >"$TEST_DIR/openssl.log" 2>&1 || {
                cat "$TEST_DIR/openssl.log" >&2; return 1;
            }
    else
        "$OPENSSL_BIN" x509 -req -in "$TEST_DIR/$name.csr" "${signer[@]}" -days "$days" -sha256 \
            -extfile "$TEST_DIR/extensions" -out "$TEST_DIR/$name.pem" >"$TEST_DIR/openssl.log" 2>&1 || {
                cat "$TEST_DIR/openssl.log" >&2; return 1;
            }
    fi
}

start_server() {
    if [[ -n $SERVER_PID ]]; then
        kill "$SERVER_PID" 2>/dev/null || true
        wait "$SERVER_PID" 2>/dev/null || true
        SERVER_PID=""
    fi
    local name=$1 chain=${2:-} attempt address
    local cert="$TEST_DIR/$name.pem"
    local args=(-key "$TEST_DIR/$name.key" -quiet -www)
    [[ $SERVER_VERSION != LibreSSL* ]] || args+=(-named_curve prime256v1)
    if [[ -n $chain ]]; then
        if [[ $SERVER_HELP == *-cert_chain* ]]; then args+=(-cert_chain "$TEST_DIR/$chain.pem")
        else args+=(-CAfile "$TEST_DIR/$chain.pem"); fi
    fi
    args+=(-cert "$cert")
    for attempt in 1 2 3 4 5; do
        PORT=$((20000 + RANDOM))
        address="127.0.0.1:$PORT"
        # LibreSSL 3.3.6 only accepts a port, and binds its test server on all interfaces.
        [[ $SERVER_VERSION != LibreSSL* ]] || address=$PORT
        "$OPENSSL_BIN" s_server -accept "$address" "${args[@]}" \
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
        [[ ! -f $TEST_DIR/server.log ]] || cat "$TEST_DIR/server.log" >&2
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
make_cert root_rsa rsa yes
make_cert leaf_rsa_root prime256v1 no root_rsa
make_cert expired secp384r1 no root384 localhost 'DNS:localhost' serverAuth /CN=expired 0
make_cert client_only secp384r1 no root384 localhost 'DNS:localhost' clientAuth
make_cert not_ca secp384r1 no root384
make_cert invalid_ca_leaf secp384r1 no not_ca
make_cert constrained secp384r1 yes root384
make_cert constrained_leaf secp384r1 no constrained
make_cert wildcard secp384r1 no root384 localhost 'DNS:*.example.com'
make_cert partial_wildcard secp384r1 no root384 localhost 'DNS:w*.example.com'
san="DNS:localhost"
for index in 1 2 3 4 5 6 7 8 9 10 11 12; do san="DNS:host-$index.example.com,$san"; done
make_cert many_sans secp384r1 no root384 localhost "$san"
make_cert ipv6 secp384r1 no root384 localhost 'IP:::1,IP:2001:db8::1,IP:::ffff:127.0.0.1'
make_cert dns_ip secp384r1 no root384 localhost 'DNS:127.0.0.1'
make_cert cn_only secp384r1 no root384 localhost - serverAuth /CN=localhost
make_cert cn_wrong_san secp384r1 no root384 elsewhere.invalid 'DNS:elsewhere.invalid' serverAuth /CN=localhost
# One DNS SAN containing display delimiters must never become two identities.
injected='evil.invalid, DNS:localhost'
injected_hex=""
for ((index=0; index<${#injected}; index++)); do
    printf -v byte '%02X' "'${injected:index:1}"
    injected_hex+=$byte
done
printf -v san 'DER:30%02X82%02X%s' "$((2+${#injected}))" "${#injected}" "$injected_hex"
make_cert injected_san secp384r1 no root384 localhost "$san"
make_cert nul_san secp384r1 no root384 localhost 'DER:301882166C6F63616C686F7374002E6578616D706C652E636F6D'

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
for tool in awk mktemp cat sleep dirname mkdir rm od tr; do
    ln -s "$(command -v "$tool")" "$TEST_DIR/no-python/$tool"
done
ln -s "$(command -v "$OPENSSL_BIN")" "$TEST_DIR/no-python/openssl"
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
    printf 'exec %q "$@"\n' "$(command -v "${OPENSSL_BIN:-openssl}")"
} > "$TEST_DIR/stalled-openssl/openssl"
chmod +x "$TEST_DIR/stalled-openssl/openssl"
STATUS=0
START_SECONDS=$SECONDS
OUTPUT=$(OPENSSL_BIN="$TEST_DIR/stalled-openssl/openssl" /bin/bash "$SCANNER" --timeout 1 \
    --ca-file "$TEST_DIR/root384.pem" "$TEST_DIR/targets.txt" 2>&1) || STATUS=$?
assert_status 1; assert_contains 'timeout: 1s'
if (( SECONDS - START_SECONDS > 5 )); then printf 'FAIL: timeout did not stop the connection\n' >&2; exit 1; fi
passed 'stalled connections are terminated within the configured timeout'

start_server leaf_rsa_root
run_scan --ca-file "$TEST_DIR/root_rsa.pem" "$TEST_DIR/targets.txt"
assert_status 0; assert_contains 'prime256v1 in certificate chain (1)'
passed 'P-256 server certificate signed by an RSA CA'

for name in expired client_only; do
    start_server "$name"
    run_scan --ca-file "$TEST_DIR/root384.pem" "$TEST_DIR/targets.txt"
    assert_status 1; assert_contains 'Unclassified / Errors (1)'
done
passed 'expired certificates and client-only EKUs are rejected'

start_server invalid_ca_leaf not_ca
run_scan --ca-file "$TEST_DIR/root384.pem" "$TEST_DIR/targets.txt"
assert_status 1; assert_contains 'Unclassified / Errors (1)'
passed 'issuer certificates without CA constraints are rejected'

start_server constrained_leaf constrained
run_scan --ca-file "$TEST_DIR/root384.pem" "$TEST_DIR/targets.txt"
assert_status 1; assert_contains 'Unclassified / Errors (1)'
passed 'CA name constraints are enforced'

start_server cn_wrong_san
run_scan --ca-file "$TEST_DIR/root384.pem" "$TEST_DIR/targets.txt"
assert_status 1
passed 'a matching common name cannot override a mismatched DNS SAN'

# Load only the SAN matcher helpers to test names without external DNS lookups.
awk '/^der_item\(\)/ { emit=1 } /^verify_libressl_path\(\)/ { emit=0 } emit { print }' "$SCANNER" > "$TEST_DIR/san-helpers.sh"
source "$TEST_DIR/san-helpers.sh"
assert_hostname() {
    local name=$1 host=$2 kind=$3 expected=$4 actual=1
    HOST=$host; VERIFY_OPTION=$kind
    verify_libressl_hostname "$TEST_DIR/$name.pem" && actual=0
    if [[ $actual != "$expected" ]]; then
        printf 'FAIL: SAN match %s %s: expected %s, got %s\n' "$name" "$host" "$expected" "$actual" >&2
        exit 1
    fi
}
assert_hostname wildcard WWW.Example.Com -verify_hostname 0
assert_hostname wildcard example.com -verify_hostname 1
assert_hostname wildcard a.b.example.com -verify_hostname 1
assert_hostname wildcard www.example.com.evil.invalid -verify_hostname 1
assert_hostname partial_wildcard www.example.com -verify_hostname 1
passed 'DNS wildcards match exactly one label, ignoring ASCII case'

assert_hostname many_sans localhost -verify_hostname 0
assert_hostname many_sans elsewhere.invalid -verify_hostname 1
passed 'multiple SANs and long-form DER lengths are parsed correctly'

assert_hostname ipv6 ::1 -verify_ip 0
assert_hostname ipv6 0:0:0:0:0:0:0:1 -verify_ip 0
assert_hostname ipv6 2001:0db8:0:0:0:0:0:1 -verify_ip 0
assert_hostname ipv6 ::ffff:127.0.0.1 -verify_ip 0
assert_hostname ipv6 ::ffff:7f00:1 -verify_ip 0
assert_hostname ipv6 2001:db8::2 -verify_ip 1
assert_hostname ipv6 2001:::1 -verify_ip 1
assert_hostname ipv6 1::2::3 -verify_ip 1
assert_hostname leaf384 127.0.0.1 -verify_ip 0
assert_hostname leaf384 127.0.0.2 -verify_ip 1
assert_hostname dns_ip 127.0.0.1 -verify_ip 1
passed 'IPv4 and IPv6 match binary IP SANs, never numeric DNS SANs'

assert_hostname injected_san localhost -verify_hostname 1
assert_hostname nul_san localhost -verify_hostname 1
assert_hostname cn_only localhost -verify_hostname 1
assert_hostname cn_wrong_san localhost -verify_hostname 1
passed 'SAN delimiters, embedded NULs, and common-name fallbacks do not bypass matching'

printf '\nAll %s Bash integration tests passed.\n' "$TEST_COUNT"
