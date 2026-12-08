#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
export LC_ALL=C

usage() {
    cat <<'EOF'
Usage: bash scan-certs.sh [OPTIONS] [URL-list-file]

Scan HTTPS certificate public keys for prime256v1 (P-256).

Options:
  --fullchain        Show every certificate in the verified chain.
  --ca-file FILE     Use this PEM CA bundle instead of the local default.
  --timeout SECONDS  TLS connection timeout (1-120; default: 10).
  -h, --help         Show this help.

The default target list is url-list.txt next to this script.
SSL_CERT_FILE selects the CA bundle; OPENSSL_BIN selects the TLS executable.
EOF
}

fail() { printf '%s\n' "$*" >&2; exit 1; }
argument_error() { printf '%s\n' "$*" >&2; usage >&2; exit 2; }

FULLCHAIN=0
CA_FILE=""
TIMEOUT=10
URL_LIST="$SCRIPT_DIR/url-list.txt"
POSITIONAL=0
while (( $# )); do
    case "$1" in
        --fullchain) FULLCHAIN=1 ;;
        --ca-file)
            (( $# >= 2 )) || argument_error "Missing value for --ca-file."
            CA_FILE=$2; shift ;;
        --timeout)
            (( $# >= 2 )) || argument_error "Missing value for --timeout."
            TIMEOUT=$2; shift ;;
        -h|--help) usage; exit 0 ;;
        --) shift; break ;;
        -*) argument_error "Unknown option: $1" ;;
        *)
            (( POSITIONAL == 0 )) || argument_error "Only one URL list file is allowed."
            URL_LIST=$1; POSITIONAL=1 ;;
    esac
    shift
done
if (( $# )); then
    (( $# == 1 && POSITIONAL == 0 )) || argument_error "Only one URL list file is allowed."
    URL_LIST=$1
fi
[[ $TIMEOUT =~ ^[0-9]{1,3}$ ]] || argument_error "Invalid timeout: $TIMEOUT"
TIMEOUT=$((10#$TIMEOUT))
(( TIMEOUT >= 1 && TIMEOUT <= 120 )) || argument_error "Timeout must be between 1 and 120 seconds."

OPENSSL_BIN=${OPENSSL_BIN:-openssl}
command -v "$OPENSSL_BIN" >/dev/null 2>&1 || fail "Required program not found: $OPENSSL_BIN"
for tool in awk mktemp cat sleep od tr; do
    command -v "$tool" >/dev/null 2>&1 || fail "Required program not found: $tool"
done
TLS_VERSION=$("$OPENSSL_BIN" version)
VERIFY_HELP=$("$OPENSSL_BIN" verify -help 2>&1 || true)
LIBRESSL=0
if [[ $TLS_VERSION == LibreSSL* ]]; then
    LIBRESSL=1
    [[ $VERIFY_HELP == *-legacy_verify* ]] || fail "LibreSSL 3.3.6 or newer is required."
elif [[ $VERIFY_HELP != *-show_chain* || $VERIFY_HELP != *-verify_hostname* ]]; then
    fail "OpenSSL 1.1.1 or newer, or LibreSSL 3.3.6, is required."
fi
[[ -f $URL_LIST && -r $URL_LIST ]] || fail "Cannot read URL list: $URL_LIST"

if [[ -z $CA_FILE ]]; then
    CA_FILE=${SSL_CERT_FILE:-}
    if [[ -z $CA_FILE ]]; then
        OPENSSL_DIR=$("$OPENSSL_BIN" version -d)
        OPENSSL_DIR=${OPENSSL_DIR#*\"}; OPENSSL_DIR=${OPENSSL_DIR%\"*}
        for bundle in "$OPENSSL_DIR/cert.pem" /etc/ssl/certs/ca-certificates.crt \
                      /etc/pki/tls/certs/ca-bundle.crt /etc/ssl/cert.pem; do
            if [[ -f $bundle && -r $bundle ]]; then CA_FILE=$bundle; break; fi
        done
    fi
fi
[[ -n $CA_FILE && -f $CA_FILE && -r $CA_FILE ]] ||
    fail "Cannot read a CA bundle. Set SSL_CERT_FILE or use --ca-file FILE."

WORK_DIR=$(mktemp -d "${TMPDIR:-/tmp}/cert-scanner.XXXXXXXX") || fail "Cannot create temporary directory."
trap 'rm -rf -- "$WORK_DIR"' EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
mkdir "$WORK_DIR/trust" "$WORK_DIR/reports" "$WORK_DIR/empty-ca"

# Keep TRUSTED CERTIFICATE blocks intact, including their trust/reject settings.
split_certificates() {
    awk -v dir="$2" '
        { sub(/\r$/, "") }
        /^-----BEGIN (TRUSTED )?CERTIFICATE-----$/ { file = dir "/cert-" ++count ".pem" }
        file != "" { print > file }
        /^-----END (TRUSTED )?CERTIFICATE-----$/ { close(file); file = "" }
        END { if (count == 0 || file != "") exit 1 }
    ' "$1"
}
split_certificates "$CA_FILE" "$WORK_DIR/trust" || fail "The CA bundle contains no complete PEM certificates."
index_certificates() {
    if (( LIBRESSL )); then "$OPENSSL_BIN" certhash "$1"
    else "$OPENSSL_BIN" rehash "$1"; fi
}
index_certificates "$WORK_DIR/trust" >"$WORK_DIR/rehash.log" 2>&1 || fail "Cannot index the CA bundle."

# A Bash watchdog works on macOS too, without GNU timeout or Python.
run_timed() (
    limit=$1; shift
    "$@" <&0 &
    command_pid=$!
    watcher_pid=""
    trap 'kill "$command_pid" ${watcher_pid:+"$watcher_pid"} 2>/dev/null || true' EXIT
    trap 'exit 130' INT
    trap 'exit 143' TERM
    (
        sleeper=""
        trap 'kill ${sleeper:+"$sleeper"} 2>/dev/null || true; exit 0' TERM INT
        sleep "$limit" & sleeper=$!
        wait "$sleeper" || exit 0
        kill -TERM "$command_pid" 2>/dev/null || exit 0
        sleep 1 & sleeper=$!
        wait "$sleeper" || exit 0
        kill -KILL "$command_pid" 2>/dev/null || true
    ) &
    watcher_pid=$!
    status=0
    wait "$command_pid" 2>/dev/null || status=$?
    kill "$watcher_pid" 2>/dev/null || true
    wait "$watcher_pid" 2>/dev/null || true
    trap - EXIT
    exit "$status"
)

parse_target() {
    local rest=$1 authority port
    if [[ $rest == *://* ]]; then
        case "${rest%%://*}" in
            [hH][tT][tT][pP][sS]) rest=${rest#*://} ;;
            *) SCAN_ERROR="Expected an HTTPS URL or hostname"; return 1 ;;
        esac
    fi
    authority=${rest%%[/?#]*}
    VERIFY_OPTION=-verify_hostname
    if [[ $authority =~ ^\[([a-fA-F0-9:.]+)\](:([0-9]+))?$ ]]; then
        HOST=${BASH_REMATCH[1]}; port=${BASH_REMATCH[3]:-443}
        CONNECT="[$HOST]"
        VERIFY_OPTION=-verify_ip
    elif [[ $authority =~ ^([a-zA-Z0-9][a-zA-Z0-9._-]*)(:([0-9]+))?$ ]]; then
        HOST=${BASH_REMATCH[1]}; port=${BASH_REMATCH[3]:-443}
        CONNECT=$HOST
        if [[ $HOST =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]]; then VERIFY_OPTION=-verify_ip; fi
    else
        SCAN_ERROR="Expected an HTTPS URL or hostname (credentials are not supported)"; return 1
    fi
    if [[ ${#port} -gt 5 ]] || (( 10#$port < 1 || 10#$port > 65535 )); then
        SCAN_ERROR="Port must be between 1 and 65535"; return 1
    fi
    CONNECT="$CONNECT:$((10#$port))"
}

certificate_info() {
    local text public_key line found_subject=0 found_issuer=0
    text=$("$OPENSSL_BIN" x509 -in "$1" -noout -subject -issuer -text -nameopt RFC2253 2>/dev/null) || return 1
    CERT_SUBJECT=""; CERT_ISSUER=""; CERT_P256=no; CERT_CA=no
    while IFS= read -r line; do
        case "$line" in
            subject=*) CERT_SUBJECT=${line#subject=}; CERT_SUBJECT=${CERT_SUBJECT# }; found_subject=1 ;;
            issuer=*) CERT_ISSUER=${line#issuer=}; CERT_ISSUER=${CERT_ISSUER# }; found_issuer=1 ;;
        esac
    done <<< "$text"
    (( found_subject && found_issuer )) || return 1
    if awk '/X509v3 Basic Constraints:/ { getline; if ($0 ~ /CA:TRUE/) found=1 }
            END { exit !found }' <<< "$text"; then CERT_CA=yes; fi
    # Inspect the public key separately so signature algorithms cannot count as hits.
    public_key=$("$OPENSSL_BIN" x509 -in "$1" -noout -pubkey 2>/dev/null |
                 "$OPENSSL_BIN" pkey -pubin -text -noout 2>/dev/null) || return 1
    if awk '/^[[:space:]]*ASN1 OID: (prime256v1|secp256r1|1\.2\.840\.10045\.3\.1\.7)$/ { found=1 }
            /^[[:space:]]*NIST CURVE: P-256$/ { found=1 }
            END { exit !found }' <<< "$public_key"; then CERT_P256=yes; fi
}

fingerprint() { "$OPENSSL_BIN" x509 -in "$1" -noout -fingerprint -sha256 2>/dev/null; }

# LibreSSL 3.3.6 has no CLI hostname check. Read SANs from DER directly, so names
# containing display delimiters or newlines cannot spoof another identity.
der_item() {
    local length_bytes length_hex
    (( DER_POS + 4 <= ${#DER_HEX} )) || return 1
    DER_TAG=${DER_HEX:DER_POS:2}
    DER_LENGTH=$((16#${DER_HEX:DER_POS+2:2}))
    DER_POS=$((DER_POS+4))
    if (( DER_LENGTH >= 128 )); then
        length_bytes=$((DER_LENGTH-128))
        (( length_bytes >= 1 && length_bytes <= 3 && DER_POS + length_bytes*2 <= ${#DER_HEX} )) || return 1
        length_hex=${DER_HEX:DER_POS:length_bytes*2}
        DER_LENGTH=$((16#$length_hex))
        DER_POS=$((DER_POS+length_bytes*2))
    fi
    DER_START=$DER_POS
    DER_POS=$((DER_POS+DER_LENGTH*2))
    (( DER_POS <= ${#DER_HEX} ))
}

ipv4_hex() {
    local rest=$1 part index value result=""
    for index in 1 2 3 4; do
        part=${rest%%.*}
        [[ $part =~ ^[0-9]{1,3}$ ]] || return 1
        value=$((10#$part))
        (( value <= 255 )) || return 1
        printf -v part '%02X' "$value"
        result+=$part
        if (( index < 4 )); then [[ $rest == *.* ]] || return 1; rest=${rest#*.}
        else [[ $rest != *.* ]] || return 1; fi
    done
    IP_HEX=$result
}

ipv6_section() {
    local rest=$1 part formatted
    SECTION_HEX=""; SECTION_COUNT=0
    while [[ -n $rest ]]; do
        part=${rest%%:*}
        [[ $part =~ ^[a-fA-F0-9]{1,4}$ ]] || return 1
        printf -v formatted '%04X' "$((16#$part))"
        SECTION_HEX+=$formatted; SECTION_COUNT=$((SECTION_COUNT+1))
        if [[ $rest == *:* ]]; then rest=${rest#*:}; [[ -n $rest ]] || return 1
        else break; fi
    done
}

ip_hex() {
    local address=$1 left right left_hex left_count zeros
    if [[ $address != *:* ]]; then ipv4_hex "$address"; return; fi
    if [[ $address == *.* ]]; then
        ipv4_hex "${address##*:}" || return 1
        address="${address%:*}:${IP_HEX:0:4}:${IP_HEX:4:4}"
    fi
    if [[ $address == *::* ]]; then
        left=${address%%::*}; right=${address#*::}
        [[ $right != *::* ]] || return 1
        ipv6_section "$left" || return 1
        left_hex=$SECTION_HEX; left_count=$SECTION_COUNT
        ipv6_section "$right" || return 1
        zeros=$((8-left_count-SECTION_COUNT))
        (( zeros >= 1 )) || return 1
        IP_HEX=$left_hex
        while (( zeros > 0 )); do IP_HEX+=0000; zeros=$((zeros-1)); done
        IP_HEX+=$SECTION_HEX
    else
        ipv6_section "$address" || return 1
        (( SECTION_COUNT == 8 )) || return 1
        IP_HEX=$SECTION_HEX
    fi
}

certificate_san() {
    local tbs_end field_end extensions_end extension_end oid count=0
    DER_HEX=$("$OPENSSL_BIN" x509 -in "$1" -outform DER 2>/dev/null |
              od -An -v -tx1 | tr -d '[:space:]' | tr 'a-f' 'A-F') || return 1
    [[ $DER_HEX =~ ^[A-F0-9]+$ ]] || return 1
    (( ${#DER_HEX} <= 2097152 )) || return 1
    DER_POS=0
    der_item && [[ $DER_TAG == 30 ]] && (( DER_POS == ${#DER_HEX} )) || return 1
    DER_POS=$DER_START
    der_item && [[ $DER_TAG == 30 ]] || return 1
    tbs_end=$DER_POS; DER_POS=$DER_START
    # Extensions are the optional [3] field directly inside TBSCertificate.
    while (( DER_POS < tbs_end )); do
        der_item && (( DER_POS <= tbs_end )) || return 1
        field_end=$DER_POS
        if [[ $DER_TAG == A3 ]]; then
            DER_POS=$DER_START
            der_item && [[ $DER_TAG == 30 ]] && (( DER_POS == field_end )) || return 1
            extensions_end=$DER_POS; DER_POS=$DER_START
            while (( DER_POS < extensions_end )); do
                der_item && [[ $DER_TAG == 30 ]] && (( DER_POS <= extensions_end )) || return 1
                extension_end=$DER_POS; DER_POS=$DER_START
                der_item && [[ $DER_TAG == 06 ]] && (( DER_POS < extension_end )) || return 1
                oid=${DER_HEX:DER_START:DER_LENGTH*2}
                der_item || return 1
                if [[ $DER_TAG == 01 ]]; then der_item || return 1; fi
                [[ $DER_TAG == 04 ]] && (( DER_POS == extension_end )) || return 1
                if [[ $oid == 551D11 ]]; then
                    count=$((count+1)); SAN_HEX=${DER_HEX:DER_START:DER_LENGTH*2}
                fi
                DER_POS=$extension_end
            done
        fi
        DER_POS=$field_end
    done
    (( count == 1 ))
}

valid_dns_name() {
    local rest=$1 label
    [[ -n $rest && ${#rest} -le 253 ]] || return 1
    while :; do
        label=${rest%%.*}
        [[ ${#label} -le 63 && $label =~ ^[a-z0-9]([a-z0-9-]*[a-z0-9])?$ ]] || return 1
        [[ $rest == *.* ]] || break
        rest=${rest#*.}
    done
}

verify_libressl_hostname() {
    local san value dns byte char index host suffix prefix matched=0
    certificate_san "$1" || return 1
    san=$SAN_HEX
    [[ $san =~ ^[A-Fa-f0-9]+$ ]] || return 1
    (( ${#san} <= 131072 && ${#san} % 2 == 0 )) || return 1
    DER_HEX=$san; DER_POS=0
    der_item || return 1
    [[ $DER_TAG == 30 ]] && (( DER_POS == ${#DER_HEX} )) || return 1
    DER_POS=$DER_START
    host=$(awk '{print tolower($0)}' <<< "$HOST")
    if [[ $VERIFY_OPTION == -verify_ip ]]; then ip_hex "$HOST" || return 1
    else valid_dns_name "$host" || return 1; fi
    while (( DER_POS < ${#DER_HEX} )); do
        der_item || return 1
        value=${DER_HEX:DER_START:DER_LENGTH*2}
        if [[ $DER_TAG == 87 && $VERIFY_OPTION == -verify_ip ]]; then
            [[ $value != "$IP_HEX" ]] || matched=1
        elif [[ $DER_TAG == 82 && $VERIFY_OPTION == -verify_hostname ]]; then
            dns=""
            for ((index=0; index<${#value}; index+=2)); do
                byte=$((16#${value:index:2}))
                # Only ASCII DNS characters are usable; never decode NULs or escapes.
                if ! (( byte == 42 || byte == 45 || byte == 46 ||
                        (byte >= 48 && byte <= 57) || (byte >= 65 && byte <= 90) ||
                        (byte >= 97 && byte <= 122) )); then dns=""; break; fi
                printf -v char '%b' "\x${value:index:2}"
                dns+=$char
            done
            dns=$(awk '{print tolower($0)}' <<< "$dns")
            [[ -n $dns && $dns != *..* ]] || continue
            if [[ $dns == \*.* && ${dns#\*.} != *\** ]]; then
                suffix=${dns#\*.}
                valid_dns_name "$suffix" || continue
                if [[ $host == *."$suffix" ]]; then
                    prefix=${host%."$suffix"}
                    [[ -z $prefix || $prefix == *.* ]] || matched=1
                fi
            elif valid_dns_name "$dns" && [[ $host == "$dns" ]]; then matched=1; fi
        fi
    done
    (( matched ))
}

verify_libressl_path() {
    local path=("$@") root index item purpose
    local untrusted="$SCAN_DIR/libressl-untrusted.pem"
    root=${path[${#path[@]}-1]}
    # Explicit CAfile and an empty CApath prevent fallback to system trust roots.
    local args=(-legacy_verify -CAfile "$root" -CApath "$WORK_DIR/empty-ca")
    # Validate each suffix. Removing its immediate issuer must make it invalid:
    # this proves every reported intermediate is required, without -show_chain.
    for ((index=${#path[@]}-2; index>=0; index--)); do
        purpose=any; (( index != 0 )) || purpose=sslserver
        : > "$untrusted"
        for ((item=index+1; item<${#path[@]}-1; item++)); do cat "${path[item]}" >> "$untrusted"; done
        local verify_args=("${args[@]}" -purpose "$purpose")
        [[ ! -s $untrusted ]] || verify_args+=(-untrusted "$untrusted")
        "$OPENSSL_BIN" verify "${verify_args[@]}" "${path[index]}" >/dev/null 2>&1 || return 1
        if (( index+1 < ${#path[@]}-1 )); then
            : > "$untrusted"
            for ((item=index+2; item<${#path[@]}-1; item++)); do cat "${path[item]}" >> "$untrusted"; done
            verify_args=("${args[@]}" -purpose "$purpose")
            [[ ! -s $untrusted ]] || verify_args+=(-untrusted "$untrusted")
            if "$OPENSSL_BIN" verify "${verify_args[@]}" "${path[index]}" >/dev/null 2>&1; then return 1; fi
        fi
    done
    if (( ${#path[@]} == 1 )); then
        "$OPENSSL_BIN" verify "${args[@]}" -purpose sslserver "${path[0]}" >/dev/null 2>&1 || return 1
    fi
    return 0
}

# Find a path through the peer certificates to a root from the local bundle.
# Validate the complete path, purpose, validity periods, and CA constraints.
# Never trust a server-sent root. LibreSSL checks the hostname separately above.
find_chain() {
    local current=$1; shift
    local path=("$@" "$current")
    local issuer_hash subject_hash current_id candidate candidate_id seen item root
    local intermediates output expected_subject actual_subject depth=0
    (( ${#path[@]} <= 16 && CHAIN_ATTEMPTS < 100 )) || return 1
    CHAIN_ATTEMPTS=$((CHAIN_ATTEMPTS + 1))
    issuer_hash=$("$OPENSSL_BIN" x509 -in "$current" -noout -issuer_hash 2>/dev/null) || return 1
    subject_hash=$("$OPENSSL_BIN" x509 -in "$current" -noout -subject_hash 2>/dev/null) || return 1
    current_id=$(fingerprint "$current") || return 1
    if [[ $issuer_hash == "$subject_hash" ]]; then
        certificate_info "$current" || return 1
        if [[ $CERT_CA == yes && $CERT_SUBJECT == "$CERT_ISSUER" ]]; then
            for root in "$WORK_DIR/trust/$issuer_hash".*; do
                [[ -f $root ]] || continue
                [[ $(fingerprint "$root") == "$current_id" ]] || continue
                # Use the trust-store copy so auxiliary trust/reject settings survive.
                path[${#path[@]}-1]=$root
                if (( LIBRESSL )); then
                    if verify_libressl_path "${path[@]}"; then VERIFIED_CHAIN=("${path[@]}"); return 0; fi
                    continue
                fi
                intermediates="$SCAN_DIR/untrusted.pem"
                : > "$intermediates"
                for ((item=1; item<${#path[@]}-1; item++)); do cat "${path[item]}" >> "$intermediates"; done
                local verify_args=(-trusted "$root" -purpose sslserver -show_chain -nameopt RFC2253
                                   "$VERIFY_OPTION" "$HOST")
                [[ ! -s $intermediates ]] || verify_args+=(-untrusted "$intermediates")
                if output=$("$OPENSSL_BIN" verify "${verify_args[@]}" "${path[0]}" 2>/dev/null); then
                    # Check that OpenSSL used all certificates in this exact order.
                    while IFS= read -r actual_subject; do
                        [[ $actual_subject == depth=* ]] || continue
                        (( depth < ${#path[@]} )) || return 1
                        actual_subject=${actual_subject#*: }
                        actual_subject=${actual_subject% (untrusted)}
                        expected_subject=$("$OPENSSL_BIN" x509 -in "${path[depth]}" -noout -subject -nameopt RFC2253)
                        [[ $actual_subject == "${expected_subject#subject=}" ]] || return 1
                        depth=$((depth + 1))
                    done <<< "$output"
                    if (( depth == ${#path[@]} )); then VERIFIED_CHAIN=("${path[@]}"); return 0; fi
                fi
            done
        fi
    fi
    for candidate in "$WORK_DIR/trust/$issuer_hash".* "$SCAN_DIR/peer/$issuer_hash".*; do
        [[ -f $candidate ]] || continue
        candidate_id=$(fingerprint "$candidate") || continue
        seen=0
        for item in "${path[@]}"; do
            if [[ $(fingerprint "$item") == "$candidate_id" ]]; then seen=1; break; fi
        done
        (( seen == 0 )) || continue
        if (( LIBRESSL )) || "$OPENSSL_BIN" verify -no_check_time -partial_chain -trusted "$candidate" "$current" >/dev/null 2>&1; then
            if find_chain "$candidate" "${path[@]}"; then return 0; fi
        fi
    done
    return 1
}

certificate_role() {
    if (( $2 == 1 )); then ROLE="Server certificate / Root CA"
    elif (( $1 == 0 )); then ROLE="Server certificate"
    elif (( $1 == $2 - 1 )); then ROLE="Root CA"
    else ROLE="Intermediate CA"; fi
}

scan() {
    local target=$1 index role total root_p256=no chain_p256=no
    parse_target "$target" || return 1
    mkdir "$SCAN_DIR/peer"
    local tls_args=(-connect "$CONNECT" -showcerts -verify_return_error -verify 16 -CAfile "$CA_FILE"
                    -CApath "$WORK_DIR/empty-ca")
    if (( ! LIBRESSL )); then tls_args+=(-purpose sslserver "$VERIFY_OPTION" "$HOST"); fi
    [[ $VERIFY_OPTION != -verify_hostname ]] || tls_args+=(-servername "$HOST")
    # A closed pipe avoids LibreSSL's macOS poll error on /dev/null stdin.
    if ! printf '' | run_timed "$TIMEOUT" "$OPENSSL_BIN" s_client "${tls_args[@]}" >"$SCAN_DIR/tls.txt" 2>"$SCAN_DIR/tls-error.txt"; then
        SCAN_ERROR="TLS connection or certificate verification failed (timeout: ${TIMEOUT}s)"
        local detail
        detail=$(awk '/verify error:|Verification error:|error:/ { print; exit }' "$SCAN_DIR/tls-error.txt")
        [[ -z $detail ]] || SCAN_ERROR="$SCAN_ERROR: $detail"
        return 1
    fi
    split_certificates "$SCAN_DIR/tls.txt" "$SCAN_DIR/peer" || {
        SCAN_ERROR="No complete certificate chain received"; return 1;
    }
    if (( LIBRESSL )) && ! verify_libressl_hostname "$SCAN_DIR/peer/cert-1.pem"; then
        SCAN_ERROR="Hostname/IP verification failed: no matching subject alternative name"; return 1
    fi
    index_certificates "$SCAN_DIR/peer" >"$SCAN_DIR/rehash.log" 2>&1 || {
        SCAN_ERROR="Cannot index the server certificate chain"; return 1;
    }
    CHAIN_ATTEMPTS=0
    VERIFIED_CHAIN=()
    find_chain "$SCAN_DIR/peer/cert-1.pem" || {
        SCAN_ERROR="Cannot reconstruct a complete verified chain to a trusted root CA"; return 1;
    }
    total=${#VERIFIED_CHAIN[@]}
    SUBJECTS=(); ISSUERS=(); P256=()
    for ((index=0; index<total; index++)); do
        certificate_info "${VERIFIED_CHAIN[index]}" || {
            SCAN_ERROR="Incomplete certificate information"; return 1;
        }
        SUBJECTS[index]=$CERT_SUBJECT; ISSUERS[index]=$CERT_ISSUER; P256[index]=$CERT_P256
        if [[ $CERT_P256 == yes ]]; then
            if (( index == total - 1 )); then root_p256=yes; else chain_p256=yes; fi
        fi
    done
    CATEGORY_INDEX=2
    if [[ $root_p256 == yes ]]; then CATEGORY_INDEX=0
    elif [[ $chain_p256 == yes ]]; then CATEGORY_INDEX=1; fi
    SERVER_STATUS=${P256[0]}
    {
        printf '  %s\n    Server certificate uses prime256v1: %s\n' "$target" "$SERVER_STATUS"
        if (( FULLCHAIN )); then
            printf '    Verified certificate chain (server to root CA):\n'
        fi
        for ((index=0; index<total; index++)); do
            certificate_role "$index" "$total"; role=$ROLE
            if (( FULLCHAIN )); then
                printf '      %s. %s\n         Subject: %s\n         Issuer: %s\n         Uses prime256v1: %s\n' \
                    "$((index+1))" "$role" "${SUBJECTS[index]}" "${ISSUERS[index]}" "${P256[index]}"
            elif [[ ${P256[index]} == yes ]]; then
                printf '    %s: %s\n' "$role" "${SUBJECTS[index]}"
            fi
        done
    } >> "$WORK_DIR/reports/$CATEGORY_INDEX"
}

# awk handles BOM, CRLF, whitespace, comments, duplicates, and a missing final LF.
awk 'NR == 1 { sub(/^\357\273\277/, "") }
     { sub(/^[[:space:]]+/, ""); sub(/[[:space:]]+$/, "") }
     NF && $0 !~ /^#/ && !seen[$0]++ { print }' "$URL_LIST" > "$WORK_DIR/targets"
[[ -s $WORK_DIR/targets ]] || fail "The URL list contains no hosts."

CATEGORIES=("prime256v1 in root CA" "prime256v1 in certificate chain" "prime256v1 not in use")
COUNTS=(0 0 0)
ERROR_COUNT=0
TARGET_INDEX=0
printf 'Scan scope: certificate public keys in the locally verified chain, including the root CA.\n'
printf 'If multiple certificates match, the root CA takes priority.\n\n'
while IFS= read -r target; do
    TARGET_INDEX=$((TARGET_INDEX+1))
    SCAN_DIR="$WORK_DIR/scan-$TARGET_INDEX"
    mkdir "$SCAN_DIR"
    if scan "$target"; then
        COUNTS[CATEGORY_INDEX]=$((COUNTS[CATEGORY_INDEX]+1))
        printf '%s: %s; Server certificate uses prime256v1: %s\n' \
            "$target" "${CATEGORIES[CATEGORY_INDEX]}" "$SERVER_STATUS"
    else
        ERROR_COUNT=$((ERROR_COUNT+1))
        printf '%s: ERROR – %s\n' "$target" "$SCAN_ERROR"
        printf '  %s: %s\n' "$target" "$SCAN_ERROR" >> "$WORK_DIR/errors"
    fi
done < "$WORK_DIR/targets"
printf '\n=== Results by category ===\n'
for index in 0 1 2; do
    printf '\n%s (%s)\n' "${CATEGORIES[index]}" "${COUNTS[index]}"
    if (( COUNTS[index] )); then cat "$WORK_DIR/reports/$index"; else printf '  –\n'; fi
done
if (( ERROR_COUNT )); then
    printf '\nUnclassified / Errors (%s)\n' "$ERROR_COUNT"
    cat "$WORK_DIR/errors"
    exit 1
fi
