# Certificate Curve Scanner

Scan HTTPS hosts for certificate public keys using **prime256v1** (also known as
secp256r1 or NIST P-256). The scanner checks the locally verified certificate chain,
including the root CA, and groups hosts by where the curve is used.

## Requirements

- Bash 3.2 or newer (including the Bash shipped with macOS)
- OpenSSL 1.1.1 or newer on your `PATH`; LibreSSL is not supported
- Standard Unix tools: `awk`, `cat`, `dirname`, `mkdir`, `mktemp`, `rm`, and `sleep`
- Network access to the target hosts and a local PEM CA trust bundle

**The shell scanner runs entirely in Bash with OpenSSL. Python is not required.**

## Quick start

From the project directory, run:

```bash
bash scan-certs.sh
```

This scans the hosts in the bundled `url-list.txt`. To use another list:

```bash
bash scan-certs.sh /path/to/hosts.txt
```

Without an argument, the scanner uses `url-list.txt` next to the script,
regardless of your current working directory. Custom relative paths are resolved
from your current working directory.

### Show the full certificate chain

Add `--fullchain` to include every certificate in the final report, ordered from
the server certificate through intermediate CAs to the root CA:

```bash
bash scan-certs.sh --fullchain
bash scan-certs.sh --fullchain /path/to/hosts.txt
bash scan-certs.sh hosts.txt --fullchain
```

Each certificate is listed with its role, subject, issuer, and whether its public
key uses prime256v1. This includes certificates that do not use P-256. The chain
is the locally verified chain, including the trusted root even when the server
does not send it. Without this option, the compact report is used.

Run `bash scan-certs.sh --help` to display the available arguments.

### Trust configuration and timeouts

The scanner uses `SSL_CERT_FILE` when set. Otherwise, it looks for `cert.pem` in
OpenSSL's configured directory, then common Linux/macOS CA bundle locations.
Choose a different PEM bundle explicitly with `--ca-file`:

```bash
bash scan-certs.sh --ca-file /path/to/ca-bundle.pem --timeout 15 hosts.txt
```

`--ca-file` takes precedence over `SSL_CERT_FILE`. Only certificates from the
selected bundle are used as trust anchors; a root sent by a server is not trusted
automatically. Trust directories and the macOS Keychain are not imported.
Install OpenSSL and a CA bundle if your system only provides LibreSSL.

The TLS connection timeout defaults to 10 seconds per host and accepts values
from 1 to 120 seconds. No GNU `timeout` command is needed. Chain reconstruction
is limited to 16 certificates and 100 candidate path steps per host; exceeding
these limits produces an error rather than an incomplete classification.

## Target list

Use a UTF-8 text file with one hostname or HTTPS URL per line:

```text
# Public HTTPS services
example.com
https://example.org
https://example.net:8443
```

Blank lines and lines beginning with `#` after optional whitespace are ignored.
Surrounding whitespace is stripped, and identical entries are scanned only once.
A UTF-8 byte order mark and Windows line endings are supported. HTTP URLs are
rejected. The default port is 443; an explicit port overrides it.
URLs containing credentials are rejected. IPv6 literals must be enclosed in
brackets, for example `https://[2001:db8::1]:443`.

The scanner performs a TLS handshake. It does not fetch pages, follow redirects,
or use the path or query in a URL.

## Results

Each target produces a status line. The final report groups successful scans into
three categories and lists the subjects and roles of matching certificates:

| Category | Meaning |
| --- | --- |
| `prime256v1 in root CA` | The root CA's public key uses P-256. This category takes priority over other matches. |
| `prime256v1 in certificate chain` | A server or intermediate CA certificate uses P-256, while the root CA does not. |
| `prime256v1 not in use` | No certificate public key in the verified chain uses P-256. |

Each successful scan also explicitly reports whether the **server certificate
itself** uses P-256, in both the status line and the final report:

```text
example.com: prime256v1 in root CA; Server certificate uses prime256v1: no
```

This status checks the server certificate's own public key independently of CA
matches. A root CA match can therefore appear with either `yes` or `no` for the
server certificate.

Connection, certificate verification, and certificate parsing failures appear
under `Unclassified / Errors`. They are never counted as absence of P-256.

The scanner validates the server hostname (or IP subject alternative name),
certificate validity periods, server authentication purpose, and chain using
OpenSSL. It reconstructs a complete verified path from the server certificate to
a self-issued CA in the selected trust bundle, including roots omitted by the
server. It does not fetch missing intermediates. Results describe one valid path
under that local trust configuration; another machine or a later scan may select
a different chain.

Only **certificate public keys** are checked. The result does not describe the
certificate signature algorithm or the curve negotiated for TLS key exchange.

## Disclaimer

This tool is provided "as is", without warranty of accuracy, completeness, or
fitness for a particular purpose. Use it at your own risk and independently
verify results before making security or operational decisions.

Results are a snapshot of the certificate chain selected for a single TLS
connection using the local trust configuration. They may vary over time, between
clients, or across server endpoints. The presence or absence of prime256v1 alone
does not establish that a service is secure, vulnerable, or compliant with any
security standard. This scanner is not a comprehensive TLS security assessment.

## Exit codes

| Code | Meaning |
| --- | --- |
| `0` | Every target was scanned and classified successfully. |
| `1` | At least one target failed, or a startup/input error occurred. |
| `2` | Invalid command-line arguments. |

## Development

Run the Bash integration tests from the project directory:

```bash
bash -n scan-certs.sh
bash -n test-scan-certs.sh
bash test-scan-certs.sh
```

Tests generate temporary certificates and start TLS servers on `127.0.0.1`. They
need local socket access, but no Internet connection or Python. Coverage includes
root CA priority, server and intermediate matches, roots omitted by the server,
full-chain output, hostname/IP verification, missing intermediates, untrusted
server-sent roots, input normalization, timeouts, and execution without Python.

The original Python implementation remains available as an optional alternative
with `python3 scan_certs.py [--fullchain] [hosts.txt]`. It requires Python 3.13 or
newer. Its separate test suite runs with `python3 -m unittest -v` and requires
OpenSSL 3 or newer (`req -noenc`). The Bash scanner does not call either file.

For contributions, update the tests when behavior changes and keep this README
aligned with the command-line output.

## Files

- `scan-certs.sh`: Standalone Bash/OpenSSL scanner
- `test-scan-certs.sh`: Bash integration tests with local TLS servers
- `scan_certs.py`: Optional Python scanner
- `url-list.txt`: Default target list
- `test_scan_certs.py`: Tests for the optional Python implementation
