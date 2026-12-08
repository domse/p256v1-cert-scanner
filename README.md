# Certificate Curve Scanner

Scan HTTPS hosts for certificate public keys using **prime256v1** (also known as
secp256r1 or NIST P-256). The scanner checks the locally verified certificate chain,
including the root CA, and groups hosts by where the curve is used.

## Requirements

- Python 3.13 or newer, with `ssl.SSLSocket.get_verified_chain()` support
- The `openssl` command on your `PATH`
- Bash when using the shell launcher
- Network access to the target hosts and a configured local CA trust store

No third-party Python packages are needed. The test suite uses OpenSSL 3's
`req -noenc` option.

## Quick start

From the project directory, run:

```bash
bash scan-certs.sh
```

This scans the hosts in the bundled `url-list.txt`. To use another list:

```bash
bash scan-certs.sh /path/to/hosts.txt
```

You can also run the Python entry point directly:

```bash
python3 scan_certs.py hosts.txt
```

Without an argument, both entry points use `url-list.txt` next to the scripts,
regardless of your current working directory. Custom relative paths are resolved
from your current working directory.

### Show the full certificate chain

Add `--fullchain` to include every certificate in the final report, ordered from
the server certificate through intermediate CAs to the root CA:

```bash
bash scan-certs.sh --fullchain
bash scan-certs.sh --fullchain /path/to/hosts.txt
python3 scan_certs.py hosts.txt --fullchain
```

Each certificate is listed with its role, subject, issuer, and whether its public
key uses prime256v1. This includes certificates that do not use P-256. The chain
is the locally verified chain, including the trusted root even when the server
does not send it. Without this option, the compact report is used.

Run `bash scan-certs.sh --help` to display the available arguments.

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

The scanner uses Python's default CA trust configuration and validates the server
hostname. Classification requires a chain ending in a self-issued CA certificate.
Results describe the chain selected by the local TLS implementation and trust
store; another machine or a later scan may select a different chain.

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

Run the tests from the project directory:

```bash
python3 -m unittest -v
```

Tests generate temporary certificates and perform an in-memory TLS handshake;
they do not require external network access. They cover root CA priority, server
and intermediate matches, independent server certificate status, absence of P-256,
incomplete chains, full-chain output, argument forwarding, and separate error
reporting. For contributions, update the
tests when behavior changes and keep this README aligned with the command-line
output.

## Files

- `scan-certs.sh`: Bash launcher
- `scan_certs.py`: TLS scanning, certificate inspection, and reporting
- `url-list.txt`: Default target list
- `test_scan_certs.py`: Standard-library test suite
