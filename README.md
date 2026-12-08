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

This scans the hosts in the bundled `Liste-URL.txt`. To use another list:

```bash
bash scan-certs.sh /path/to/hosts.txt
```

You can also run the Python entry point directly:

```bash
python3 scan_certs.py hosts.txt
```

Without an argument, both entry points use `Liste-URL.txt` next to the scripts,
regardless of your current working directory. Custom relative paths are resolved
from your current working directory.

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

Connection, certificate verification, and certificate parsing failures appear
under `Unclassified / Errors`. They are never counted as absence of P-256.

The scanner uses Python's default CA trust configuration and validates the server
hostname. Classification requires a chain ending in a self-issued CA certificate.
Results describe the chain selected by the local TLS implementation and trust
store; another machine or a later scan may select a different chain.

Only **certificate public keys** are checked. The result does not describe the
certificate signature algorithm or the curve negotiated for TLS key exchange.

## Exit codes

| Code | Meaning |
| --- | --- |
| `0` | Every target was scanned and classified successfully. |
| `1` | At least one target failed, or a startup/input error occurred. |

## Development

Run the tests from the project directory:

```bash
python3 -m unittest -v
```

Tests generate temporary certificates and perform an in-memory TLS handshake;
they do not require external network access. They cover root CA priority, server
and intermediate matches, absence of P-256, incomplete chains, and separate error
reporting. For contributions, update the tests when behavior changes and keep
this README aligned with the command-line output.

## Files

- `scan-certs.sh`: Bash launcher
- `scan_certs.py`: TLS scanning, certificate inspection, and reporting
- `Liste-URL.txt`: Default target list
- `test_scan_certs.py`: Standard-library test suite
