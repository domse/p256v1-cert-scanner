#!/usr/bin/env python3
"""Classify certificate public keys in a locally verified HTTPS chain."""

import argparse
import re
import shutil
import socket
import ssl
import subprocess
import sys
from pathlib import Path
from urllib.parse import urlsplit


CATEGORIES = (
    "prime256v1 in root CA",
    "prime256v1 in certificate chain",
    "prime256v1 not in use",
)


def certificate_info(der):
    result = subprocess.run(
        ["openssl", "x509", "-inform", "DER", "-noout", "-text",
         "-subject", "-issuer", "-nameopt", "RFC2253"],
        input=der, capture_output=True, timeout=5, check=True,
    )
    text = result.stdout.decode("utf-8", errors="replace")
    subject = re.search(r"^subject=(.*)$", text, re.MULTILINE)
    issuer = re.search(r"^issuer=(.*)$", text, re.MULTILINE)
    algorithm = re.search(r"Public Key Algorithm:\s*([^\n]+)", text)
    curve = re.search(r"ASN1 OID:\s*(\S+)", text)
    nist_curve = re.search(r"NIST CURVE:\s*(\S+)", text)
    if not subject or not issuer or not algorithm:
        raise ValueError("Incomplete certificate information")
    is_p256 = algorithm.group(1).strip() == "id-ecPublicKey" and (
        (curve is not None and curve.group(1) in
         {"prime256v1", "secp256r1", "1.2.840.10045.3.1.7"})
        or (nist_curve is not None and nist_curve.group(1) == "P-256")
    )
    return {
        "subject": subject.group(1).strip(),
        "issuer": issuer.group(1).strip(),
        "ca": bool(re.search(r"X509v3 Basic Constraints:[^\n]*\n\s*CA:TRUE\b", text)),
        "p256": is_p256,
    }


def classify(chain):
    if not chain:
        raise ValueError("No verified certificate chain received")
    root = chain[-1]
    if not root["ca"] or root["subject"] != root["issuer"]:
        raise ValueError("Root CA not identified; cannot classify reliably")
    if root["p256"]:
        return CATEGORIES[0]
    if any(cert["p256"] for cert in chain[:-1]):
        return CATEGORIES[1]
    return CATEGORIES[2]


def certificate_role(index, chain_length):
    if chain_length == 1:
        return "Server certificate / Root CA"
    if index == 0:
        return "Server certificate"
    if index == chain_length - 1:
        return "Root CA"
    return "Intermediate CA"


def scan(target):
    url = urlsplit(target if "://" in target else f"https://{target}")
    if url.scheme != "https" or not url.hostname:
        raise ValueError("Expected an HTTPS URL or hostname")
    context = ssl.create_default_context()
    # Require a full path to a root, even if a trusted intermediate is installed.
    context.verify_flags &= ~ssl.VERIFY_X509_PARTIAL_CHAIN
    with socket.create_connection((url.hostname, url.port or 443), timeout=10) as raw:
        with context.wrap_socket(raw, server_hostname=url.hostname) as tls:
            chain = [certificate_info(der) for der in tls.get_verified_chain()]
    category = classify(chain)
    hits = []
    for index, cert in enumerate(chain):
        if cert["p256"]:
            role = certificate_role(index, len(chain))
            hits.append(f"{role}: {cert['subject']}")
    return category, hits, chain[0]["p256"], chain


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Scan HTTPS certificate public keys for prime256v1 (P-256).")
    parser.add_argument("--fullchain", action="store_true",
                        help="include every certificate in the locally verified chain")
    parser.add_argument("url_list", nargs="?", type=Path,
                        default=Path(__file__).with_name("Liste-URL.txt"),
                        help="target list file (default: Liste-URL.txt next to the script)")
    args = parser.parse_args(argv)
    if not hasattr(ssl.SSLSocket, "get_verified_chain"):
        print("Python 3.13 or newer is required.", file=sys.stderr)
        return 1
    if not shutil.which("openssl"):
        print("Required program not found: openssl", file=sys.stderr)
        return 1
    path = args.url_list
    try:
        targets = list(dict.fromkeys(
            line.strip() for line in path.read_text(encoding="utf-8-sig").splitlines()
            if line.strip() and not line.lstrip().startswith("#")
        ))
    except (OSError, UnicodeError) as exc:
        print(f"Cannot read URL list: {exc}", file=sys.stderr)
        return 1
    if not targets:
        print("The URL list contains no hosts.", file=sys.stderr)
        return 1

    groups = {category: [] for category in CATEGORIES}
    errors = []
    print("Scan scope: certificate public keys in the locally verified chain, including the root CA.")
    print("If multiple certificates match, the root CA takes priority.\n", flush=True)
    for target in targets:
        try:
            category, hits, server_p256, chain = scan(target)
            server_status = "yes" if server_p256 else "no"
            groups[category].append((target, hits, server_status, chain))
            print(f"{target}: {category}; "
                  f"Server certificate uses prime256v1: {server_status}", flush=True)
        except (OSError, ValueError, subprocess.SubprocessError) as exc:
            message = str(exc)
            if isinstance(exc, subprocess.CalledProcessError) and exc.stderr:
                message = exc.stderr.decode("utf-8", errors="replace").strip()
            errors.append((target, message))
            print(f"{target}: ERROR – {message}", flush=True)

    print("\n=== Results by category ===")
    for category, entries in groups.items():
        print(f"\n{category} ({len(entries)})")
        if not entries:
            print("  –")
        for target, hits, server_status, chain in entries:
            print(f"  {target}")
            print(f"    Server certificate uses prime256v1: {server_status}")
            if args.fullchain:
                print("    Verified certificate chain (server to root CA):")
                for index, cert in enumerate(chain):
                    print(f"      {index + 1}. {certificate_role(index, len(chain))}")
                    print(f"         Subject: {cert['subject']}")
                    print(f"         Issuer: {cert['issuer']}")
                    print(f"         Uses prime256v1: {'yes' if cert['p256'] else 'no'}")
            else:
                for hit in hits:
                    print(f"    {hit}")
    if errors:
        print(f"\nUnclassified / Errors ({len(errors)})")
        for target, message in errors:
            print(f"  {target}: {message}")
    return int(bool(errors))


if __name__ == "__main__":
    sys.exit(main())
