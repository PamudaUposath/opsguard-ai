"""Diagnose ThunderID local TLS trust.

Run: uv run python poc/cert_check.py
Compares the certificate ThunderID actually serves on localhost:8090 with the
certificate(s) in THUNDERID_CA_CERT. Prints fingerprints and properties only.

Optional: uv run python poc/cert_check.py --save
Writes the served certificate to THUNDERID_CA_CERT (local dev trust-on-first-use).
Only use --save on your own machine, where you know localhost:8090 is your ThunderID.
"""

import os
import ssl
import sys
from urllib.parse import urlparse

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from dotenv import load_dotenv

load_dotenv()


def describe(cert: x509.Certificate) -> str:
    fp = cert.fingerprint(hashes.SHA256()).hex()[:16]
    try:
        san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        names = san.get_values_for_type(x509.DNSName) + [str(i) for i in san.get_values_for_type(x509.IPAddress)]
    except x509.ExtensionNotFound:
        names = ["(no SAN)"]
    try:
        ca = cert.extensions.get_extension_for_class(x509.BasicConstraints).value.ca
    except x509.ExtensionNotFound:
        ca = "(none)"
    return (f"sha256={fp}... subject={cert.subject.rfc4514_string()} "
            f"issuer={cert.issuer.rfc4514_string()} SAN={names} CA={ca} expires={cert.not_valid_after_utc:%Y-%m-%d}")


def main() -> int:
    url = urlparse(os.getenv("THUNDERID_BASE_URL", "https://localhost:8090"))
    path = os.getenv("THUNDERID_CA_CERT", "./thunderid.cert")

    served_pem = ssl.get_server_certificate((url.hostname, url.port or 443))
    served = x509.load_pem_x509_certificate(served_pem.encode())
    print("SERVED :", describe(served))

    if "--save" in sys.argv:
        with open(path, "w", encoding="ascii") as f:
            f.write(served_pem)
        print(f"Saved served certificate to {path}")
        return 0

    try:
        data = open(path, "rb").read()
    except OSError as e:
        print(f"FILE   : cannot read {path}: {e}")
        return 1
    try:
        certs = x509.load_pem_x509_certificates(data)
    except ValueError:
        try:
            certs = [x509.load_der_x509_certificate(data)]
            print("FILE   : DER format (needs PEM)")
        except ValueError:
            print(f"FILE   : {path} is not a certificate (first bytes: {data[:30]!r})")
            return 1
    for c in certs:
        print("FILE   :", describe(c))
    match = any(c.fingerprint(hashes.SHA256()) == served.fingerprint(hashes.SHA256()) for c in certs)
    print("MATCH  :", match)
    return 0 if match else 1


if __name__ == "__main__":
    sys.exit(main())
