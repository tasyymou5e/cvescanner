"""Self-signed TLS certificate for the web GUI.

The certificate is kept in DATA_DIR/tls and re-created when it is about to expire or when the
names it must cover change (localhost, 127.0.0.1, the addresses in PUBLISHED_URLS and TLS_HOSTNAMES).
Point TLS_CERT / TLS_KEY at your own PEM files to use a real certificate instead.
"""

import datetime
import ipaddress
import json
import os
from urllib.parse import urlsplit

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

VALID_DAYS = 825  # longest validity Apple/Chrome accept for a locally trusted certificate
RENEW_DAYS = 30


def wanted_names():
    names = {"localhost", "127.0.0.1", "::1"}
    for u in os.environ.get("PUBLISHED_URLS", "").split():
        host = urlsplit(u).hostname
        if host and host not in ("0.0.0.0", "::"):
            names.add(host)
    for h in os.environ.get("TLS_HOSTNAMES", "").replace(",", " ").split():
        names.add(h.strip())
    return sorted(n for n in names if n)


def _san(names):
    out = []
    for n in names:
        try:
            out.append(x509.IPAddress(ipaddress.ip_address(n)))
        except ValueError:
            out.append(x509.DNSName(n))
    return x509.SubjectAlternativeName(out)


def _generate(cert_path, key_path, names):
    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name(
        [
            x509.NameAttribute(NameOID.COMMON_NAME, "CVE & Secrets Scanner"),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "cvescanner (self-signed)"),
        ]
    )
    now = datetime.datetime.now(datetime.UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(days=VALID_DAYS))
        .add_extension(_san(names), critical=False)
        # End-entity certificate (Firefox rejects a CA certificate used as the server's own)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                key_cert_sign=False,
                crl_sign=False,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(x509.ExtendedKeyUsage([x509.oid.ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
        .sign(key, hashes.SHA256())
    )
    fd = os.open(key_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(
            key.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption(),
            )
        )
    with open(cert_path, "wb") as f:
        f.write(cert.public_bytes(serialization.Encoding.PEM))


def ensure_cert(data_dir):
    """Return (cert_path, key_path, info) for the certificate to serve."""
    own_cert, own_key = os.environ.get("TLS_CERT"), os.environ.get("TLS_KEY")
    if own_cert and own_key:
        return own_cert, own_key, {"self_signed": False}

    d = os.path.join(data_dir, "tls")
    os.makedirs(d, exist_ok=True)
    cert_path, key_path, meta_path = (os.path.join(d, n) for n in ("cert.pem", "key.pem", "names.json"))
    names = wanted_names()
    renew = True
    try:
        with open(meta_path) as f:
            old_names = json.load(f)
        with open(cert_path, "rb") as f:
            cert = x509.load_pem_x509_certificate(f.read())
        left = cert.not_valid_after_utc - datetime.datetime.now(datetime.UTC)
        renew = not set(names) <= set(old_names) or left.days < RENEW_DAYS or not os.path.exists(key_path)
        names = sorted(set(names) | set(old_names)) if renew else old_names
    except (FileNotFoundError, ValueError, json.JSONDecodeError):
        pass
    if renew:
        _generate(cert_path, key_path, names)
        with open(meta_path, "w") as f:
            json.dump(names, f)
        print(f"TLS: created self-signed certificate for {', '.join(names)}", flush=True)
    return cert_path, key_path, {"self_signed": True, "names": names}


def fingerprint(cert_path):
    with open(cert_path, "rb") as f:
        cert = x509.load_pem_x509_certificate(f.read())
    return cert.fingerprint(hashes.SHA256()).hex(":").upper()
