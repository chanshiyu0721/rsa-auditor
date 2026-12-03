"""Golden scan fixtures. Public demo certificates are generated at run time."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path
import shutil

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID


def write_demo_certificate(destination: Path) -> None:
    destination.parent.mkdir(parents=True, exist_ok=True)
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "pqc-demo.example.test")])
    now = datetime.now(timezone.utc)
    certificate = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=90))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .sign(key, hashes.SHA256())
    )
    destination.write_bytes(certificate.public_bytes(serialization.Encoding.PEM))


def make_scan_target(destination: Path) -> Path:
    """Copy tracked fixtures and add a generated X.509 certificate to the copy."""
    shutil.copytree(
        Path(__file__).parent / "fixtures", destination,
        ignore=shutil.ignore_patterns("__pycache__", "*.pyc"),
    )
    write_demo_certificate(destination / "certs" / "server_rsa2048.crt")
    return destination


@pytest.fixture
def scan_target(tmp_path: Path) -> Path:
    return make_scan_target(tmp_path / "fixtures")
