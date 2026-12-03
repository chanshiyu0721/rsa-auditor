"""Offline X.509 inventory. Private key values are never decoded."""

from __future__ import annotations

from pathlib import Path
import re

from cryptography import x509
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed25519, ed448, rsa
from cryptography.x509.oid import SignatureAlgorithmOID

from rsa_auditor.models import CertificateDetails, RawFinding

from .base import ScanResult, is_test_path


_CERT_FRAME = re.compile(
    rb"-----BEGIN CERTIFICATE-----[^\r\n]*[\r\n]+"
    rb"(?:(?!-----BEGIN CERTIFICATE-----)[\s\S])*?"
    rb"-----END CERTIFICATE-----"
)
_PRIVATE_HEADER = re.compile(rb"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")
_SIGNATURE_NAMES = {
    SignatureAlgorithmOID.RSA_WITH_SHA1: "sha1WithRSAEncryption",
    SignatureAlgorithmOID.RSA_WITH_SHA224: "sha224WithRSAEncryption",
    SignatureAlgorithmOID.RSA_WITH_SHA256: "sha256WithRSAEncryption",
    SignatureAlgorithmOID.RSA_WITH_SHA384: "sha384WithRSAEncryption",
    SignatureAlgorithmOID.RSA_WITH_SHA512: "sha512WithRSAEncryption",
    SignatureAlgorithmOID.RSASSA_PSS: "RSASSA-PSS",
    SignatureAlgorithmOID.ECDSA_WITH_SHA1: "ECDSA-with-SHA1",
    SignatureAlgorithmOID.ECDSA_WITH_SHA224: "ECDSA-with-SHA224",
    SignatureAlgorithmOID.ECDSA_WITH_SHA256: "ECDSA-with-SHA256",
    SignatureAlgorithmOID.ECDSA_WITH_SHA384: "ECDSA-with-SHA384",
    SignatureAlgorithmOID.ECDSA_WITH_SHA512: "ECDSA-with-SHA512",
    SignatureAlgorithmOID.DSA_WITH_SHA1: "DSA-with-SHA1",
    SignatureAlgorithmOID.DSA_WITH_SHA224: "DSA-with-SHA224",
    SignatureAlgorithmOID.DSA_WITH_SHA256: "DSA-with-SHA256",
    SignatureAlgorithmOID.ED25519: "Ed25519",
    SignatureAlgorithmOID.ED448: "Ed448",
}


def _public_key_parameters(certificate: x509.Certificate) -> tuple[str, int | None, str | None]:
    try:
        public_key = certificate.public_key()
    except (UnsupportedAlgorithm, ValueError):
        return "Unknown-Certificate-Public-Key", None, None
    if isinstance(public_key, rsa.RSAPublicKey):
        return f"RSA-{public_key.key_size}", public_key.key_size, None
    if isinstance(public_key, ec.EllipticCurvePublicKey):
        curve = public_key.curve.name
        display = {"secp256r1": "P256", "secp384r1": "P384", "secp521r1": "P521"}.get(curve, curve)
        return f"EC-{display}", public_key.key_size, curve
    if isinstance(public_key, dsa.DSAPublicKey):
        return f"DSA-{public_key.key_size}", public_key.key_size, None
    if isinstance(public_key, ed25519.Ed25519PublicKey):
        return "Ed25519", None, "Ed25519"
    if isinstance(public_key, ed448.Ed448PublicKey):
        return "Ed448", None, "Ed448"
    return "Unknown-Certificate-Public-Key", None, None


class CertificateScanner:
    @staticmethod
    def supports(path: Path) -> bool:
        return path.suffix.casefold() in {".pem", ".crt", ".cer", ".der", ".key"}

    def scan(self, relative: str, data: bytes) -> ScanResult:
        result = ScanResult(parser_mode="x509")
        key_headers = list(_PRIVATE_HEADER.finditer(data))
        key_extension = Path(relative).suffix.casefold() == ".key"
        private_lines = (
            {data.count(b"\n", 0, match.start()) + 1 for match in key_headers}
            if key_headers else ({1} if key_extension else set())
        )
        for line in sorted(private_lines):
            result.findings.append(RawFinding.from_evidence(
                scanner="cert_scanner", language="x509", file_path=relative, start_line=line,
                end_line=line, symbol_name="private_key_file", asset_type="related-crypto-material",
                algorithm="Private-Key-Present", usage_hint="private_key_present",
                code_snippet="", enclosing_context="", is_test_path=is_test_path(relative),
                confidence="high" if key_headers else "medium",
            ))
        if key_extension:
            return result

        frames = list(_CERT_FRAME.finditer(data))
        if frames:
            for frame in frames:
                line = data.count(b"\n", 0, frame.start()) + 1
                try:
                    certificate = x509.load_pem_x509_certificates(frame[0])[0]
                    end_line = line + frame[0].count(b"\n")
                    result.findings.append(self._certificate(relative, line, end_line, certificate))
                except (ValueError, UnsupportedAlgorithm):
                    result.warnings.append(f"{relative}:{line}: X.509 certificate parse failed")
                    result.parse_failed = True
        elif not private_lines:
            try:
                certificate = x509.load_der_x509_certificate(data)
                result.findings.append(self._certificate(relative, 1, 1, certificate))
            except (ValueError, UnsupportedAlgorithm):
                result.warnings.append(f"{relative}: no readable local X.509 certificate")
                result.parse_failed = True
        return result

    @staticmethod
    def _certificate(
        relative: str, line: int, end_line: int, certificate: x509.Certificate,
    ) -> RawFinding:
        algorithm, bits, curve = _public_key_parameters(certificate)
        oid = certificate.signature_algorithm_oid
        certificate_details = CertificateDetails(
            subject_name=certificate.subject.rfc4514_string(),
            issuer_name=certificate.issuer.rfc4514_string(),
            not_valid_before=certificate.not_valid_before_utc,
            not_valid_after=certificate.not_valid_after_utc,
            signature_algorithm=_SIGNATURE_NAMES.get(oid, oid.dotted_string),
            signature_oid=oid.dotted_string,
            public_key_algorithm=algorithm,
            fingerprint_sha256=certificate.fingerprint(hashes.SHA256()).hex(),
        )
        return RawFinding.from_evidence(
            scanner="cert_scanner", language="x509", file_path=relative, start_line=line,
            end_line=end_line, symbol_name=certificate_details.subject_name or "certificate_subject",
            asset_type="certificate", algorithm=algorithm, key_size=bits, curve=curve,
            usage_hint="certificate_asset", code_snippet="", enclosing_context="",
            is_test_path=is_test_path(relative), confidence="high", certificate=certificate_details,
        )
