"""Translate static findings into CycloneDX 1.6 cryptographic assets."""

from __future__ import annotations

import json
import re
from collections.abc import Sequence
from datetime import datetime, timezone
from hashlib import sha256
from typing import Any
from uuid import uuid4

from .. import __version__
from ..models import RawFinding
from ..pqc import CLASSICAL_PUBLIC_KEY, pqc_primitive
from ..pqc import PQC_LEVELS as _PQC_LEVELS
from ..security.redactor import redact_text

_SCHEMA = "http://cyclonedx.org/schema/bom-1.6.schema.json"
_RSA_SIZE = re.compile(r"^RSA-(\d+)$", re.I)
_TLS_VERSION = re.compile(r"^TLS[- ]?v?(\d+(?:\.\d+)?)$", re.I)
_HEX_SHA256 = re.compile(r"^[0-9a-f]{64}$", re.I)
_RSA_CLASSICAL_LEVELS = {1024: 80, 2048: 112, 3072: 128, 4096: 128, 7680: 192, 15360: 256}
_OIDS = {
    "RSA": "1.2.840.113549.1.1.1",
    "SHA-1": "1.3.14.3.2.26",
    "SHA256WITHRSA": "1.2.840.113549.1.1.11",
    "SHA384WITHRSA": "1.2.840.113549.1.1.12",
    "SHA512WITHRSA": "1.2.840.113549.1.1.13",
}
_ROLE_PRIMITIVES = {
    "key_exchange": "key-agree",
    "key_agreement": "key-agree",
    "tls_curve_pinning": "key-agree",
    "signature": "signature",
    "digital_signature": "signature",
    "verification": "signature",
    "asymmetric_encryption": "pke",
    "encryption": "pke",
    "hash": "hash",
}
_PADDING = {
    "PKCS1V15": "pkcs1v15",
    "PKCS#1-V1.5": "pkcs1v15",
    "PKCS1-V1.5": "pkcs1v15",
    "PKCS1-V1_5": "pkcs1v15",
    "OAEP": "oaep",
    "PSS": "other",  # CycloneDX 1.6 has no PSS padding enum.
}


def _safe(value: str) -> str:
    return redact_text(value).text


def _date(value: datetime) -> str:
    # Certificate timestamps are UTC. Keep that convention for naive inputs.
    aware = value if value.tzinfo is not None else value.replace(tzinfo=timezone.utc)
    return aware.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def _bom_ref(asset_type: str, *identity: str) -> str:
    encoded = json.dumps(identity, ensure_ascii=False, separators=(",", ":"))
    return f"crypto:{asset_type}:{sha256(encoded.encode('utf-8')).hexdigest()}"


def _properties_for_algorithm(
    name: str, *, key_size: int | None, curve: str | None, primitive: str | None
) -> dict[str, Any]:
    upper_name = name.upper()
    rsa_size = _RSA_SIZE.fullmatch(name)
    if key_size is None and rsa_size is not None:
        key_size = int(rsa_size[1])

    parameters: dict[str, Any] = {}
    if standardized_primitive := pqc_primitive(name):
        primitive = standardized_primitive
        if upper_name in _PQC_LEVELS:
            parameters["nistQuantumSecurityLevel"] = _PQC_LEVELS[upper_name]
            parameters["parameterSetIdentifier"] = name
        elif standardized_primitive == "key-agree":
            parameters["parameterSetIdentifier"] = name
    elif classical := CLASSICAL_PUBLIC_KEY.search(name):
        parameters["nistQuantumSecurityLevel"] = 0
        if classical.lastgroup == "agreement":
            primitive = "key-agree"
        elif classical.lastgroup in {"signature", "signature_alias"}:
            primitive = "signature"
    # Generic RSA/EC key generation and standalone padding do not establish a use.
    if primitive is not None:
        parameters["primitive"] = primitive
    if curve:
        parameters["curve"] = _safe(curve)
    if key_size is not None and not standardized_primitive:
        parameters.setdefault("parameterSetIdentifier", str(key_size))
        if (upper_name == "RSA" or rsa_size is not None) and key_size in _RSA_CLASSICAL_LEVELS:
            parameters["classicalSecurityLevel"] = _RSA_CLASSICAL_LEVELS[key_size]
    if padding := _PADDING.get(upper_name):
        parameters["padding"] = padding

    result: dict[str, Any] = {"assetType": "algorithm", "algorithmProperties": parameters}
    oid = _OIDS.get("RSA" if rsa_size else upper_name)
    if oid is not None:
        result["oid"] = oid
    return result


def _occurrence_key(location: str, line: int, symbol: str) -> str:
    """Identify a position without putting raw text into a property key."""
    identity = json.dumps((location, line, symbol), ensure_ascii=False).encode("utf-8")
    return sha256(identity).hexdigest()


def occurrence_finding_property(location: str, line: int, symbol: str) -> str:
    return f"rsa-auditor:occurrence-finding-id:{_occurrence_key(location, line, symbol)}"


OCCURRENCE_FINGERPRINT_PREFIX = "rsa-auditor:occurrence-fingerprint:"


def occurrence_fingerprint_property(location: str, line: int, symbol: str) -> str:
    return f"{OCCURRENCE_FINGERPRINT_PREFIX}{_occurrence_key(location, line, symbol)}"


def build_cbom(findings: Sequence[RawFinding], *, target_name: str) -> dict[str, Any]:
    """Build an inventory with stable asset references and sanitized occurrences."""
    components: dict[str, dict[str, Any]] = {}
    evidence: dict[str, dict[tuple[str, int, str], dict[str, Any]]] = {}
    finding_ids: dict[str, dict[tuple[str, int, str], set[str]]] = {}
    fingerprints: dict[str, dict[tuple[str, int, str], set[str]]] = {}

    def add_asset(ref: str, name: str, properties: dict[str, Any], finding: RawFinding) -> None:
        if ref not in components:
            components[ref] = {
                "type": "cryptographic-asset",
                "bom-ref": ref,
                "name": name,
                "cryptoProperties": properties,
            }
            evidence[ref] = {}
            finding_ids[ref] = {}
            fingerprints[ref] = {}
        location = _safe(finding.file_path)
        symbol = _safe(finding.symbol_name)
        occurrence = {"location": location, "line": finding.start_line, "symbol": symbol}
        position = (location, finding.start_line, symbol)
        evidence[ref][position] = occurrence
        finding_ids[ref].setdefault(position, set()).add(finding.finding_id)
        if finding.fingerprint is not None:
            fingerprints[ref].setdefault(position, set()).add(finding.fingerprint)

    def add_algorithm(
        name: str,
        finding: RawFinding,
        *,
        key_size: int | None = None,
        curve: str | None = None,
        primitive: str | None = None,
        oid: str | None = None,
    ) -> str:
        name = _safe(name)
        if name.casefold() == "rsa" and key_size is not None:
            name = f"RSA-{key_size}"
        elif match := _RSA_SIZE.fullmatch(name):
            key_size = key_size or int(match[1])
        properties = _properties_for_algorithm(name, key_size=key_size, curve=curve, primitive=primitive)
        if oid is not None and re.fullmatch(r"\d+(?:\.\d+)+", oid):
            properties["oid"] = oid
        # Keep distinct purposes when known. A generic RSA key-generation observation
        # does not prove that the code encrypts or signs.
        ref = _bom_ref(
            "algorithm", name.casefold(), curve.casefold() if curve else "", str(key_size or ""),
            properties["algorithmProperties"].get("primitive", ""), properties.get("oid", ""),
        )
        add_asset(ref, name, properties, finding)
        return ref

    def add_certificate(finding: RawFinding) -> None:
        details = finding.certificate
        algorithm = _safe(finding.algorithm)
        if details is None:
            ref = _bom_ref("certificate", finding.finding_id)
            add_asset(ref, algorithm, {"assetType": "certificate"}, finding)
            return

        fingerprint = details.fingerprint_sha256
        has_fingerprint = bool(fingerprint and _HEX_SHA256.fullmatch(fingerprint))
        identity = fingerprint.lower() if has_fingerprint else finding.finding_id
        cert_ref = _bom_ref("certificate", identity)
        values = {
            "subjectName": _safe(details.subject_name),
            "issuerName": _safe(details.issuer_name),
            "notValidBefore": _date(details.not_valid_before),
            "notValidAfter": _date(details.not_valid_after),
            "certificateFormat": "X.509",
        }
        public_key_algorithm = details.public_key_algorithm
        if public_key_algorithm:
            key_algorithm_ref = add_algorithm(
                public_key_algorithm, finding, key_size=finding.key_size, curve=finding.curve,
            )
            key_ref = _bom_ref("public-key", identity)
            key_material: dict[str, Any] = {"type": "public-key", "algorithmRef": key_algorithm_ref}
            if finding.key_size is not None:
                key_material["size"] = finding.key_size
            add_asset(
                key_ref,
                f"{_safe(public_key_algorithm)} subject public key",
                {"assetType": "related-crypto-material", "relatedCryptoMaterialProperties": key_material},
                finding,
            )
            values["subjectPublicKeyRef"] = key_ref
        if details.signature_algorithm or details.signature_oid:
            values["signatureAlgorithmRef"] = add_algorithm(
                details.signature_algorithm or details.signature_oid, finding,
                primitive="signature", oid=details.signature_oid,
            )
        add_asset(cert_ref, algorithm, {"assetType": "certificate", "certificateProperties": values}, finding)
        if has_fingerprint:
            components[cert_ref]["hashes"] = [{"alg": "SHA-256", "content": fingerprint.lower()}]

    for finding in findings:
        if finding.usage_hint == "dependency_version":
            continue
        name = _safe(finding.algorithm)
        if finding.asset_type == "algorithm":
            add_algorithm(
                name, finding, key_size=finding.key_size, curve=finding.curve,
                primitive=_ROLE_PRIMITIVES.get(finding.usage_hint),
            )
        elif finding.asset_type == "certificate":
            add_certificate(finding)
        elif finding.asset_type == "protocol":
            tls_version = _TLS_VERSION.fullmatch(name)
            protocol: dict[str, Any] = {"type": "tls" if name.upper().startswith("TLS") else "unknown"}
            if tls_version:
                protocol["version"] = tls_version[1]
            elif finding.usage_hint == "tls_cipher_config" and re.fullmatch(r"TLS_[A-Z0-9_]+", name):
                protocol["cipherSuites"] = [{"name": name}]
            add_asset(
                _bom_ref("protocol", name.casefold()), name,
                {"assetType": "protocol", "protocolProperties": protocol}, finding,
            )
        else:
            context = f"{finding.usage_hint} {name}".casefold().replace("-", "_").replace(" ", "_")
            kind = "private-key" if "private_key" in context else "unknown"
            material: dict[str, Any] = {"type": kind}
            if finding.key_size is not None:
                material["size"] = finding.key_size
            add_asset(
                _bom_ref("related-crypto-material", finding.finding_id), name,
                {"assetType": "related-crypto-material", "relatedCryptoMaterialProperties": material},
                finding,
            )

    for ref, component in components.items():
        occurrences = evidence[ref]
        component["evidence"] = {"occurrences": [occurrences[key] for key in sorted(occurrences)]}
        positions = finding_ids[ref]
        properties = [
            {"name": occurrence_finding_property(*key), "value": next(iter(positions[key]))}
            for key in sorted(positions) if len(positions[key]) == 1
        ]
        properties.extend(
            {"name": occurrence_fingerprint_property(*key), "value": next(iter(values))}
            for key, values in sorted(fingerprints[ref].items()) if len(values) == 1
        )
        if properties:
            component["properties"] = properties
    return {
        "$schema": _SCHEMA,
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": uuid4().urn,
        "version": 1,
        "metadata": {
            "timestamp": _date(datetime.now(timezone.utc)),
            "tools": {"components": [{"type": "application", "name": "rsa-auditor", "version": __version__}]},
            "component": {"type": "application", "name": _safe(target_name)},
        },
        "components": [components[ref] for ref in sorted(components)],
    }
