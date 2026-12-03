from copy import deepcopy
from datetime import datetime, timezone
import json
from uuid import UUID

import pytest

from rsa_auditor.auditor.rules import rule_audit
from rsa_auditor.cbom import build_cbom, validate_cbom
from rsa_auditor.models import CertificateDetails, RawFinding, ScanSummary
from rsa_auditor.reporting.markdown_report import AuditDocument, build_audit_document, render_markdown


def finding(**overrides):
    return RawFinding.from_evidence(**({
        "scanner": "python_ast",
        "language": "python",
        "file_path": "app/auth.py",
        "start_line": 18,
        "end_line": 18,
        "symbol_name": "rsa.generate_private_key",
        "asset_type": "algorithm",
        "algorithm": "RSA-2048",
        "key_size": 2048,
        "usage_hint": "key_generation",
        "code_snippet": "password = 'fixture_secret_987'",
        "enclosing_context": "db = 'postgres://fixture_user:fixture_password@localhost/db'",
        "is_test_path": False,
        "confidence": "high",
    } | overrides))


def certificate(**overrides):
    return CertificateDetails(**({
        "subject_name": "CN=Example Leaf",
        "issuer_name": "CN=Example CA",
        "not_valid_before": datetime(2026, 1, 1, tzinfo=timezone.utc),
        "not_valid_after": datetime(2027, 1, 1, tzinfo=timezone.utc),
        "signature_algorithm": "sha256WithRSAEncryption",
        "signature_oid": "1.2.840.113549.1.1.11",
        "public_key_algorithm": "RSA",
        "fingerprint_sha256": "01" * 32,
    } | overrides))


def test_cbom_aggregates_occurrences_and_keeps_sensitive_content_out():
    first = finding()
    second = finding(file_path="src/x.py", start_line=5, end_line=5, symbol_name="sk-fixtureExampleToken")
    dependency = finding(usage_hint="dependency_version", algorithm="Package version 1.0")
    cbom = build_cbom([first, second, first, dependency], target_name="sk-privateRepositoryName")

    assert not validate_cbom(cbom)
    assert cbom["bomFormat"] == "CycloneDX"
    assert cbom["specVersion"] == "1.6"
    assert UUID(cbom["serialNumber"]).version == 4
    component, = cbom["components"]
    assert component["name"] == "RSA-2048"
    assert component["cryptoProperties"] == {
        "assetType": "algorithm",
        "algorithmProperties": {
            "parameterSetIdentifier": "2048",
            "classicalSecurityLevel": 112,
            "nistQuantumSecurityLevel": 0,
        },
        "oid": "1.2.840.113549.1.1.1",
    }
    assert component["evidence"]["occurrences"] == [
        {"location": "app/auth.py", "line": 18, "symbol": "rsa.generate_private_key"},
        {"location": "src/x.py", "line": 5, "symbol": "[REDACTED_SECRET]"},
    ]
    output = json.dumps(cbom)
    for private in ("fixture_secret_987", "fixture_user", "fixture_password",
                    "sk-fixtureExampleToken", "sk-privateRepositoryName"):
        assert private not in output


@pytest.mark.parametrize(
    "algorithm, usage_hint, expected_primitive",
    [
        ("X25519", "key_generation", "key-agree"),
        ("X448", "key_generation", "key-agree"),
        ("Ed25519", "key_generation", "signature"),
        ("Ed448", "key_generation", "signature"),
        ("DSA", "key_generation", "signature"),
        ("DSA-3072", "signature", "signature"),
        ("DH", "key_generation", "key-agree"),
        ("DH-2048", "key_exchange", "key-agree"),
        ("EC", "key_generation", None),
        ("EC-P384", "curve_selection", None),
        ("EC-P384", "key_exchange", "key-agree"),
        ("ECDSA-P256", "signature", "signature"),
        ("ECDH-P521", "key_exchange", "key-agree"),
    ],
)
def test_classical_public_key_algorithms_use_legal_primitives(algorithm, usage_hint, expected_primitive):
    source = finding(algorithm=algorithm, usage_hint=usage_hint, key_size=None)
    cbom = build_cbom([source], target_name="sample")
    assert not validate_cbom(cbom)
    asset, = cbom["components"]
    properties = asset["cryptoProperties"]["algorithmProperties"]
    assert properties["nistQuantumSecurityLevel"] == 0
    if expected_primitive is None:
        assert "primitive" not in properties
    else:
        assert properties["primitive"] == expected_primitive


def test_known_algorithm_purpose_aggregates_generation_and_use():
    generation = finding(algorithm="Ed25519", key_size=None, usage_hint="key_generation")
    signing = finding(
        algorithm="Ed25519", key_size=None, usage_hint="signature", file_path="app/sign.py",
    )
    cbom = build_cbom([generation, signing], target_name="sample")
    assert not validate_cbom(cbom)
    asset, = cbom["components"]
    assert asset["cryptoProperties"]["algorithmProperties"]["primitive"] == "signature"
    assert {entry["location"] for entry in asset["evidence"]["occurrences"]} == {"app/auth.py", "app/sign.py"}
    reversed_cbom = build_cbom([signing, generation], target_name="sample")
    assert reversed_cbom["components"] == cbom["components"]


def test_hybrid_groups_do_not_inherit_the_classical_curve_quantum_level():
    cbom = build_cbom([
        finding(algorithm="X25519MLKEM768", usage_hint="key_exchange", key_size=None),
        finding(algorithm="ML-KEM-768", usage_hint="key_exchange", key_size=None),
    ], target_name="sample")
    assert not validate_cbom(cbom)
    by_name = {asset["name"]: asset["cryptoProperties"]["algorithmProperties"] for asset in cbom["components"]}
    assert "nistQuantumSecurityLevel" not in by_name["X25519MLKEM768"]
    assert by_name["ML-KEM-768"]["nistQuantumSecurityLevel"] == 3
    assert by_name["ML-KEM-768"]["primitive"] == "kem"


@pytest.mark.parametrize("hash_family", ["SHA2", "SHAKE"])
@pytest.mark.parametrize("variant", ["s", "f"])
@pytest.mark.parametrize("size, level", [(128, 1), (192, 3), (256, 5)])
def test_slh_dsa_parameter_sets_have_the_fips_205_security_level(hash_family, variant, size, level):
    name = f"SLH-DSA-{hash_family}-{size}{variant}"
    cbom = build_cbom([finding(algorithm=name, key_size=None)], target_name="sample")

    assert not validate_cbom(cbom)
    asset, = cbom["components"]
    assert asset["cryptoProperties"]["algorithmProperties"] == {
        "nistQuantumSecurityLevel": level,
        "parameterSetIdentifier": name,
        "primitive": "signature",
    }


def test_pqc_families_and_hybrid_validate_without_an_assumed_security_level():
    expected = {
        "ML-KEM": {"primitive": "kem"},
        "ML-DSA": {"primitive": "signature"},
        "SLH-DSA": {"primitive": "signature"},
        "ECDH-ML-KEM-768": {"primitive": "key-agree", "parameterSetIdentifier": "ECDH-ML-KEM-768"},
        "SecP256r1MLKEM768": {"primitive": "key-agree", "parameterSetIdentifier": "SecP256r1MLKEM768"},
    }
    cbom = build_cbom([
        finding(algorithm=name, key_size=256 if properties["primitive"] == "key-agree" else None)
        for name, properties in expected.items()
    ], target_name="sample")

    assert not validate_cbom(cbom)
    assert {asset["name"]: asset["cryptoProperties"]["algorithmProperties"]
            for asset in cbom["components"]} == expected


def test_markdown_overview_counts_reviewable_assets_and_survives_rerender():
    sources = [
        finding(),
        finding(algorithm="ECDH-ML-KEM-768", usage_hint="key_exchange", key_size=None),
        finding(algorithm="ML-DSA-65", usage_hint="signature", key_size=None),
        finding(algorithm="ML-KEM-768", key_size=None, is_test_path=True),
        finding(algorithm="SHA-256", usage_hint="hash", key_size=None),
        finding(algorithm="Kyber768", key_size=None),
    ]
    decisions = [rule_audit(source, context="public TLS edge") for source in sources]
    document = build_audit_document(
        sources, decisions, ScanSummary(target_name="sample", files_scanned=1),
        mode="Deterministic", cbom_component_count=len(sources), redacted_count=0, warnings=[],
    )

    assert decisions[1].hndl_risk_tier == "P2"
    assert "回退行为" in decisions[1].migration_notes
    report = render_markdown(document)
    assert "资产类型概览：经典待评估资产 1 条 / 已采用 PQC 或混合资产 2 条 / 测试忽略 1 条" in report
    assert render_markdown(AuditDocument.model_validate_json(document.model_dump_json())) == report


@pytest.mark.parametrize(
    "algorithm, usage_hint, expected_padding, expected_primitive",
    [
        ("PKCS1-v1_5", "padding", "pkcs1v15", None),
        ("PKCS1-v1_5", "signature", "pkcs1v15", "signature"),
        ("PKCS1-v1_5", "asymmetric_encryption", "pkcs1v15", "pke"),
        ("PSS", "signature", "other", "signature"),
        ("OAEP", "asymmetric_encryption", "oaep", "pke"),
    ],
)
def test_padding_uses_the_observed_operation_context(algorithm, usage_hint, expected_padding, expected_primitive):
    cbom = build_cbom([finding(
        algorithm=algorithm, usage_hint=usage_hint, key_size=None,
    )], target_name="sample")
    assert not validate_cbom(cbom)
    asset, = cbom["components"]
    properties = asset["cryptoProperties"]["algorithmProperties"]
    assert properties["padding"] == expected_padding
    assert properties.get("primitive") == expected_primitive


def test_certificates_link_separate_signature_and_public_key_assets():
    leaf = finding(
        asset_type="certificate", file_path="cert/leaf.pem",
        start_line=1, end_line=1, certificate=certificate(),
    )
    renewal = finding(
        asset_type="certificate", file_path="cert/renewal.pem",
        start_line=1, end_line=1, certificate=certificate(fingerprint_sha256="03" * 32),
    )
    cbom = build_cbom([renewal, leaf], target_name="sample")
    assert not validate_cbom(cbom)
    assets = {asset["bom-ref"]: asset for asset in cbom["components"]}
    certs = [
        asset for asset in assets.values() if asset["cryptoProperties"]["assetType"] == "certificate"
    ]
    assert len(certs) == 2
    assert set(assets) == {
        asset["bom-ref"] for asset in build_cbom([leaf, renewal], target_name="sample")["components"]
    }
    for cert in certs:
        properties = cert["cryptoProperties"]["certificateProperties"]
        assert properties["subjectName"] == "CN=Example Leaf"
        assert properties["issuerName"] == "CN=Example CA"
        assert properties["notValidAfter"] == "2027-01-01T00:00:00Z"
        signature = assets[properties["signatureAlgorithmRef"]]["cryptoProperties"]
        assert signature["assetType"] == "algorithm"
        assert signature["algorithmProperties"]["primitive"] == "signature"
        assert signature["oid"] == "1.2.840.113549.1.1.11"
        subject_key = assets[properties["subjectPublicKeyRef"]]["cryptoProperties"]
        assert subject_key["relatedCryptoMaterialProperties"]["type"] == "public-key"
        subject_algo = assets[subject_key["relatedCryptoMaterialProperties"]["algorithmRef"]]
        assert subject_algo["name"] == "RSA-2048"
        assert "primitive" not in subject_algo["cryptoProperties"]["algorithmProperties"]


def test_tls_protocol_and_private_key_metadata_have_valid_subtypes():
    tls = finding(asset_type="protocol", algorithm="TLS-1.2", key_size=None)
    private = finding(
        asset_type="related-crypto-material", algorithm="PEM Private Key", key_size=None,
        usage_hint="private_key_presence", file_path="cert/key.pem", symbol_name="PRIVATE KEY",
    )
    cbom = build_cbom([tls, private], target_name="sample")
    assert not validate_cbom(cbom)
    assets = {asset["name"]: asset["cryptoProperties"] for asset in cbom["components"]}
    assert assets["TLS-1.2"]["protocolProperties"] == {"type": "tls", "version": "1.2"}
    assert assets["PEM Private Key"]["relatedCryptoMaterialProperties"] == {"type": "private-key"}


def test_cbom_offline_validates_referenced_schema_without_exposing_bad_values(monkeypatch):
    def no_network(*args, **kwargs):
        pytest.fail("CBOM validation attempted a network connection")

    monkeypatch.setattr("socket.create_connection", no_network)
    cbom = build_cbom([finding()], target_name="sample")
    cbom["metadata"]["licenses"] = [{"license": {"id": "MIT"}}]
    assert not validate_cbom(cbom)

    cbom["metadata"]["licenses"][0]["license"]["id"] = "sk-fixtureSecretNotLicense"
    errors = validate_cbom(cbom)
    assert any("/metadata/licenses" in error for error in errors)
    assert not any("sk-fixtureSecretNotLicense" in error for error in errors)


@pytest.mark.parametrize(
    "change, fragment",
    [
        (lambda doc: doc.update(bomFormat="SPDX"), "/bomFormat:"),
        (lambda doc: doc.update(specVersion="1.7"), "/specVersion:"),
        (lambda doc: doc.pop("serialNumber"), "/serialNumber:"),
        (lambda doc: doc["components"][0].update(extra_field=True), "/components/0:"),
        (lambda doc: doc["components"][0].pop("cryptoProperties"), "/components/0/cryptoProperties:"),
    ],
)
def test_cbom_rejects_invalid_cyclonedx_or_inventory_contract(change, fragment):
    cbom = build_cbom([finding()], target_name="sample")
    change(cbom)
    assert any(fragment in error for error in validate_cbom(cbom))


def test_cbom_rejects_duplicate_and_unresolved_refs():
    cbom = build_cbom([finding()], target_name="sample")
    duplicate = deepcopy(cbom["components"][0])
    duplicate["name"] = "Another finding with the same ref"
    cbom["components"].append(duplicate)
    assert any("duplicate bom-ref" in error for error in validate_cbom(cbom))

    certificate_result = finding(
        asset_type="certificate", file_path="cert/leaf.pem", start_line=1, end_line=1,
        certificate=certificate(),
    )
    cbom = build_cbom([certificate_result], target_name="sample")
    cert = next(c for c in cbom["components"] if c["cryptoProperties"]["assetType"] == "certificate")
    cert["cryptoProperties"]["certificateProperties"]["subjectPublicKeyRef"] = "another-bom"
    errors = validate_cbom(cbom)
    assert any("subjectPublicKeyRef: unresolved bom-ref" in error for error in errors)
