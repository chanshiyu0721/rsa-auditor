"""Deterministic inventory tests for supported input types and evidence boundaries."""

from __future__ import annotations

from pathlib import Path
import re
import subprocess
from textwrap import dedent

from cryptography import x509
from cryptography.hazmat.primitives import serialization

from rsa_auditor.scanners import base, semgrep_adapter
from rsa_auditor.scanners.orchestrator import scan_repository


def _file(root: Path, relative: str, contents: str) -> Path:
    destination = root / relative
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_text(dedent(contents).lstrip("\n"), encoding="utf-8")
    return destination


def _lookup(findings):
    return {(item.file_path, item.algorithm): item for item in findings}


def test_golden_inventory(scan_target, monkeypatch):
    monkeypatch.setattr(semgrep_adapter.shutil, "which", lambda *args: None)
    findings, summary = scan_repository(scan_target)
    assets = _lookup(findings)
    expected = {
        ("py_service/auth_rsa.py", "RSA-2048"),
        ("py_service/auth_rsa.py", "PKCS1-v1_5"),
        ("py_service/wallet_secp256k1.py", "ECDSA-secp256k1"),
        ("go_service/tls_server.go", "ECDH-P256"),
        ("java_service/Signer.java", "RSA-2048"),
        ("java_service/Signer.java", "SHA256withRSA"),
        ("cpp_service/legacy_tls.cpp", "ECDH-P256"),
        ("cpp_service/legacy_tls.cpp", "RSA-2048"),
        ("infra/nginx.conf", "ECDH-P256"),
        ("infra/nginx.conf", "TLS-1.2"),
        ("tests_sample/test_crypto_mock.py", "RSA-1024"),
        ("certs/server_rsa2048.crt", "RSA-2048"),
    }
    assert expected.issubset(assets)
    assert summary.files_scanned == 13
    assert summary.semgrep_skipped
    assert any("semgrep_skipped=True" in message for message in summary.warnings)

    go = assets["go_service/tls_server.go", "ECDH-P256"]
    assert go.usage_hint == "tls_curve_pinning"
    assert go.library_version == "1.21"
    assert "0.0.0.0:443" in go.enclosing_context or "0.0.0.0:443" in go.code_snippet
    assert assets["tests_sample/test_crypto_mock.py", "RSA-1024"].is_test_path
    assert not assets["py_service/auth_rsa.py", "RSA-2048"].is_test_path
    assert assets["py_service/auth_rsa.py", "RSA-2048"].library_version == "==43.0.3"
    certificate = assets["certs/server_rsa2048.crt", "RSA-2048"]
    assert certificate.asset_type == "certificate"
    assert certificate.certificate.public_key_algorithm == "RSA-2048"
    assert certificate.certificate.signature_algorithm == "sha256WithRSAEncryption"
    assert certificate.certificate.subject_name == "CN=pqc-demo.example.test"
    assert certificate.certificate.not_valid_before < certificate.certificate.not_valid_after

    for finding in findings:
        assert re.fullmatch(r"[a-f0-9]{16}", finding.finding_id)
        assert 1 <= finding.start_line <= finding.end_line
        assert len(finding.enclosing_context.splitlines()) <= 40
        assert len(finding.code_snippet.splitlines()) <= 7
        assert "\\" not in finding.file_path
    assert {item.finding_id for item in findings} == {
        item.finding_id for item in scan_repository(scan_target)[0]
    }


def test_python_ast_imports_comments_and_safe_slices(tmp_path):
    secret_fragment = "UNIQUE_PRIVATE_PAYLOAD"
    _file(tmp_path, "crypto_use.py", f"""
        from cryptography.hazmat.primitives.asymmetric.rsa import generate_private_key as make_rsa
        from cryptography.hazmat.primitives.asymmetric import ec as elliptic
        from cryptography.hazmat.primitives import hashes
        from ecdsa import SigningKey, SECP256k1
        from coincurve import PrivateKey
        import rsa as legacy
        # make_rsa(65537, 1024)
        EXAMPLE = "make_rsa(65537, 1024)"
        PRIVATE_CONTAINER = '''
        -----BEGIN ENCRYPTED PRIVATE KEY-----
        {secret_fragment}
        {secret_fragment}
        -----END ENCRYPTED PRIVATE KEY-----
        '''

        def real_use():
            make_rsa(65537, 3072)
            elliptic.generate_private_key(elliptic.SECP256R1())
            hashes.SHA1()
            SigningKey.generate(curve=SECP256k1)
            PrivateKey()
            legacy.newkeys(4096)
    """)
    findings, _ = scan_repository(tmp_path)
    assert {item.algorithm for item in findings} == {
        "RSA-3072", "RSA-4096", "EC-P256", "SHA-1", "ECDSA-secp256k1",
    }
    items = [item for item in findings if item.algorithm == "RSA-3072"]
    assert [item.start_line for item in items] == [17]
    assert items[0].symbol_name == "make_rsa"
    assert items[0].enclosing_context.startswith("def real_use():")
    assert all(
        secret_fragment not in item.code_snippet and secret_fragment not in item.enclosing_context
        for item in findings
    )


def test_c_like_fallback_respects_comments_literals_and_aliases(tmp_path, monkeypatch):
    monkeypatch.setattr(base, "_tree_parser", lambda name: None)
    monkeypatch.setattr(semgrep_adapter.shutil, "which", lambda *args: None)
    _file(tmp_path, "go.mod", """
        module example.test/demo
        go 1.25.1
    """)
    _file(tmp_path, "service.go", """
        package demo
        import (
            rs "crypto/rsa"
            "crypto/tls"
            ec "crypto/ecdsa"
            curve "crypto/elliptic"
            circl "github.com/cloudflare/circl/kem/kyber/kyber768"
        )
        func repoPolicy() {
            _ = "rs.GenerateKey(r, 1024)"
            // rs.GenerateKey(r, 1024)
            rs.GenerateKey(r, 2048)
            rs.SignPKCS1v15(r, key, h, bytes)
            rs.EncryptPKCS1v15(r, key, bytes)
            ec.GenerateKey(curve.P384(), r)
            circl.GenerateKeyPair()
            _ = &tls.Config{
                CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.CurveP256},
                MinVersion: tls.VersionTLS12,
                MaxVersion: tls.VersionTLS13,
                CipherSuites: []uint16{tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256},
            }
        }
    """)
    _file(tmp_path, "policy.cpp", """
        #include <openssl/ssl.h>
        void apply(SSL_CTX *ctx) {
            /* SSL_CTX_set1_groups_list(ctx, "P-384"); */
            SSL_CTX_set1_groups_list(ctx, "X25519:P-256");
            SSL_CTX_set_cipher_list(ctx, "ECDHE");
            EC_KEY_new_by_curve_name(NID_secp256k1);
        }
    """)
    _file(tmp_path, "Signer.java", """
        import org.bouncycastle.pqc.crypto.dilithium.DilithiumSigner;
        import java.security.spec.ECGenParameterSpec;
        class Signer {
            void codec() {
                new DilithiumSigner();
                new ECGenParameterSpec("secp256k1");
                String comment = "KeyPairGenerator.getInstance(\\\"RSA\\\")";
            }
        }
    """)
    findings, summary = scan_repository(tmp_path)
    assets = _lookup(findings)
    assert summary.parser_modes["regex_fallback"] == 3
    assert any("regex_fallback" in message for message in summary.warnings)
    assert ("service.go", "RSA-1024") not in assets
    assert assets["service.go", "RSA-2048"].library_version == "1.25.1"
    assert {item.usage_hint for item in findings if item.algorithm == "RSA"} == {
        "signature", "asymmetric_encryption",
    }
    assert assets["service.go", "ECDSA-P384"].curve == "secp384r1"
    assert ("service.go", "Kyber-Draft") in assets
    assert assets["service.go", "X25519MLKEM768"].usage_hint == "key_exchange"
    assert assets["service.go", "ECDH-P256"].usage_hint == "key_exchange"
    assert assets["service.go", "TLS-1.3"].usage_hint == "tls_max_version"
    assert ("service.go", "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256") in assets
    assert assets["policy.cpp", "ECDH-P256"].usage_hint == "tls_curve_pinning"
    assert ("policy.cpp", "ECDH-P384") not in assets
    assert ("policy.cpp", "TLS-CipherPolicy") in assets
    assert assets["policy.cpp", "ECDSA-secp256k1"].curve == "secp256k1"
    assert ("Signer.java", "Dilithium-Draft") in assets
    assert ("Signer.java", "ECDSA-secp256k1") in assets
    assert ("Signer.java", "RSA") not in assets


def test_config_and_dependency_inventory(tmp_path):
    _file(tmp_path, "envoy.yml", """
        tls_params:
          tls_minimum_protocol_version: TLSv1_2
          tls_maximum_protocol_version: TLSv1_3
          ecdh_curves:
            - X25519MLKEM768
            - prime256v1
          cipher_suites: ["ECDHE"]
    """)
    _file(tmp_path, "ingress.yaml", """
        metadata:
          annotations:
            nginx.ingress.kubernetes.io/ssl-ecdh-curve: "prime256v1"
            nginx.ingress.kubernetes.io/ssl-protocols: "TLSv1.2 TLSv1.3"
    """)
    _file(tmp_path, "Dockerfile", """
        FROM alpine:3.20
        RUN apk add --no-cache openssl=3.3.2-r0
    """)
    _file(tmp_path, "python/pyproject.toml", """
        [project]
        name = "demo"
        dependencies = ["cryptography==44.0.0", "pycryptodome>=3.19"]
    """)
    _file(tmp_path, "java/pom.xml", """
        <project xmlns="http://maven.apache.org/POM/4.0.0">
          <properties><bouncy.version>1.81</bouncy.version></properties>
          <dependencies><dependency>
            <groupId>org.bouncycastle</groupId>
            <artifactId>bcprov-jdk18on</artifactId>
            <version>${bouncy.version}</version>
          </dependency></dependencies>
        </project>
    """)
    _file(tmp_path, "bad/pyproject.toml", 'project = "not a table"')
    findings, summary = scan_repository(tmp_path)
    assets = _lookup(findings)
    assert assets["envoy.yml", "ECDH-P256"].usage_hint == "key_exchange"
    assert assets["envoy.yml", "TLS-1.2"].usage_hint == "tls_min_version"
    assert assets["envoy.yml", "TLS-1.3"].usage_hint == "tls_max_version"
    assert assets["ingress.yaml", "ECDH-P256"].usage_hint == "tls_curve_pinning"
    assert ("ingress.yaml", "TLS-1.3") in assets
    assert {(e.library, e.version, e.definition) for e in summary.dependencies} == {
        ("alpine", "3.20", "docker_base_image"),
        ("openssl", "3.3.2-r0", "docker_package"),
        ("cryptography", "==44.0.0", "python_dependency"),
        ("pycryptodome", ">=3.19", "python_dependency"),
        ("bouncycastle", "1.81", "maven_dependency"),
    }
    assert all(e.file_path != "Dockerfile" for e in findings)
    assert any("bad/pyproject" in message and "manifest parse failed" in message for message in summary.warnings)


def test_setup_manifests_are_read_statically_with_source_lines(tmp_path):
    _file(tmp_path, "legacy/setup.py", """
        from setuptools import setup as publish
        from pathlib import Path
        from cryptography.hazmat.primitives.asymmetric import rsa
        Path(__file__).with_name("unexpected.txt").touch()
        rsa.generate_private_key(public_exponent=65537, key_size=2048)
        publish(
            install_requires=[
                "cryptography >=3.3, <50; python_version >= '3.11'",
                "PyCryptoDome==3.21.0",
            ],
        )
        publish(install_requires=["rsa==" + dynamic_version])
    """)
    _file(tmp_path, "ini/setup.cfg", """
        [DEFAULT]
        unrelated = true
        [options]
        install_requires =
            # Optional comment before a requirement
            cryptography >= 42.0; python_version >= "3.11"
            pyOpenSSL
        [options.extras_require]
        install_requires = rsa>=999
    """)
    _file(tmp_path, "inline/setup.cfg", """
        [options]
        install_requires: cryptography == 45
    """)
    findings, summary = scan_repository(tmp_path)

    assert not (tmp_path / "legacy" / "unexpected.txt").exists()
    assert {(item.file_path, item.start_line, item.library, item.version)
            for item in summary.dependencies} == {
        ("legacy/setup.py", 8, "cryptography", ">=3.3,<50"),
        ("legacy/setup.py", 9, "pycryptodome", "==3.21.0"),
        ("ini/setup.cfg", 6, "cryptography", ">=42.0"),
        ("ini/setup.cfg", 7, "pyopenssl", None),
        ("inline/setup.cfg", 2, "cryptography", "==45"),
    }
    assert summary.files_scanned == 3
    assert _lookup(findings)["legacy/setup.py", "RSA-2048"].library_version == ">=3.3,<50"


def test_invalid_setup_manifests_report_sanitized_diagnostics(tmp_path):
    _file(tmp_path, "broken/setup.py", 'setup(install_requires=["syntax-error-secret"')
    _file(tmp_path, "broken/setup.cfg", "invalid-configuration-secret")
    _, summary = scan_repository(tmp_path)
    assert not summary.dependencies
    assert "broken/setup.py: dependency manifest parse failed" in summary.warnings
    assert "broken/setup.cfg: dependency manifest parse failed" in summary.warnings
    assert all("secret" not in message for message in summary.warnings)


def test_certificate_chain_der_and_private_presence(scan_target):
    original = (scan_target / "certs" / "server_rsa2048.crt").read_bytes()
    marker = b"UNIQUE_SYNTHETIC_KEY_MATERIAL"
    (scan_target / "certs" / "bundle.pem").write_bytes(
        original + b"\n-----BEGIN PRIVATE KEY-----\n" + marker +
        b"\n-----END PRIVATE KEY-----\n" + original
    )
    loaded = x509.load_pem_x509_certificate(original)
    (scan_target / "certs" / "public.der").write_bytes(
        loaded.public_bytes(serialization.Encoding.DER)
    )
    (scan_target / "certs" / "private.key").write_bytes(marker)
    findings, _ = scan_repository(scan_target)
    bundle = [item for item in findings if item.file_path == "certs/bundle.pem"]
    certs = [item for item in bundle if item.asset_type == "certificate"]
    assert len(certs) == 2
    assert certs[0].end_line < certs[1].start_line
    assert all(item.certificate.fingerprint_sha256 for item in certs)
    assert sum(item.usage_hint == "private_key_present" for item in findings) == 2
    assert _lookup(findings)["certs/public.der", "RSA-2048"].start_line == 1
    assert all(not item.code_snippet and not item.enclosing_context for item in findings if item.language == "x509")
    assert marker.decode() not in str([item.model_dump(mode="json") for item in bundle])


def test_exclude_and_yaml_alias_budget(tmp_path):
    _file(tmp_path, "ignore/readme.py", "import rsa\nrsa.newkeys(2048)\n")
    _file(tmp_path, "nested/active.py", "import rsa\nrsa.newkeys(3072)\n")
    parts = ["a0: &a0 ['noise']"]
    for index in range(1, 16):
        parts.append(f"a{index}: &a{index} [*a{index - 1}, *a{index - 1}]")
    _file(tmp_path, "aliases.yml", "\n".join(parts))
    findings, summary = scan_repository(tmp_path, exclude=("ignore/**",))
    assert [item.algorithm for item in findings] == ["RSA-3072"]
    assert any("YAML inspection limit reached" in item for item in summary.warnings)


def test_semgrep_runs_packaged_rules_outside_target_and_deduplicates(tmp_path, monkeypatch):
    target = tmp_path / "target"
    exe = tmp_path / "semgrep.exe"
    exe.touch()
    monkeypatch.setattr(semgrep_adapter.shutil, "which", lambda *args: str(exe))
    monkeypatch.setenv("OPENAI_API_KEY", "synthetic-token")
    _file(target, "auth.py", """
        from cryptography.hazmat.primitives.asymmetric import rsa
        rsa.generate_private_key(public_exponent=65537, key_size=2048)
        EMBEDDED = '''
        -----BEGIN PRIVATE KEY-----
        SYNTHETIC_SEMGREP_PRIVATE_PAYLOAD
        -----END PRIVATE KEY-----
        '''
    """)

    def fake_run(command, *, env, cwd, **kwargs):
        assert not cwd.is_relative_to(target)
        assert "OPENAI_API_KEY" not in env
        assert "--metrics=off" in command and "--disable-version-check" in command
        assert env["SEMGREP_SEND_METRICS"] == "off"
        snapshot = (cwd / "auth.py").read_text(encoding="utf-8")
        assert "SYNTHETIC_SEMGREP_PRIVATE_PAYLOAD" not in snapshot
        assert "[REDACTED_PRIVATE_KEY_BLOCK]" in snapshot
        assert snapshot.splitlines()[1].startswith("rsa.generate_private_key(")
        rules_path = Path(command[command.index("--config") + 1])
        assert rules_path.is_file()
        assert "rsa-auditor-python-rsa" in rules_path.read_text(encoding="utf-8")
        return subprocess.CompletedProcess(
            command, 0, '{"results": [{"check_id": "rsa-auditor-python-rsa", '
                        '"path": "auth.py", "start": {"line": 2}, "end": {"line": 2}}]}', "",
        )

    monkeypatch.setattr(semgrep_adapter.subprocess, "run", fake_run)
    findings, summary = scan_repository(target)
    assert not summary.semgrep_skipped
    assert [(item.algorithm, item.scanner) for item in findings] == [("RSA-2048", "python_ast")]



def test_python_ec_scopes_require_crypto_evidence(tmp_path):
    _file(tmp_path, "mixed.py", """
        from cryptography.hazmat.primitives.asymmetric import ec as elliptic
        from cryptography.hazmat.primitives.asymmetric.ec import SECP521R1 as P521

        def kex(peer):
            curve = elliptic.SECP256R1()
            key = elliptic.generate_private_key(curve)
            return key.exchange(elliptic.ECDH(), peer)

        def signature(peer, data, digest):
            key = elliptic.generate_private_key(elliptic.SECP384R1())
            return key.sign(data, algorithm=elliptic.ECDSA(digest))

        def unknown(unrelated):
            unrelated.exchange()
            return elliptic.generate_private_key(P521())

        def decoy(elliptic):
            return elliptic.generate_private_key(elliptic.SECP256K1())
    """)
    _file(tmp_path, "unrelated_exchange.py", """
        from cryptography.hazmat.primitives.asymmetric import ec

        def choose(exchange):
            exchange.exchange()
            key = ec.generate_private_key(ec.SECP256R1())
            return key
    """)
    _file(tmp_path, "ssh_kex.py", """
        from cryptography.hazmat.primitives.asymmetric import ec

        class Kex:
            curve = ec.SECP256R1()

            def start(self):
                self.key = ec.generate_private_key(self.curve)

            def finish(self, peer):
                return self.key.exchange(ec.ECDH(), peer)

        class KexP384(Kex):
            curve = ec.SECP384R1
    """)
    findings, _ = scan_repository(tmp_path)
    mixed = [item for item in findings if item.file_path == "mixed.py"]
    assert {item.algorithm for item in mixed} == {
        "ECDH-P256", "ECDH", "ECDSA-P384", "ECDSA", "EC-P521",
    }
    assert all(
        item.usage_hint == "key_exchange" for item in mixed if item.algorithm.startswith("ECDH")
    )
    assert all(
        item.usage_hint == "signature" for item in mixed if item.algorithm.startswith("ECDSA")
    )
    by_file = _lookup(findings)
    assert by_file["unrelated_exchange.py", "EC-P256"].usage_hint == "key_generation"
    assert by_file["ssh_kex.py", "ECDH-P256"].usage_hint == "key_exchange"
    assert by_file["ssh_kex.py", "ECDH-P384"].usage_hint == "key_exchange"


def test_python_alternative_key_families_and_padding_parent_roles(tmp_path):
    _file(tmp_path, "key_families.py", """
        from cryptography.hazmat.primitives.asymmetric import x448, ed448, ed25519
        from cryptography.hazmat.primitives.asymmetric import dsa, dh
        from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey as CurveKey
        from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PublicKey
        from cryptography.hazmat.primitives.asymmetric.padding import PKCS1v15 as Legacy, OAEP, PSS

        def exercise(data, encoded, rsa_key, digest):
            private = CurveKey.generate()
            their_public = X25519PublicKey.from_public_bytes(encoded)
            private.exchange(their_public)
            CurveKey.from_private_bytes(encoded)
            x448.X448PublicKey.from_public_bytes(encoded)
            x448.X448PrivateKey.from_private_bytes(encoded)
            ed25519.Ed25519PrivateKey.generate()
            ed25519.Ed25519PublicKey.from_public_bytes(encoded)
            ed448.Ed448PrivateKey.from_private_bytes(encoded)
            ed448.Ed448PublicKey.from_public_bytes(encoded)
            dsa.generate_private_key(2048)
            dsa.generate_private_key(key_size=digest.size())
            dh.generate_parameters(generator=2, key_size=3072)
            dh.generate_parameters(2, digest.size())
            rsa_key.sign(data, padding=Legacy(), algorithm=digest)
            rsa_key.verify(data, data, PSS(mgf=None, salt_length=0), digest)
            rsa_key.encrypt(data, OAEP(mgf=None, algorithm=digest, label=None))
            rsa_key.decrypt(data, Legacy())
            return digest.record(PSS(mgf=None, salt_length=0))
    """)
    findings, _ = scan_repository(tmp_path)
    role_by_algorithm = {}
    for item in findings:
        role_by_algorithm.setdefault(item.algorithm, set()).add(item.usage_hint)
    assert role_by_algorithm == {
        "X25519": {"key_exchange"}, "X448": {"key_exchange"},
        "Ed25519": {"signature"}, "Ed448": {"signature"},
        "DSA-2048": {"signature"}, "DSA": {"signature"},
        "DH-3072": {"key_exchange"}, "DH": {"key_exchange"},
        "PKCS1-v1_5": {"signature", "asymmetric_encryption"},
        "PSS": {"signature", "padding"}, "OAEP": {"asymmetric_encryption"},
    }
    assert sum(item.algorithm == "X25519" for item in findings) == 4
    assert sum(item.algorithm == "X448" for item in findings) == 2
    assert sum(item.algorithm == "Ed448" for item in findings) == 2


def test_python_ssh_key_evidence_is_not_based_on_filename_or_method_name(tmp_path):
    _file(tmp_path, "arbitrary_name.py", """
        import nacl.signing as py_signing

        class SSHKey:
            def __init__(self, data):
                self._verify = py_signing.VerifyKey(data)
                self._sign = self._parse(data)

            def _parse(self, data):
                keys = []
                keys.append(py_signing.SigningKey(data))
                return keys[0]

            def sign(self, packet):
                return self._sign.sign(packet)

            def verify(self, packet, signature):
                return self._verify.verify(packet, signature)
    """)
    _file(tmp_path, "ed25519key.py", """
        class Ed25519Key:
            def action(self, arbitrary, data):
                return arbitrary.sign(data)
    """)
    findings, _ = scan_repository(tmp_path)
    assert {item.file_path for item in findings} == {"arbitrary_name.py"}
    assert {(item.algorithm, item.usage_hint, item.library) for item in findings} == {
        ("Ed25519", "signature", "pynacl"),
    }
    assert {item.symbol_name for item in findings} == {
        "py_signing.VerifyKey", "py_signing.SigningKey", "self._sign.sign", "self._verify.verify",
    }



def test_python_pqc_variants_require_real_import_and_static_parameters(tmp_path):
    _file(tmp_path, "native.py", """
        from cryptography.hazmat.primitives.asymmetric import mlkem, mldsa
        from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM1024PublicKey as Pub1024
        from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA87PrivateKey as Sign87

        def exercise(encoded, message):
            mlkem.MLKEM512PrivateKey.generate()
            private = mlkem.MLKEM768PrivateKey.from_seed_bytes(encoded)
            private.decapsulate(encoded)
            Pub1024.from_public_bytes(encoded).encapsulate()
            mldsa.MLDSA44PrivateKey.generate()
            mldsa.MLDSA65PublicKey.from_public_bytes(encoded).verify(encoded, message)
            Sign87.generate().sign(message)

        def forged(mlkem):
            # A shadowed parameter does not resolve to the trusted import.
            return mlkem.MLKEM768PrivateKey.generate()
    """)
    _file(tmp_path, "providers.py", """
        import oqs as lib
        from dilithium_py.ml_dsa import ML_DSA_44 as PqSign
        from kyber_py.kyber import Kyber512 as OldKem
        from kyber_py.ml_kem import ML_KEM_1024
        from pqcrypto.sign import slh_dsa_shake_192s

        def oqs_key_agreement(public):
            with lib.KeyEncapsulation("ML-KEM-512") as kem:
                kem.encap_secret(public)
            lib.KeyEncapsulation("Kyber768")

        def sign(message, actual_algorithm):
            lib.Signature("ML-DSA-65")
            lib.Signature(alg_name="SLH-DSA-PURE-SHA2-128f")
            lib.Signature("ML-DSA-65-ipd")
            lib.Signature(actual_algorithm)
            PqSign.sign(b"", message)
            slh_dsa_shake_192s.generate_keypair()

        def old_and_new():
            OldKem.keygen()
            ML_KEM_1024.keygen()
            "ML-KEM-768"
    """)
    findings, _ = scan_repository(tmp_path)
    native = [finding for finding in findings if finding.file_path == "native.py"]
    assert {(finding.algorithm, finding.usage_hint) for finding in native} == {
        ("ML-KEM-512", "key_exchange"), ("ML-KEM-768", "key_exchange"),
        ("ML-KEM-1024", "key_exchange"), ("ML-DSA-44", "signature"),
        ("ML-DSA-65", "signature"), ("ML-DSA-87", "signature"),
    }
    assert all(finding.library == "cryptography" and finding.key_size is None for finding in native)
    assert all("def forged" not in finding.enclosing_context for finding in native)

    providers = [finding for finding in findings if finding.file_path == "providers.py"]
    assert {(finding.algorithm, finding.usage_hint) for finding in providers} == {
        ("ML-KEM-512", "key_exchange"), ("ML-KEM-1024", "key_exchange"),
        ("Kyber-Draft", "key_exchange"), ("ML-DSA-44", "signature"),
        ("ML-DSA-65", "signature"), ("SLH-DSA-SHA2-128f", "signature"),
        ("SLH-DSA-SHAKE-192s", "signature"), ("Dilithium-Draft", "signature"),
    }
    assert sum(finding.algorithm == "Kyber-Draft" for finding in providers) == 2
    assert any(finding.symbol_name == "kem.encap_secret" for finding in providers)


def test_python_paramiko_shaped_hybrid_has_positive_components_and_scoped_classical_use(tmp_path):
    _file(tmp_path, "protocol.py", """
        from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey

        try:
            from cryptography.hazmat.primitives.asymmetric import mlkem
        except ImportError:
            mlkem = None

        class Hybrid:
            name = "mlkem768x25519-sha256"

            def __init__(self):
                self.classical_key = None
                self.kem_key = None

            def start(self):
                self.classical_key = X25519PrivateKey.generate()
                self.kem_key = mlkem.MLKEM768PrivateKey.generate()

            def _component_exchange(self, peer):
                peer_key = X25519PublicKey.from_public_bytes(peer)
                return self.classical_key.exchange(peer_key)

            def finish(self, ct, peer, combine):
                pq = self.kem_key.decapsulate(ct)
                classic = self._component_exchange(peer)
                return combine(pq + classic)

            def independent_legacy(self, peer_key):
                legacy_key = X25519PrivateKey.generate()
                return legacy_key.exchange(peer_key)

        class UnrelatedLegacy:
            def do_exchange(self):
                return X25519PrivateKey.generate()

        class UnrelatedPq:
            def do_kem(self):
                return mlkem.MLKEM1024PrivateKey.generate()
    """)
    findings, _ = scan_repository(tmp_path)
    by_symbol = {}
    for finding in findings:
        by_symbol.setdefault(finding.symbol_name, set()).add(finding.algorithm)
    assert by_symbol["X25519PublicKey.from_public_bytes"] == {"X25519MLKEM768"}
    assert by_symbol["self.classical_key.exchange"] == {"X25519MLKEM768"}
    assert by_symbol["mlkem.MLKEM768PrivateKey.generate"] == {"ML-KEM-768"}
    assert by_symbol["self.kem_key.decapsulate"] == {"ML-KEM-768"}
    assert by_symbol["legacy_key.exchange"] == {"X25519"}
    assert by_symbol["X25519PrivateKey.generate"] == {"X25519", "X25519MLKEM768"}
    assert by_symbol["mlkem.MLKEM1024PrivateKey.generate"] == {"ML-KEM-1024"}
    assert all(finding.usage_hint == "key_exchange" for finding in findings)


def test_python_hybrid_does_not_merge_mutually_exclusive_branches_or_draft_kyber(tmp_path):
    _file(tmp_path, "choices.py", """
        import oqs
        from cryptography.hazmat.primitives.asymmetric import ec
        from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

        def genuine_hybrid(peer, encode):
            key = ec.generate_private_key(ec.SECP256R1())
            classical = key.exchange(ec.ECDH(), peer)
            modern = oqs.KeyEncapsulation("ML-KEM-1024")
            return encode(classical, modern)

        def either_only(negotiated):
            if negotiated == "modern":
                return oqs.KeyEncapsulation("ML-KEM-768")
            else:
                return X25519PrivateKey.generate()

        def old_pair():
            return X25519PrivateKey.generate(), oqs.KeyEncapsulation("Kyber768")
    """)
    findings, _ = scan_repository(tmp_path)
    assert {f.algorithm for f in findings} == {
        "ECDH-ML-KEM-1024", "ML-KEM-1024", "ML-KEM-768", "X25519", "Kyber-Draft",
    }
    assert sum(f.algorithm == "ECDH-ML-KEM-1024" for f in findings) == 2
    assert sum(f.algorithm == "X25519" for f in findings) == 2



def test_python_module_hybrid_label_cannot_join_independent_functions(tmp_path):
    _file(tmp_path, "independent.py", """
        import oqs
        from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

        HYBRID_GROUP = "mlkem768x25519-sha256"

        def legacy_only(peer):
            return X25519PrivateKey.generate().exchange(peer)

        def modern_only():
            return oqs.KeyEncapsulation("ML-KEM-768")
    """)
    findings, _ = scan_repository(tmp_path)
    assert {finding.algorithm for finding in findings} == {"X25519", "ML-KEM-768"}


def test_python_hybrid_preserves_early_return_and_exception_failovers(tmp_path):
    _file(tmp_path, "fallbacks.py", """
        import oqs
        from cryptography.exceptions import UnsupportedAlgorithm
        from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

        def branch_return(modern, peer):
            if modern:
                return oqs.KeyEncapsulation("ML-KEM-768")
            return X25519PrivateKey.generate().exchange(peer)

        def branch_else_return(modern, peer):
            if not modern:
                pass
            else:
                return oqs.KeyEncapsulation("ML-KEM-768")
            return X25519PrivateKey.generate().exchange(peer)

        def exception_return(peer):
            try:
                return oqs.KeyEncapsulation("ML-KEM-768")
            except UnsupportedAlgorithm:
                return X25519PrivateKey.generate().exchange(peer)

        def exception_fallthrough(peer):
            try:
                return oqs.KeyEncapsulation("ML-KEM-768")
            except UnsupportedAlgorithm:
                pass
            return X25519PrivateKey.generate().exchange(peer)

        def exception_guard(peer):
            try:
                kem = oqs.KeyEncapsulation("ML-KEM-768")
            except UnsupportedAlgorithm:
                return X25519PrivateKey.generate().exchange(peer)
            return kem
    """)
    findings, _ = scan_repository(tmp_path)
    assert sum(finding.algorithm == "ML-KEM-768" for finding in findings) == 5
    assert sum(finding.algorithm == "X25519" for finding in findings) == 10
    assert {finding.algorithm for finding in findings} == {"X25519", "ML-KEM-768"}
