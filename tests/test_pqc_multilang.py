"""Verify recognized standardized sets in Go, JCA/Bouncy Castle and OpenSSL."""

from pathlib import Path
from textwrap import dedent

import pytest

from rsa_auditor.cbom import build_cbom, validate_cbom
from rsa_auditor.scanners import base
from rsa_auditor.scanners.go_scanner import GoScanner
from rsa_auditor.scanners.java_c_scanner import JavaCScanner
from rsa_auditor.scanners.orchestrator import scan_repository


@pytest.mark.parametrize("fallback", [False, True], ids=["configured-parser", "forced-fallback"])
def test_go_key_generation_uses_local_certificate_evidence(tmp_path, monkeypatch, fallback):
    if fallback:
        monkeypatch.setattr(base, "_tree_parser", lambda _language: None)
    path = tmp_path / "cert.go"
    source = base.Source(path, "cert.go", """
package cert
import (
    "crypto/rsa"
    certlib "crypto/x509"
)
func makeKey() { rsa.GenerateKey(random, 2048) }
func request() { certlib.CreateCertificateRequest(random, template, key) }
""")
    finding, = GoScanner().scan(source).findings
    assert (finding.algorithm, finding.usage_hint, finding.confidence) == ("RSA-2048", "signature", "medium")


def test_go_package_usage_does_not_use_test_or_conflicting_evidence(tmp_path):
    generator = """
package sample
import (
    "crypto/rsa"
    "crypto/ecdsa"
    "crypto/elliptic"
)
func keys() {
    rsa.GenerateKey(random, 2048)
    ecdsa.GenerateKey(elliptic.P256(), random)
}
"""
    certificate = """
package sample
import transport "crypto/tls"
func cert() { transport.X509KeyPair(certPEM, keyPEM) }
"""
    for group in ("production", "isolated", "conflicting", "other-package", "other-directory"):
        directory = tmp_path / group
        directory.mkdir()
        (directory / "keys.go").write_text(generator, encoding="utf-8")
    (tmp_path / "production/cert.go").write_text(certificate, encoding="utf-8")
    (tmp_path / "isolated/cert_test.go").write_text(certificate, encoding="utf-8")
    (tmp_path / "conflicting/cert.go").write_text(certificate, encoding="utf-8")
    (tmp_path / "conflicting/encrypt.go").write_text(
        'package sample\nimport "crypto/rsa"\nfunc encrypt() { rsa.EncryptOAEP(hash, random, public, data, nil) }\n',
        encoding="utf-8",
    )
    (tmp_path / "other-package/cert.go").write_text(
        certificate.replace("package sample", "package different"), encoding="utf-8",
    )
    (tmp_path / "other-directory/cert.go").write_text(
        f"package sample\nvar fake = `{certificate}`\n", encoding="utf-8",
    )

    findings, _ = scan_repository(tmp_path)
    usage = {
        (item.file_path, item.algorithm): item.usage_hint
        for item in findings if item.symbol_name.endswith(".GenerateKey")
    }
    assert usage["production/keys.go", "RSA-2048"] == "signature"
    assert usage["production/keys.go", "ECDSA-P256"] == "signature"
    assert usage["conflicting/keys.go", "RSA-2048"] == "key_generation"
    assert usage["conflicting/keys.go", "ECDSA-P256"] == "signature"
    for group in ("isolated", "other-package", "other-directory"):
        assert usage[f"{group}/keys.go", "RSA-2048"] == "key_generation"
        assert usage[f"{group}/keys.go", "ECDSA-P256"] == "key_generation"


def _scan(scanner, name, code, language, fallback, monkeypatch):
    expects_tree_sitter = not fallback and base._tree_parser(language) is not None
    if fallback:
        monkeypatch.setattr(base, "_tree_parser", lambda _language: None)
    result = scanner.scan(base.Source(Path(name), name, dedent(code).strip() + "\n"))
    assert result.parser_mode == ("tree_sitter" if expects_tree_sitter else "regex_fallback")
    assert all(finding.asset_type == "algorithm" for finding in result.findings)
    assert all(finding.key_size is None for finding in result.findings if finding.algorithm.startswith(("ML-", "SLH-")))
    assert not validate_cbom(build_cbom(result.findings, target_name=name))
    return result.findings


@pytest.mark.parametrize("fallback", [False, True], ids=["configured-parser", "forced-fallback"])
def test_go_standard_mlkem_and_tls_groups(monkeypatch, fallback):
    findings = _scan(GoScanner(), "handshake.go", '''
        package inventory
        import (
            k "crypto/mlkem"
            "crypto/tls"
        )

        func inventory(seed, encapsulation []byte) {
            _, _ = k.GenerateKey768()
            _, _ = k.GenerateKey1024()
            _, _ = k.NewEncapsulationKey768(encapsulation)
            _, _ = k.NewEncapsulationKey1024(encapsulation)
            _, _ = k.NewDecapsulationKey768(seed)
            _, _ = k.NewDecapsulationKey1024(seed)
            _ = tls.Config{CurvePreferences: []tls.CurveID{
                tls.X25519MLKEM768,
                tls.SecP256r1MLKEM768,
            }}
            // k.GenerateKey768() is not executable.
            _ = "k.GenerateKey1024()"
            _ = k.GenerateKey512()
            _ = helper.GenerateKey768()
        }
    ''', "go", fallback, monkeypatch)

    kem = [item for item in findings if item.library == "crypto/mlkem"]
    assert {(item.symbol_name, item.algorithm) for item in kem} == {
        (f"k.{name}{size}", f"ML-KEM-{size}")
        for name in ("GenerateKey", "NewEncapsulationKey", "NewDecapsulationKey")
        for size in (768, 1024)
    }
    tls = [item for item in findings if item.library == "crypto/tls"]
    assert {item.algorithm for item in tls} == {"X25519MLKEM768", "SecP256r1MLKEM768"}
    assert all(item.usage_hint == "key_exchange" for item in findings)
    assert len(findings) == 8


@pytest.mark.parametrize("fallback", [False, True], ids=["configured-parser", "forced-fallback"])
def test_go_dot_import_requires_unqualified_mlkem_api(monkeypatch, fallback):
    findings = _scan(GoScanner(), "encapsulation.go", '''
        package inventory
        import . "crypto/mlkem"
        func inventory(in []byte) {
            _, _ = NewEncapsulationKey768(in)
            _ = unrelated.NewEncapsulationKey1024(in)
        }
    ''', "go", fallback, monkeypatch)
    assert [(one.symbol_name, one.algorithm) for one in findings] == [
        ("NewEncapsulationKey768", "ML-KEM-768"),
    ]


@pytest.mark.parametrize("fallback", [False, True], ids=["configured-parser", "forced-fallback"])
def test_java_standard_names_and_parameter_spec_forms(monkeypatch, fallback):
    findings = _scan(JavaCScanner(), "Algorithms.java", '''
        import java.security.KeyPairGenerator;
        import java.security.Signature;
        import java.security.spec.NamedParameterSpec;
        import org.bouncycastle.jcajce.spec.MLKEMParameterSpec;
        import org.bouncycastle.jcajce.spec.MLDSAParameterSpec;
        import static org.bouncycastle.jcajce.spec.MLKEMParameterSpec.ml_kem_512;
        class Algorithms {
            void inventory() throws Exception {
                KeyPairGenerator.getInstance("ML-KEM");
                KeyPairGenerator.getInstance("mlkem-512", "BC");
                KeyPairGenerator.getInstance("ML-DSA");
                KeyPairGenerator.getInstance("ML_DSA_44", "BC");
                KeyPairGenerator.getInstance("SLH-DSA");
                KeyPairGenerator.getInstance("SLH-DSA-SHAKE-192f", "BC");
                Signature.getInstance("ML-DSA-87", "BC");
                consume(MLKEMParameterSpec.ml_kem_768);
                consume(MLKEMParameterSpec.fromName("ML-KEM-1024"));
                consume(MLDSAParameterSpec.ml_dsa_65);
                consume(MLDSAParameterSpec.fromName("ML-DSA-87"));
                consume(MLDSAParameterSpec.ml_dsa_44_with_sha512);
                consume(NamedParameterSpec.ML_KEM_1024);
                consume(new NamedParameterSpec("ML_DSA_65"));
                KeyPairGenerator.getInstance("Kyber768", "BC");
                KeyPairGenerator.getInstance("Dilithium3", "BC");
                // KeyPairGenerator.getInstance("SLH-DSA-SHA2-256s");
                String fake = "KeyPairGenerator.getInstance(\\"SLH-DSA-SHA2-256s\\")";
                KeyPairGenerator.getInstance("ML-DSA-768");
                consume(MLDSAParameterSpec.fromName("ML-KEM-512"));
            }
        }
    ''', "java", fallback, monkeypatch)
    actual = {(item.symbol_name, item.algorithm, item.usage_hint) for item in findings}
    assert actual == {
        ("KeyPairGenerator.getInstance", "ML-KEM", "key_exchange"),
        ("KeyPairGenerator.getInstance", "ML-KEM-512", "key_exchange"),
        ("KeyPairGenerator.getInstance", "ML-DSA", "signature"),
        ("KeyPairGenerator.getInstance", "ML-DSA-44", "signature"),
        ("KeyPairGenerator.getInstance", "SLH-DSA", "signature"),
        ("KeyPairGenerator.getInstance", "SLH-DSA-SHAKE-192f", "signature"),
        ("Signature.getInstance", "ML-DSA-87", "signature"),
        ("MLKEMParameterSpec.ml_kem_768", "ML-KEM-768", "key_exchange"),
        ("MLKEMParameterSpec.fromName", "ML-KEM-1024", "key_exchange"),
        ("MLDSAParameterSpec.ml_dsa_65", "ML-DSA-65", "signature"),
        ("MLDSAParameterSpec.fromName", "ML-DSA-87", "signature"),
        ("MLDSAParameterSpec.ml_dsa_44_with_sha512", "ML-DSA-44", "signature"),
        ("NamedParameterSpec.ML_KEM_1024", "ML-KEM-1024", "key_exchange"),
        ("NamedParameterSpec", "ML-DSA-65", "signature"),
        ("KeyPairGenerator.getInstance", "Kyber-Draft", "key_generation"),
        ("KeyPairGenerator.getInstance", "Dilithium-Draft", "key_generation"),
    }
    assert len(findings) == len(actual)
    assert all(item.library == "bouncycastle" for item in findings if item.symbol_name.startswith("ML"))
    assert all(item.library == "JCA" for item in findings if item.symbol_name.startswith("NamedParameterSpec"))


@pytest.mark.parametrize("extension, language", [("c", "c"), ("cpp", "cpp")])
@pytest.mark.parametrize("fallback", [False, True], ids=["configured-parser", "forced-fallback"])
def test_openssl_pqc_literals_and_tls_groups(monkeypatch, extension, language, fallback):
    findings = _scan(JavaCScanner(), f"crypto.{extension}", '''
        #include <openssl/evp.h>
        #include <openssl/ssl.h>
        void inventory(void) {
            EVP_PKEY_Q_keygen(ctx, property("x,y"), "ML-KEM-512");
            EVP_PKEY_CTX_new_from_name(context(1, 2), "ML-KEM-768", props);
            EVP_PKEY_Q_keygen(ctx, NULL, "ML-KEM-1024");
            EVP_PKEY_CTX_new_from_name(ctx, "ML-DSA-44", "fips=yes");
            EVP_PKEY_Q_keygen(ctx, NULL, "ML-DSA-65");
            EVP_PKEY_CTX_new_from_name(ctx, "ML-DSA-87", NULL);
            EVP_PKEY_Q_keygen(ctx, NULL, "SLH-DSA-SHA2-128f");
            EVP_PKEY_CTX_new_from_name(ctx, "SLH-DSA-SHAKE-256s", NULL);
            SSL_CTX_set1_groups_list(ssl, "*X25519MLKEM768/P-256:SecP256r1MLKEM768");
            // EVP_PKEY_Q_keygen(ctx, NULL, "ML-DSA-44");
            const char *fake = "EVP_PKEY_CTX_new_from_name(ctx, \\"ML-DSA-44\\", NULL)";
            EVP_PKEY_Q_keygen(ctx, "ML-KEM-512", name_variable);
            EVP_PKEY_CTX_new_from_name(ctx, "ML-KEM-256", NULL);
            EVP_PKEY_CTX_new_from_name(ctx, "ML-KEM-768" "+suffix", NULL);
        }
    ''', language, fallback, monkeypatch)
    actual = {(item.symbol_name, item.algorithm, item.usage_hint) for item in findings}
    assert actual == {
        ("EVP_PKEY_Q_keygen", "ML-KEM-512", "key_exchange"),
        ("EVP_PKEY_CTX_new_from_name", "ML-KEM-768", "key_exchange"),
        ("EVP_PKEY_Q_keygen", "ML-KEM-1024", "key_exchange"),
        ("EVP_PKEY_CTX_new_from_name", "ML-DSA-44", "signature"),
        ("EVP_PKEY_Q_keygen", "ML-DSA-65", "signature"),
        ("EVP_PKEY_CTX_new_from_name", "ML-DSA-87", "signature"),
        ("EVP_PKEY_Q_keygen", "SLH-DSA-SHA2-128f", "signature"),
        ("EVP_PKEY_CTX_new_from_name", "SLH-DSA-SHAKE-256s", "signature"),
        ("SSL_CTX_set1_groups_list", "X25519MLKEM768", "key_exchange"),
        ("SSL_CTX_set1_groups_list", "ECDH-P256", "key_exchange"),
        ("SSL_CTX_set1_groups_list", "SecP256r1MLKEM768", "key_exchange"),
    }
    assert len(findings) == len(actual)
    assert all(item.library == "openssl" and item.language == language for item in findings)
