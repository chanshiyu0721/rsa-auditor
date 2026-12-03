"""Static Node, JWT, Web3, and npm dependency coverage for JavaScript and TypeScript."""

from __future__ import annotations

from pathlib import Path
from textwrap import dedent

import pytest

from rsa_auditor.auditor.rules import rule_audit
from rsa_auditor.scanners import base
from rsa_auditor.scanners.orchestrator import scan_repository


def _source(root: Path, relative: str, code: str) -> None:
    path = root / relative
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(dedent(code).lstrip("\n"), encoding="utf-8")


@pytest.mark.parametrize("fallback", [False, True])
def test_node_crypto_key_families_calls_sizes_and_padding_roles(tmp_path, monkeypatch, fallback):
    if fallback:
        monkeypatch.setattr(base, "_tree_parser", lambda _: None)
    _source(tmp_path, "node.cjs", """
        const node = require("crypto");
        const { generateKeyPair: make, generateKeyPairSync: makeSync, constants: C } = require("node:crypto");
        const { RSA_PKCS1_PADDING: pad } = C;
        make("rsa", { modulusLength: 3072 }, callback);
        makeSync("dsa", { modulusLength: 2048, divisorLength: 256 });
        node.generateKeyPairSync("ec", { namedCurve: "prime256v1" });
        node.generateKeyPairSync("ed25519");
        require("node:crypto").generateKeyPairSync("x25519");
        node.createECDH("secp384r1");
        const signer = node.createSign("RSA-SHA384");
        signer.sign({ key, padding: C.RSA_PKCS1_PADDING });
        node.createVerify("sha256").verify({ key, padding: pad }, signature);
        node.publicEncrypt({ key, padding: C.RSA_PKCS1_PADDING }, message);
        exportPolicy(C.RSA_PKCS1_PADDING);
    """)
    findings, summary = scan_repository(tmp_path)
    pairs = {(finding.algorithm, finding.usage_hint) for finding in findings}
    assert pairs == {
        ("RSA-3072", "key_generation"), ("DSA-2048", "signature"), ("EC-P256", "key_generation"),
        ("Ed25519", "signature"), ("X25519", "key_exchange"), ("ECDH-P384", "key_exchange"),
        ("SHA384withRSA", "signature"), ("DigitalSignature-SHA-256", "signature"),
        ("PKCS1-v1_5", "signature"), ("PKCS1-v1_5", "asymmetric_encryption"),
        ("PKCS1-v1_5", "padding"),
    }
    padding = [finding for finding in findings if finding.algorithm == "PKCS1-v1_5"]
    assert [(f.start_line, f.usage_hint) for f in padding] == [
        (11, "signature"), (12, "signature"), (13, "asymmetric_encryption"), (14, "padding"),
    ]
    assert all(finding.library == "node:crypto" and finding.language == "javascript" for finding in findings)
    parser_mode = "tree_sitter" if base._tree_parser("javascript") is not None else "regex_fallback"
    assert summary.parser_modes[parser_mode] == 1


@pytest.mark.parametrize("fallback", [False, True])
def test_jwt_es_and_rs_selectors_need_trusted_aliases_and_literal_options(tmp_path, monkeypatch, fallback):
    if fallback:
        monkeypatch.setattr(base, "_tree_parser", lambda _: None)
    _source(tmp_path, "auth.ts", """
        import * as jwt from "jsonwebtoken";
        import { SignJWT as JWTBuilder, jwtVerify as joseVerify, generateKeyPair as keyPair } from "jose";
        import type { SignJWT as TypeOnly } from "jose";
        import alternate from "some-auth-plugin";

        export async function issue(message: Record<string, unknown>, key: unknown) {
            jwt.sign(message, key, { algorithm: "RS256" });
            jwt.verify(message, key, { algorithms: ["RS384", "RS512", "ES256K"] });
            await new JWTBuilder(message).setIssuedAt().setProtectedHeader({ alg: "ES256" }).sign(key);
            const builder = new JWTBuilder(message);
            builder.setProtectedHeader({ alg: "ES256K" });
            joseVerify(message, key, { algorithms: ["RS512"] });
            keyPair("RS256");

            jwt.decode(message, { algorithm: "ES256K" });
            alternate.sign(message, key, { algorithm: "ES256K" });
            jwt.sign(message, key, { algorithm: dynamicName });
            new TypeOnly(message).setProtectedHeader({ alg: "ES256K" });
        }
        const fake = (jwt: unknown) => jwt.sign({}, null, { algorithm: "RS512" });
        function decoy(jwt: unknown) {
            return jwt.verify({}, null, { algorithms: ["RS384"] });
        }
    """)
    findings, summary = scan_repository(tmp_path)
    algorithms = {(f.library, f.algorithm, f.symbol_name.rsplit(" ", 1)[-1]) for f in findings}
    assert algorithms == {
        ("jsonwebtoken", "RSA-RS256", "[RS256]"), ("jsonwebtoken", "RSA-RS384", "[RS384]"),
        ("jsonwebtoken", "RSA-RS512", "[RS512]"), ("jsonwebtoken", "ECDSA-secp256k1", "[ES256K]"),
        ("jose", "ECDSA-P256", "[ES256]"), ("jose", "ECDSA-secp256k1", "[ES256K]"),
        ("jose", "RSA-RS512", "[RS512]"), ("jose", "RSA-RS256", "[RS256]"),
    }
    assert len(findings) == 8
    assert all(f.usage_hint == "signature" and f.language == "typescript" and 6 <= f.start_line <= 13 for f in findings)
    parser_mode = "tree_sitter" if base._tree_parser("typescript") is not None else "regex_fallback"
    assert summary.parser_modes[parser_mode] == 1


def test_js_ts_web3_and_package_manifest_evidence(tmp_path):
    _source(tmp_path, "package.json", """
        {
          "name": "sample",
          "metadata": {
            "dependencies": {"ethers": "9.9.9"}
          },
          "dependencies": {
            "ethers": "^6.15.0",
            "viem": ">=2.0.0 <3.0.0",
            "unrelated": "3.0.0"
          },
          "devDependencies": {
            "@noble/secp256k1": "3.0.0",
            "secp256k1": "workspace:*"
          }
        }
    """)
    _source(tmp_path, "web3.mts", """
        import { ethers as eth } from "ethers";
        import { privateKeyToAccount as accountFor } from "viem/accounts";
        import { sign as nobleSign } from "@noble/secp256k1";
        import secp from "secp256k1";

        export async function signWalletMessage(key: Uint8Array, data: Uint8Array) {
            const wallet = new eth.Wallet(key);
            const signer = accountFor(key);
            nobleSign(data, key);
            secp.ecdsaSign(data, key);
            wallet.signMessage(data);
            signer.signMessage({ message: { raw: data } });
        }
    """)
    findings, summary = scan_repository(tmp_path)
    assert set(summary.parser_modes).issubset({"tree_sitter", "regex_fallback", "dependency_manifest"})
    assert summary.files_scanned == 2
    assert [(x.library, x.version, x.start_line, x.definition) for x in summary.dependencies] == [
        ("ethers", "^6.15.0", 7, "npm_dependency"),
        ("viem", ">=2.0.0 <3.0.0", 8, "npm_dependency"),
        ("@noble/secp256k1", "3.0.0", 12, "npm_dev_dependency"),
        ("secp256k1", None, 13, "npm_dev_dependency"),
    ]
    assert len(findings) == 6
    assert {f.algorithm for f in findings} == {"ECDSA-secp256k1"}
    assert {f.library: f.library_version for f in findings} == {
        "ethers": "^6.15.0", "viem": ">=2.0.0 <3.0.0",
        "@noble/secp256k1": "3.0.0", "secp256k1": None,
    }
    for finding in findings:
        audit = rule_audit(finding, context=f"{finding.code_snippet}\n{finding.enclosing_context}")
        assert audit.recommended_action == "ProtocolLockedManualReview"
        assert audit.crypto_role == "digital_signature"


def test_js_lexical_fallback_avoids_comments_strings_regex_and_shadowing(tmp_path, monkeypatch):
    monkeypatch.setattr(base, "_tree_parser", lambda _: None)
    _source(tmp_path, "decoys.js", """
        import * as node from 'node:crypto';
        // node.generateKeyPairSync('rsa', {modulusLength: 1024})
        /* require('node:crypto').generateKeyPair('rsa', {modulusLength: 1024}) */
        const demo = "node.generateKeyPairSync('rsa', {modulusLength: 1024})";
        const pattern = /node.generateKeyPairSync('rsa', {modulusLength: 1024})/;
        function local(node) {
            node.generateKeyPairSync('rsa', {modulusLength: 1024});
        }
        function embedded(require) {
            require('crypto').generateKeyPairSync('rsa', {modulusLength: 1024});
        }
        const wrapper = (node) => node.generateKeyPairSync('rsa', {modulusLength: 1024});
        const typed = require('./node');
        typed.generateKeyPairSync('rsa', {modulusLength: 1024});
        node.generateKeyPairSync('rsa', {modulusLength: 4096});
    """)
    findings, summary = scan_repository(tmp_path)
    assert summary.parser_modes["regex_fallback"] == 1
    assert [(f.algorithm, f.start_line, f.symbol_name) for f in findings] == [
        ("RSA-4096", 15, "node.generateKeyPairSync"),
    ]


def test_bundled_js_ts_fixture_keeps_expected_raw_evidence(scan_target):
    findings, summary = scan_repository(scan_target)
    js_findings = [f for f in findings if f.file_path.startswith("js_service/")]
    assert len(js_findings) == 9
    assert {(f.file_path, f.algorithm) for f in js_findings} == {
        ("js_service/auth.mjs", "RSA-2048"),
        ("js_service/auth.mjs", "SHA256withRSA"),
        ("js_service/auth.mjs", "PKCS1-v1_5"),
        ("js_service/auth.mjs", "RSA-RS256"),
        ("js_service/wallet.mts", "ECDSA-secp256k1"),
    }
    assert len([dependency for dependency in summary.dependencies if dependency.file_path == "js_service/package.json"]) == 4
