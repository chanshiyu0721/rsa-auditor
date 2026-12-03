"""Classify inventory names consistently across audits, CBOMs and comparisons."""

import re

PQC_LEVELS = {
    "ML-KEM-512": 1,
    "ML-KEM-768": 3,
    "ML-KEM-1024": 5,
    "ML-DSA-44": 2,
    "ML-DSA-65": 3,
    "ML-DSA-87": 5,
    # FIPS 205, Table 2. Both hash families and both variants use these levels.
    **{
        f"SLH-DSA-{hash_family}-{size}{variant}": level
        for hash_family in ("SHA2", "SHAKE")
        for size, level in ((128, 1), (192, 3), (256, 5))
        for variant in ("S", "F")
    },
}

CLASSICAL_PUBLIC_KEY = re.compile(
    r"^(?:(?P<agreement>ECDH|DH|X25519|X448)|(?P<signature>RSASSA|ECDSA|DSA|SCHNORR|ED25519|ED448)"
    r"|RSA|EC|SECP\d+[KR]\d+|PRIME256V1|P-?(?:224|256|384|521))(?:$|[- _/])"
    r"|(?P<signature_alias>with(?:RSA|ECDSA|DSA)(?:Encryption)?$)",
    re.I,
)
_HYBRID_GROUP = re.compile(
    r"(?:X25519|X448|SECP256R1|SECP384R1)MLKEM(?:512|768|1024)"
    r"|ECDH-ML-KEM(?:-(?:512|768|1024))?"
    r"|MLKEM768X25519-SHA256",
)
_RSA_PADDING = frozenset({"OAEP", "PSS", "PKCS1V15", "PKCS#1-V1.5", "PKCS1-V1.5", "PKCS1-V1_5"})


def pqc_primitive(name: str) -> str | None:
    normalized = name.upper()
    if normalized in PQC_LEVELS or normalized in {"ML-KEM", "ML-DSA", "SLH-DSA"}:
        return "kem" if normalized.startswith("ML-KEM") else "signature"
    if _HYBRID_GROUP.fullmatch(normalized):
        return "key-agree"
    return None


def is_pqc_algorithm(name: str) -> bool:
    return pqc_primitive(name) is not None


def is_classical_public_key(name: str) -> bool:
    return not is_pqc_algorithm(name) and CLASSICAL_PUBLIC_KEY.search(name) is not None


def is_classical_audit_asset(name: str, role: str) -> bool:
    return is_classical_public_key(name) or (
        role in {"digital_signature", "asymmetric_encryption"} and name.upper() in _RSA_PADDING
    )
