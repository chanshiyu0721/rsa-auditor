"""Java/JCA and C/C++ OpenSSL discovery."""

from __future__ import annotations

from pathlib import Path
import re

from .base import (
    BaseScanner, ScanResult, Source, c_like_source, code_only,
    curve_parameters, occurrence, tls_curve_evidence,
)


_JAVA_API = re.compile(
    r'\b(?:(KeyPairGenerator|Signature)\s*\.\s*getInstance\s*\(|'
    r'new\s+(ECGenParameterSpec|NamedParameterSpec)\s*\()\s*"([^"\r\n]+)"'
)
_JAVA_DRAFT = re.compile(
    r'\b(?:Kyber(?:KeyPairGenerator|KeyGenerationParameters|Parameters)|'
    r'Dilithium(?:KeyPairGenerator|KeyGenerationParameters|Parameters|Signer))\b'
)
_JAVA_PQC_SPEC_NAME = re.compile(
    r'\b(MLKEMParameterSpec|MLDSAParameterSpec)\s*\.\s*fromName\s*\(\s*"([^"\r\n]+)"\s*\)'
)
_JAVA_PQC_SPEC_CONSTANT = re.compile(
    r"\b(MLKEMParameterSpec|MLDSAParameterSpec|NamedParameterSpec)\s*\.\s*([A-Za-z_]\w*)"
)
_JAVA_SPEC_FAMILIES = {"MLKEMParameterSpec": "ML-KEM", "MLDSAParameterSpec": "ML-DSA"}
_C_API = re.compile(
    r"\b(RSA_generate_key_ex|RSA_generate_key|RSA_new|EVP_PKEY_RSA|"
    r"EC_KEY_new_by_curve_name|EVP_PKEY_Q_keygen|EVP_PKEY_CTX_new_from_name|"
    r"SSL_CTX_set1_curves_list|SSL_CTX_set1_groups_list|"
    r"SSL_CTX_set_cipher_list|SSL_CTX_set_ciphersuites)\b"
)
_DRAFT_ALGORITHMS = {"kyber": "Kyber-Draft", "dilithium": "Dilithium-Draft"}
_PQC_FAMILIES = {"ML-KEM", "ML-DSA", "SLH-DSA"}
_ML_KEM = re.compile(r"mlkem(512|768|1024)?")
_ML_DSA = re.compile(r"mldsa(?:(44|65|87)(withsha512)?)?")
_SLH_DSA = re.compile(r"slhdsa(?:(sha2|shake)(128|192|256)(s|f))?")
_C_PQC_API_ARG = {"EVP_PKEY_Q_keygen": 2, "EVP_PKEY_CTX_new_from_name": 1}


def _pqc_algorithm(value: str, *, allow_prehash: bool = False) -> tuple[str, str] | None:
    """Recognize only standardized families and defined parameter sets."""
    compact = re.sub(r"[-_\s]+", "", value.casefold())
    if match := _ML_KEM.fullmatch(compact):
        return ("ML-KEM" + (f"-{match[1]}" if match[1] else ""), "key_exchange")
    if (match := _ML_DSA.fullmatch(compact)) and (allow_prehash or not match[2]):
        # The API symbol preserves a prehash alias; the asset uses its standard parameter set.
        return ("ML-DSA" + (f"-{match[1]}" if match[1] else ""), "signature")
    if match := _SLH_DSA.fullmatch(compact):
        parameter = f"-{match[1].upper()}-{match[2]}{match[3]}" if match[1] else ""
        return "SLH-DSA" + parameter, "signature"
    return None


def _c_argument_string(code: str, source: str, wanted: int) -> str | None:
    """Read a literal call argument without treating nested commas as separators."""
    argument_list = re.match(r"\s*\(", code)
    if not argument_list:
        return None
    closers = [")"]
    pairs = {"(": ")", "[": "]", "{": "}"}
    argument = 0
    start = argument_list.end()
    for index in range(start, len(code)):
        token = code[index]
        if len(closers) == 1 and token in {",", ")"}:
            if argument == wanted:
                match = re.fullmatch(r'\s*"([^"\\\r\n]+)"\s*', source[start:index])
                return match[1] if match else None
            if token == ")":
                return None
            argument += 1
            start = index + 1
        elif token in pairs:
            closers.append(pairs[token])
        elif token == closers[-1]:
            closers.pop()
    return None


def _java_key_size(text: str, start: int, end: int) -> int | None:
    prefix = text[max(0, start - 140):start]
    receiver = re.search(r"\b([A-Za-z_$][\w$]*)\s*=\s*$", prefix)
    if not receiver:
        return None
    name = re.escape(receiver[1])
    tail = text[end:end + 2000]
    context_end = re.search(r"(?m)^\s*}\s*$|\b" + name + r"\s*=(?!=)", tail)
    if context_end:
        tail = tail[:context_end.start()]
    init = re.search(r"\b" + name + r"\s*\.\s*initialize\s*\(\s*(\d{1,9})(?=\s*[,)])", tail)
    return (int(init[1]) or None) if init else None


def _draft(value: str) -> str | None:
    for family, name in _DRAFT_ALGORITHMS.items():
        if value.casefold().startswith(family):
            return name
    return None


class JavaCScanner(BaseScanner):
    def supports(self, path: Path) -> bool:
        return path.suffix.casefold() in {".java", ".c", ".h", ".cxx", ".cc", ".cpp", ".hpp", ".hh"}

    def scan(self, source: Source) -> ScanResult:
        suffix = source.path.suffix.casefold()
        if suffix == ".java":
            return self._java(source)
        return self._c(source, "c" if suffix in {".c", ".h"} else "cpp")

    def _java(self, source: Source) -> ScanResult:
        parsed = c_like_source(source, "java")
        code = code_only(parsed.text)
        result = ScanResult(parser_mode=parsed.mode, parse_failed=parsed.parse_failed)
        has_bc = bool(re.search(r"\b(?:org\s*\.\s*bouncycastle|BouncyCastleProvider)\b", code))
        for match in _JAVA_API.finditer(parsed.text):
            if code[match.start()] == " " or not parsed.has_structure(
                match.start(), "method_invocation", "object_creation_expression",
            ):
                continue
            kind = match[1] or match[2]
            value = match[3].strip()
            draft = _draft(value) if kind in {"KeyPairGenerator", "Signature"} else None
            pqc = _pqc_algorithm(value, allow_prehash=True)
            provider_args = parsed.text[match.end():match.end() + 60].split(")", 1)[0]
            bc_provider = has_bc or bool(re.match(r'\s*,\s*"BC(?:PQC)?"', provider_args))
            library = "bouncycastle" if bc_provider and kind != "NamedParameterSpec" else "JCA"
            bits = None
            curve = None
            if draft:
                algorithm = draft
                usage = "signature" if kind == "Signature" else "key_generation"
            elif pqc and (
                kind == "KeyPairGenerator"
                or kind == "Signature" and pqc[1] == "signature"
                or kind == "NamedParameterSpec" and pqc[0] not in _PQC_FAMILIES
            ):
                algorithm, usage = pqc
            elif kind == "KeyPairGenerator" and value.upper() == "RSA":
                bits = _java_key_size(code, match.start(), match.end())
                algorithm = f"RSA-{bits}" if bits else "RSA"
                usage = "key_generation"
            elif kind == "KeyPairGenerator" and value.upper() in {"EC", "ECDSA", "ECDH"}:
                algorithm = value.upper()
                usage = "key_generation"
            elif kind == "Signature" and re.fullmatch(
                r"(?i)(?:(?:sha-?\d+|none|md5)with(?:rsa(?:andmgf1)?|ecdsa|dsa)|rsassa-pss|ed25519|ed448)",
                value,
            ):
                algorithm = re.sub(
                    r"(?i)^(sha-?\d+|none|md5)with(rsa|ecdsa|dsa)(.*)$",
                    lambda item: item[1].upper().replace("-", "") + "with" + item[2].upper() + item[3],
                    value,
                )
                usage = "signature"
            elif kind == "ECGenParameterSpec" and (parameters := curve_parameters(value)):
                name, curve, bits = parameters
                algorithm = f"ECDSA-{name}"
                usage = "curve_selection"
            else:
                continue
            result.findings.append(occurrence(
                parsed, match, scanner="java_c_scanner", language="java",
                symbol_name=f"{kind}.getInstance" if match[1] else kind,
                algorithm=algorithm, asset_type="algorithm", key_size=bits, curve=curve,
                usage_hint=usage, library=library, confidence="high",
            ))
        self._java_pqc_specs(parsed, code, result)
        if has_bc:
            for match in _JAVA_DRAFT.finditer(code):
                result.findings.append(occurrence(
                    parsed, match, scanner="java_c_scanner", language="java",
                    symbol_name=match[0], algorithm=_draft(match[0]), asset_type="algorithm",
                    usage_hint="signature" if match[0].endswith("Signer") else "library_usage",
                    library="bouncycastle", confidence="high",
                ))
        return result

    @staticmethod
    def _java_pqc_specs(parsed, code: str, result: ScanResult) -> None:
        patterns = (
            (_JAVA_PQC_SPEC_NAME.finditer(parsed.text), "method_invocation", True),
            (_JAVA_PQC_SPEC_CONSTANT.finditer(code), "field_access", False),
        )
        for matches, node_type, named in patterns:
            for match in matches:
                if code[match.start()] == " " or not parsed.has_structure(match.start(), node_type):
                    continue
                # An import is not a use of the parameter value.
                line_start = code.rfind("\n", 0, match.start()) + 1
                if code[line_start:match.start()].lstrip().startswith("import "):
                    continue
                kind, name = match.groups()
                pqc = _pqc_algorithm(name, allow_prehash=kind == "MLDSAParameterSpec")
                if pqc is None or pqc[0] in _PQC_FAMILIES:
                    continue
                family = _JAVA_SPEC_FAMILIES.get(kind)
                if family and not pqc[0].startswith(family + "-"):
                    continue
                algorithm, usage = pqc
                result.findings.append(occurrence(
                    parsed, match, scanner="java_c_scanner", language="java",
                    symbol_name=f"{kind}.{'fromName' if named else name}",
                    algorithm=algorithm, asset_type="algorithm", usage_hint=usage,
                    library="bouncycastle" if family else "JCA", confidence="high",
                ))

    def _c(self, source: Source, language: str) -> ScanResult:
        parsed = c_like_source(source, language)
        code = code_only(parsed.text)
        result = ScanResult(parser_mode=parsed.mode, parse_failed=parsed.parse_failed)
        for match in _C_API.finditer(code):
            symbol = match[1]
            args_code = code[match.end():match.end() + 350]
            args_text = parsed.text[match.end():match.end() + 350]
            common = {
                "scanner": "java_c_scanner", "language": language, "symbol_name": symbol,
                "library": "openssl", "confidence": "high",
            }
            if symbol != "EVP_PKEY_RSA" and (
                not re.match(r"\s*\(", args_code)
                or not parsed.has_structure(match.start(), "call_expression")
            ):
                continue
            if symbol in {"RSA_generate_key_ex", "RSA_generate_key", "RSA_new", "EVP_PKEY_RSA"}:
                if symbol == "RSA_generate_key_ex":
                    literal = re.match(r"\s*\(\s*[^,]+,\s*(\d{1,9})\s*,", args_code)
                elif symbol == "RSA_generate_key":
                    literal = re.match(r"\s*\(\s*(\d{1,9})\s*,", args_code)
                else:
                    literal = None
                bits = (int(literal[1]) or None) if literal else None
                result.findings.append(occurrence(
                    parsed, match, **common, algorithm=f"RSA-{bits}" if bits else "RSA",
                    asset_type="algorithm", key_size=bits,
                    usage_hint="key_generation" if symbol.startswith("RSA_generate") else "library_usage",
                ))
            elif symbol == "EC_KEY_new_by_curve_name":
                name = re.match(r"\s*\(\s*(NID_\w+)\b", args_code)
                parameters = curve_parameters(name[1]) if name else None
                result.findings.append(occurrence(
                    parsed, match, **common, asset_type="algorithm",
                    algorithm=f"ECDSA-{parameters[0]}" if parameters else "EC",
                    curve=parameters[1] if parameters else None,
                    key_size=parameters[2] if parameters else None,
                    usage_hint="curve_selection",
                ))
            elif symbol in _C_PQC_API_ARG:
                literal = _c_argument_string(args_code, args_text, _C_PQC_API_ARG[symbol])
                pqc = _pqc_algorithm(literal) if literal else None
                if pqc is None or pqc[0] in _PQC_FAMILIES:
                    continue
                algorithm, usage = pqc
                result.findings.append(occurrence(
                    parsed, match, **common, algorithm=algorithm, asset_type="algorithm", usage_hint=usage,
                ))
            else:
                literal = _c_argument_string(args_code, args_text, 1)
                if not literal:
                    continue
                if symbol in {"SSL_CTX_set1_curves_list", "SSL_CTX_set1_groups_list"}:
                    values = (token.strip().lstrip("?*") for token in re.split(r"[:/]", literal))
                    active = tuple(token for token in values if token and not token.startswith("-"))
                    # DEFAULT and hybrid additions need separate compatibility review.
                    pinned = not any("mlkem" in value.casefold() or value.casefold().startswith("default") for value in active)
                    for token in dict.fromkeys(active):
                        evidence = tls_curve_evidence(token, pinned=pinned)
                        if evidence:
                            result.findings.append(occurrence(parsed, match, **common, **evidence))
                else:
                    result.findings.append(occurrence(
                        parsed, match, **common, asset_type="protocol",
                        algorithm="TLS-CipherPolicy", usage_hint="tls_cipher_config",
                    ))
        return result
