"""Go crypto standard-library and CIRCL rules."""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Iterator
from pathlib import Path, PurePosixPath
import re

from ..models import RawFinding
from .base import (
    BaseScanner, CLikeSource, ScanResult, Source, c_like_source, code_only,
    curve_parameters, is_test_path, occurrence, tls_curve_evidence,
)


_IMPORT_LINE = re.compile(r'(?m)^\s*(?:import[ \t]+)?(?:(\w+|\.)[ \t]+)?"([^"\r\n]+)"')
_IMPORT_BLOCK = re.compile(r'(?ms)^[ \t]*import[ \t]*\((.*?)\)')
_IMPORT_DIRECT = re.compile(r'(?m)^[ \t]*import[ \t]+(?:(\w+|\.)[ \t]+)?"([^"\r\n]+)"')
_PACKAGE = re.compile(r"(?m)^[ \t]*package[ \t]+(\w+)")
_VERSION = re.compile(r'(?m)^[ \t]*go[ \t]+(\d+\.\d+(?:\.\d+)?)(?=\s|$)')
_TLS_POLICY = re.compile(r'\b(CurvePreferences|CipherSuites|MinVersion|MaxVersion)\s*:\s*')
_TLS_VERSION = {"TLS10": "TLS-1.0", "TLS11": "TLS-1.1", "TLS12": "TLS-1.2", "TLS13": "TLS-1.3"}
_CIRCL_API = re.compile(r'\b(kyber(?:512|768|1024)?|dilithium(?:2|3|5)?|mode[235]|x25519kyber768draft00)\b', re.I)
_CERTIFICATE_APIS = {"crypto/x509": r"CreateCertificate(?:Request)?|Sign", "crypto/tls": "X509KeyPair"}
_RSA_CIPHER_APIS = r"EncryptPKCS1v15|DecryptPKCS1v15(?:SessionKey)?|EncryptOAEP|DecryptOAEP"
_GENERATORS = {"crypto/rsa", "crypto/ecdsa"}
_Package = tuple[PurePosixPath, str, bool]


def _imports(text: str, masked: str) -> dict[str, str]:
    # The keyword must be outside a quoted string, even in the lexical fallback.
    clauses = [
        match.groups() for match in _IMPORT_DIRECT.finditer(text)
        if masked[match.start():match.end()].lstrip().startswith("import")
    ]
    for block in _IMPORT_BLOCK.finditer(text):
        if masked[block.start():block.start(1)].lstrip().startswith("import"):
            clauses.extend(match.groups() for match in _IMPORT_LINE.finditer(block[1]))
    return {name or module.split("/")[-1]: module for name, module in clauses if name != "_"}


def _api_calls(parsed: CLikeSource, masked: str, alias: str, names: str) -> Iterator[re.Match[str]]:
    prefix = "" if alias == "." else re.escape(alias) + r"\s*\.\s*"
    for match in re.finditer(r"\b" + prefix + "(" + names + r")\s*\(", masked):
        previous = match.start() - 1
        while previous >= 0 and masked[previous].isspace():
            previous -= 1
        if (previous < 0 or masked[previous] != ".") and parsed.has_structure(match.start(), "call_expression"):
            yield match


def _go_value(text: str, offset: int) -> str:
    """Read a Go TLS policy value until its delimiter outside literals."""
    brackets = {"[": "]", "{": "}", "(": ")"}
    pending = []
    for index in range(offset, min(len(text), offset + 2400)):
        char = text[index]
        if char in brackets:
            pending.append(brackets[char])
        elif pending and char == pending[-1]:
            pending.pop()
        elif not pending and char in {",", "}", "\n", ";"}:
            return text[offset:index]
    return text[offset:offset + 2400]


def go_version(text: str) -> tuple[int, str] | None:
    match = _VERSION.search(text)
    return (text.count("\n", 0, match.start()) + 1, match[1]) if match else None


class GoScanner(BaseScanner):
    def __init__(self) -> None:
        self._file_packages: dict[str, _Package] = {}
        self._package_usage: dict[_Package, set[str]] = defaultdict(set)

    def supports(self, path: Path) -> bool:
        return path.suffix.casefold() == ".go"

    def scan(self, source: Source) -> ScanResult:
        parsed = c_like_source(source, "go")
        masked = code_only(parsed.text)
        imports = _imports(parsed.text, masked)
        result = ScanResult(parser_mode=parsed.mode, parse_failed=parsed.parse_failed)
        common = {"scanner": "go_scanner", "language": "go"}
        usage = self._usage_evidence(parsed, masked, imports)
        if package := _PACKAGE.search(masked):
            package_key = (PurePosixPath(source.relative).parent, package[1], is_test_path(source.relative))
            self._file_packages[source.relative] = package_key
            self._package_usage[package_key].update(usage)

        for alias, library in imports.items():
            if library == "crypto/rsa":
                names = r"GenerateKey|SignPKCS1v15|EncryptPKCS1v15|VerifyPKCS1v15|SignPSS|VerifyPSS|EncryptOAEP|DecryptOAEP"
            elif library == "crypto/ecdsa":
                names = r"GenerateKey|Sign|SignASN1|Verify|VerifyASN1"
            elif library == "crypto/mlkem":
                names = r"(?:GenerateKey|NewEncapsulationKey|NewDecapsulationKey)(?:768|1024)"
            elif library.startswith("github.com/cloudflare/circl/"):
                self._circl(parsed, masked, result, alias, library)
                continue
            else:
                continue
            for match in _api_calls(parsed, masked, alias, names):
                name = match[1]
                call = masked[match.end():match.end() + 220].split("\n", 1)[0]
                role = (
                    "key_generation" if name == "GenerateKey" else
                    "signature" if name.startswith(("Sign", "Verify")) else "asymmetric_encryption"
                )
                bits = None
                curve = None
                if library == "crypto/mlkem":
                    parameter_set = "768" if name.endswith("768") else "1024"
                    algorithm = f"ML-KEM-{parameter_set}"
                    role = "key_exchange"
                elif library == "crypto/rsa":
                    literal = re.search(r",\s*(\d+)\s*\)", call) if name == "GenerateKey" else None
                    bits = (int(literal[1]) or None) if literal and len(literal[1]) <= 9 else None
                    algorithm = f"RSA-{bits}" if bits else "RSA"
                else:
                    curve_match = re.match(r"\s*(\w+)\s*\.\s*(P224|P256|P384|P521)\s*\(", call)
                    parameters = (
                        curve_parameters(curve_match[2])
                        if curve_match and imports.get(curve_match[1]) == "crypto/elliptic" else None
                    )
                    curve = parameters[1] if parameters else None
                    bits = parameters[2] if parameters else None
                    algorithm = f"ECDSA-{parameters[0]}" if parameters else "ECDSA"
                inferred = role == "key_generation" and self._signature_evidence(library, usage)
                result.findings.append(occurrence(
                    parsed, match, **common, symbol_name=f"{alias}.{name}" if alias != "." else name,
                    algorithm=algorithm, asset_type="algorithm", key_size=bits, curve=curve,
                    usage_hint="signature" if inferred else role, library=library,
                    confidence="medium" if inferred else "high",
                ))

        tls_aliases = [alias for alias, library in imports.items() if library == "crypto/tls"]
        if tls_aliases:
            self._tls(parsed, masked, result, tls_aliases)
        return result

    @staticmethod
    def _usage_evidence(parsed: CLikeSource, masked: str, imports: dict[str, str]) -> set[str]:
        observed = set()
        for alias, library in imports.items():
            if library in _CERTIFICATE_APIS and next(
                _api_calls(parsed, masked, alias, _CERTIFICATE_APIS[library]), None,
            ):
                observed.add("certificate")
            if library == "crypto/rsa" and next(_api_calls(parsed, masked, alias, _RSA_CIPHER_APIS), None):
                observed.add("rsa_encryption")
        if any(
            parsed.has_structure(match.start(), "call_expression")
            for match in re.finditer(r"\.\s*ECDH\s*\(", masked)
        ):
            observed.add("ecdh")
        return observed

    @staticmethod
    def _signature_evidence(library: str | None, usage: set[str]) -> bool:
        if "certificate" not in usage:
            return False
        if library == "crypto/rsa":
            return "rsa_encryption" not in usage
        return library == "crypto/ecdsa" and "ecdh" not in usage

    def with_package_usage(self, findings: list[RawFinding]) -> list[RawFinding]:
        """Infer Go key purpose using evidence from files in the same local package."""
        for index, finding in enumerate(findings):
            if finding.scanner != "go_scanner" or finding.library not in _GENERATORS:
                continue
            if finding.usage_hint != "key_generation" or not (package := self._file_packages.get(finding.file_path)):
                continue
            if self._signature_evidence(finding.library, self._package_usage[package]):
                findings[index] = finding.model_copy(update={"usage_hint": "signature", "confidence": "medium"})
        return findings

    @staticmethod
    def _circl(parsed, masked: str, result: ScanResult, alias: str, module: str) -> None:
        draft = _CIRCL_API.search(module.rsplit("/", 1)[-1])
        if not draft:
            return
        symbol = draft[1].casefold()
        scheme = (
            "Kyber-Draft" if "kyber" in symbol else
            "Dilithium-Draft" if "dilithium" in symbol or symbol.startswith("mode") else symbol
        )
        prefix = "" if alias == "." else re.escape(alias) + r"\s*\.\s*"
        for match in re.finditer(
            r"\b" + prefix + r"(Scheme|GenerateKeyPair|NewKeyFromSeed|Encapsulate|Decapsulate|SignTo|Verify)\s*\(",
            masked,
        ):
            if not parsed.has_structure(match.start(), "call_expression"):
                continue
            result.findings.append(occurrence(
                parsed, match, scanner="go_scanner", language="go",
                symbol_name=f"{alias}.{match[1]}", algorithm=scheme, asset_type="algorithm",
                usage_hint="signature" if scheme == "Dilithium-Draft" else "key_exchange",
                library="cloudflare/circl", confidence="high",
            ))

    @staticmethod
    def _tls(parsed, masked: str, result: ScanResult, aliases: list[str]) -> None:
        valid_alias = "(?:" + "|".join(re.escape(alias) for alias in aliases if alias != ".") + ")"
        prefix = (rf"{valid_alias}\s*\.\s*" if valid_alias != "(?:)" else r"(?!)")
        if "." in aliases:
            prefix = rf"(?:{prefix})?"
        for match in _TLS_POLICY.finditer(masked):
            if not parsed.has_structure(match.start(), "keyed_element"):
                continue
            symbol = match[1]
            value = _go_value(masked, match.end())
            tokens = re.findall(prefix + r"([A-Za-z_]\w*)", value)
            common = {
                "scanner": "go_scanner", "language": "go", "symbol_name": symbol,
                "library": "crypto/tls", "confidence": "high",
            }
            if symbol == "CurvePreferences":
                curves = [token for token in tokens if curve_parameters(token)]
                uses_mlkem = any("MLKEM" in token for token in curves)
                initializer = re.fullmatch(r"\s*\[\]\s*" + prefix + r"CurveID\s*\{([^{}]*)\}\s*", value)
                literals = initializer[1].split(",") if initializer else []
                static = bool(initializer) and all(
                    not item.strip() or re.fullmatch(prefix + r"[A-Za-z_]\w*", item.strip())
                    for item in literals
                ) and len(tokens) == 1 + len(curves)
                for token in dict.fromkeys(curves):
                    evidence = tls_curve_evidence(token, pinned=static and not uses_mlkem)
                    result.findings.append(occurrence(parsed, match, **common, **evidence))
            elif symbol == "CipherSuites":
                for token in dict.fromkeys(tokens):
                    if token.startswith("TLS_"):
                        result.findings.append(occurrence(
                            parsed, match, **common, asset_type="protocol", algorithm=token,
                            usage_hint="tls_cipher_config",
                        ))
            else:
                for token in dict.fromkeys(tokens):
                    if token.startswith("Version") and token[7:] in _TLS_VERSION:
                        result.findings.append(occurrence(
                            parsed, match, **common, asset_type="protocol",
                            algorithm=_TLS_VERSION[token[7:]],
                            usage_hint="tls_min_version" if symbol == "MinVersion" else "tls_max_version",
                        ))
