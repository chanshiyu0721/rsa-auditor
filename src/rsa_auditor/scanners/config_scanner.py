"""Static TLS policy and dependency declarations from local configuration."""

from __future__ import annotations

import ast
from configparser import ConfigParser, Error as ConfigError
import json
from pathlib import Path
import re
import tomllib
from xml.etree import ElementTree as ET

import yaml
from yaml.nodes import MappingNode, Node, ScalarNode, SequenceNode

from rsa_auditor.models import DependencyEvidence

from .base import BaseScanner, ScanResult, Source, curve_parameters, tls_curve_evidence
from .go_scanner import go_version


_NGINX = re.compile(r"\b(ssl_ecdh_curve|ssl_protocols|ssl_ciphers)\s+([^;{}]+);")
_HASH_COMMENT = re.compile(r"""#[^\r\n]*|"(?:\\[\s\S]|[^"\\])*"|'(?:\\[\s\S]|[^'\\])*'""")
_TLS_VERSION = {
    "tlsv1": "TLS-1.0", "tlsv10": "TLS-1.0", "tls10": "TLS-1.0",
    "tlsv11": "TLS-1.1", "tls11": "TLS-1.1",
    "tlsv12": "TLS-1.2", "tls12": "TLS-1.2",
    "tlsv13": "TLS-1.3", "tls13": "TLS-1.3", "sslv3": "SSL-3.0",
}
_PYTHON_LIBRARIES = {
    "cryptography": "cryptography", "pycryptodome": "pycryptodome",
    "pycryptodomex": "pycryptodome", "rsa": "rsa", "ecdsa": "ecdsa",
    "coincurve": "coincurve", "eth-keys": "eth_keys", "pyopenssl": "pyopenssl",
}
_REQUIREMENT = re.compile(
    r'^\s*([a-zA-Z][\w.-]*)(?:\[[^]]+\])?\s*'
    r'((?:===|==|>=|<=|!=|~=|>|<)\s*[\d][\w.*!+-]*'
    r'(?:\s*,\s*(?:===|==|>=|<=|!=|~=|>|<)\s*[\d][\w.*!+-]*)*)?'
    r'\s*(?=$|[#;])'
)
_NPM_LIBRARIES = {
    "jsonwebtoken", "jose", "ethers", "viem", "@noble/secp256k1", "secp256k1",
}
_NPM_PART = r"(?:[~^]|<=?|>=?|=)?[vV]?(?:[0-9]+|[xX*])(?:\.(?:[0-9]+|[xX*])){0,2}(?:[-+][0-9A-Za-z.+-]+)?"
_NPM_VERSION = re.compile(rf"{_NPM_PART}(?:(?: *\|\| *| +- +| +){_NPM_PART})*\Z")
_JSON_SPACE = re.compile(r"[ \t\r\n]*")


def _json_members(text: str, offset: int, decoder: json.JSONDecoder):
    """Read the keys of one validated JSON object and keep source offsets."""
    cursor = _JSON_SPACE.match(text, offset).end()
    if text[cursor] != "{":
        raise ValueError("package.json object expected")
    cursor = _JSON_SPACE.match(text, cursor + 1).end()
    while text[cursor] != "}":
        position = cursor
        key, end = decoder.raw_decode(text, cursor)
        colon = _JSON_SPACE.match(text, end).end()
        value_start = _JSON_SPACE.match(text, colon + 1).end()
        value, end = decoder.raw_decode(text, value_start)
        yield key, position, value_start, value
        cursor = _JSON_SPACE.match(text, end).end()
        if text[cursor] == ",":
            cursor = _JSON_SPACE.match(text, cursor + 1).end()


_SAFE_VERSION = re.compile(r"[~=<>!^* \d][\w.>=<~,*!^+ -]{0,79}\Z")
_FROM_IMAGE = re.compile(r'(?im)^[ \t]*FROM[ \t]+(?:--platform=\S+[ \t]+)?(\S+)')
_CONTAINER_TLS_PACKAGE = re.compile(
    r'(?i)\b(openssl(?:-dev|-devel)?)(?:[=:]([0-9][\w.+~-]*))?(?=[\s;]|$)'
)
_CFG_SECTION = re.compile(r"^\s*\[([^]]+)\]")
_CFG_INSTALL_REQUIRES = re.compile(r"^\s*install_requires\s*[:=]\s*(.*)$", re.IGNORECASE)


def _python_requirement(entry: str) -> tuple[str, str | None] | None:
    match = _REQUIREMENT.match(entry)
    if match:
        library = _PYTHON_LIBRARIES.get(match[1].casefold().replace("_", "-"))
        if library:
            constraint = re.sub(r"\s+", "", match[2]) if match[2] else None
            return library, constraint
    return None


def _tls_version(value: str) -> str | None:
    token = re.sub(r"[^a-z0-9]", "", value.lower()).replace("tlsversion", "tls")
    return _TLS_VERSION.get(token)


def _curve_policy(source: Source, value: str, line: int, common: dict) -> list:
    values = re.findall(r"[A-Za-z0-9_-]+", value)
    recognized = [token for token in values if curve_parameters(token)]
    pinned = (
        bool(recognized)
        and len(recognized) == len(values)
        and not any("mlkem" in token.casefold() for token in values)
    )
    return [
        source.finding(line=line, **common, **tls_curve_evidence(token, pinned=pinned))
        for token in dict.fromkeys(recognized)
    ]


def _protocol_policy(source: Source, value: str, line: int, common: dict, usage: str) -> list:
    versions = (_tls_version(token) for token in re.findall(r"[\w.-]+", value))
    return [
        source.finding(
            line=line, **common, asset_type="protocol", algorithm=version, usage_hint=usage,
        )
        for version in dict.fromkeys(v for v in versions if v)
    ]


def _yaml_text(node: Node) -> str:
    if isinstance(node, ScalarNode):
        return node.value
    if isinstance(node, SequenceNode):
        return " ".join(child.value for child in node.value if isinstance(child, ScalarNode))
    return ""


class _YamlInspectionLimit(Exception):
    pass


def _yaml_fields(root: Node | None, remaining: list[int]):
    if root is None:
        return
    stack = [(root, (), frozenset())]
    while stack:
        node, path, ancestors = stack.pop()
        remaining[0] -= 1
        if remaining[0] < 0:
            raise _YamlInspectionLimit
        if len(path) > 40 or id(node) in ancestors:
            continue
        descendants = ancestors | {id(node)}
        if isinstance(node, MappingNode):
            for key, value in node.value:
                remaining[0] -= 1
                if remaining[0] < 0:
                    raise _YamlInspectionLimit
                if not isinstance(key, ScalarNode):
                    continue
                name = key.value.rsplit("/", 1)[-1].lower().replace("-", "_")
                yield name, (*path, name), value, key.start_mark.line + 1
                stack.append((value, (*path, name), descendants))
        elif isinstance(node, SequenceNode):
            stack.extend((child, (*path, "[]"), descendants) for child in node.value)


class ConfigScanner(BaseScanner):
    def supports(self, path: Path) -> bool:
        return path.suffix.casefold() in {".conf", ".nginx", ".yaml", ".yml"}

    def scan(self, source: Source) -> ScanResult:
        if source.path.suffix.casefold() in {".yaml", ".yml"}:
            return self._yaml(source)
        return self._nginx(source)

    @staticmethod
    def _nginx(source: Source) -> ScanResult:
        clean = _HASH_COMMENT.sub(
            lambda match: " " * len(match[0]) if match[0][0] == "#" else match[0],
            source.text,
        )
        result = ScanResult(parser_mode="nginx")
        for match in _NGINX.finditer(clean):
            symbol, value = match.groups()
            line = source.line_at(match.start())
            common = {
                "scanner": "config_scanner", "language": "nginx", "symbol_name": symbol,
                "library": "nginx", "confidence": "high",
            }
            if symbol == "ssl_ecdh_curve":
                result.findings.extend(_curve_policy(source, value, line, common))
            elif symbol == "ssl_protocols":
                result.findings.extend(
                    _protocol_policy(source, value, line, common, "tls_protocol_config")
                )
            else:
                result.findings.append(source.finding(
                    line=line, **common, asset_type="protocol", algorithm="TLS-CipherPolicy",
                    usage_hint="tls_cipher_config",
                ))
        return result

    @staticmethod
    def _yaml(source: Source) -> ScanResult:
        result = ScanResult(parser_mode="yaml")
        remaining = [20_000]
        try:
            for root in yaml.compose_all(source.text, Loader=yaml.SafeLoader):
                for symbol, path, node, line in _yaml_fields(root, remaining):
                    text = _yaml_text(node)
                    if not text:
                        continue
                    common = {
                        "scanner": "config_scanner", "language": "yaml", "symbol_name": symbol,
                        "library": "envoy" if any("tls_params" in key for key in path) else None,
                        "confidence": "high",
                    }
                    if symbol in {"ssl_ecdh_curve", "ecdh_curves", "tls_curves"} or (
                        symbol == "curves" and any("tls" in key for key in path[:-1])
                    ):
                        result.findings.extend(_curve_policy(source, text, line, common))
                    elif symbol in {"ssl_protocols", "tls_protocols", "tls_minimum_protocol_version",
                                    "tls_maximum_protocol_version", "min_protocol_version",
                                    "max_protocol_version", "mintlsversion", "maxtlsversion",
                                    "ssl_min_version", "ssl_max_version"}:
                        usage = (
                            "tls_min_version" if "min" in symbol else
                            "tls_max_version" if "max" in symbol else "tls_protocol_config"
                        )
                        result.findings.extend(_protocol_policy(source, text, line, common, usage))
                    elif symbol in {"ssl_ciphers", "tls_ciphers", "cipher_suites"} or (
                        symbol == "ciphersuites" and any("tls" in key for key in path[:-1])
                    ):
                        result.findings.append(source.finding(
                            line=line, **common, asset_type="protocol", algorithm="TLS-CipherPolicy",
                            usage_hint="tls_cipher_config",
                        ))
        except _YamlInspectionLimit:
            result.warnings.append(f"{source.relative}: YAML inspection limit reached")
            result.parse_failed = True
        except (yaml.YAMLError, RecursionError):
            result.warnings.append(f"{source.relative}: YAML parse failed")
            result.parse_failed = True
        return result


class DependencyScanner:
    @staticmethod
    def supports(path: Path) -> bool:
        name = path.name.casefold()
        return (
            name in {"go.mod", "pyproject.toml", "pom.xml", "setup.py", "setup.cfg", "package.json"}
            or (name.startswith("requirements") and name.endswith(".txt"))
            or name.startswith("dockerfile")
        )

    def scan(self, source: Source) -> tuple[list[DependencyEvidence], list[str]]:
        name = source.path.name.casefold()
        try:
            if name == "go.mod":
                data = self._go(source)
            elif name == "pyproject.toml":
                data = self._toml(source)
            elif name == "pom.xml":
                data = self._maven(source)
            elif name == "setup.py":
                data = self._setup_py(source)
            elif name == "setup.cfg":
                data = self._setup_cfg(source)
            elif name == "package.json":
                data = self._package_json(source)
            elif name.startswith("requirements"):
                data = self._requirements(source)
            else:
                data = self._docker(source)
            declarations = list(data)
        except (TypeError, AttributeError, ValueError, SyntaxError, ConfigError, ET.ParseError, RecursionError):
            return [], [f"{source.relative}: dependency manifest parse failed"]
        seen = set()
        evidence = []
        for library, version, line, kind in declarations:
            item = (library, version, line, kind)
            if item not in seen:
                seen.add(item)
                evidence.append(DependencyEvidence(
                    file_path=source.relative,
                    start_line=line,
                    library=library,
                    version=version,
                    definition=kind,
                ))
        return evidence, []

    @staticmethod
    def _go(source: Source):
        if detected := go_version(source.text):
            line, version = detected
            yield "go", version, line, "go_directive"
        for match in re.finditer(
            r'(?m)^[ \t]*(?:require[ \t]+)?github\.com/cloudflare/circl[ \t]+(v[0-9][\w.+-]*)',
            source.text,
        ):
            yield "cloudflare/circl", match[1], source.line_at(match.start()), "go_requirement"

    @staticmethod
    def _requirements(source: Source):
        for line, entry in enumerate(source.text.splitlines(), 1):
            if requirement := _python_requirement(entry):
                yield *requirement, line, "python_dependency"

    @staticmethod
    def _package_json(source: Source):
        def unique_object(members):
            result = dict(members)
            if len(result) != len(members):
                raise ValueError("duplicate JSON member")
            return result

        decoder = json.JSONDecoder(object_pairs_hook=unique_object)
        if not isinstance(decoder.decode(source.text.strip()), dict):
            raise ValueError("package.json root must be an object")
        sections = {"dependencies": "npm_dependency", "devDependencies": "npm_dev_dependency"}
        for section, _, offset, declared in _json_members(source.text, 0, decoder):
            if section not in sections:
                continue
            if not isinstance(declared, dict):
                raise ValueError("package.json dependencies must be an object")
            for package, position, _, constraint in _json_members(source.text, offset, decoder):
                if package not in _NPM_LIBRARIES or not isinstance(constraint, str):
                    continue
                # URL/git/workspace aliases and unrecognized selectors are not versions.
                value = constraint.strip()
                version = value if len(value) <= 100 and _NPM_VERSION.fullmatch(value) else None
                yield package, version, source.line_at(position), sections[section]

    @staticmethod
    def _setup_py(source: Source):
        tree = ast.parse(source.text)
        setup_names = {"setup"}
        module_names = {"setuptools", "distutils.core"}
        for node in ast.walk(tree):
            if isinstance(node, ast.ImportFrom) and node.level == 0 and node.module in module_names:
                setup_names.update(alias.asname or alias.name for alias in node.names if alias.name == "setup")
            elif isinstance(node, ast.Import):
                module_names.update(alias.asname for alias in node.names
                                    if alias.asname and alias.name in {"setuptools", "distutils.core"})

        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            function = node.func
            direct = isinstance(function, ast.Name) and function.id in setup_names
            qualified = (isinstance(function, ast.Attribute) and function.attr == "setup"
                         and ast.unparse(function.value) in module_names)
            if not (direct or qualified):
                continue
            for keyword in node.keywords:
                value = keyword.value
                if keyword.arg != "install_requires" or not isinstance(value, (ast.List, ast.Tuple)):
                    continue
                if not all(isinstance(item, ast.Constant) and isinstance(item.value, str) for item in value.elts):
                    continue
                for item in value.elts:
                    if requirement := _python_requirement(item.value):
                        yield *requirement, item.lineno, "python_dependency"

    @staticmethod
    def _setup_cfg(source: Source):
        parser = ConfigParser(interpolation=None)
        parser.read_string(source.text)
        value = parser.get("options", "install_requires", fallback="")
        if not value:
            return

        lines = source.text.splitlines()
        in_options = False
        for index, line in enumerate(lines):
            if section := _CFG_SECTION.match(line):
                in_options = section[1] == "options"
            elif in_options and (option := _CFG_INSTALL_REQUIRES.match(line)):
                candidates = iter(enumerate([option[1], *lines[index + 1:]], index + 1))
                for entry in value.splitlines():
                    if requirement := _python_requirement(entry):
                        position = next((number for number, raw in candidates
                                         if raw.strip() == entry.strip()), index + 1)
                        yield *requirement, position, "python_dependency"
                return

    @staticmethod
    def _toml(source: Source):
        data = tomllib.loads(source.text)
        project = data.get("project", {})
        entries = list(project.get("dependencies", []))
        for group in project.get("optional-dependencies", {}).values():
            entries.extend(group)
        for entry in entries:
            if not isinstance(entry, str):
                continue
            if requirement := _python_requirement(entry):
                index = source.text.find(entry)
                yield *requirement, source.line_at(index) if index >= 0 else 1, "python_dependency"
        poetry = data.get("tool", {}).get("poetry", {})
        deps = [poetry.get("dependencies", {})]
        deps.extend(group.get("dependencies", {}) for group in poetry.get("group", {}).values())
        for group in deps:
            for name, definition in group.items():
                library = _PYTHON_LIBRARIES.get(name.casefold().replace("_", "-"))
                if not library:
                    continue
                value = definition.get("version") if isinstance(definition, dict) else definition
                version = value if isinstance(value, str) and _SAFE_VERSION.fullmatch(value) else None
                anchored = re.search(r"(?im)^[ \t]*" + re.escape(name) + r"\s*=", source.text)
                yield library, version, source.line_at(anchored.start()) if anchored else 1, "python_dependency"

    @staticmethod
    def _maven(source: Source):
        root = ET.fromstring(source.text)
        for node in root.iter():
            node.tag = node.tag.rsplit("}", 1)[-1]
        props = {
            child.tag: child.text.strip()
            for child in root.findall("./properties/*") if child.text
        }
        for node in root.findall(".//dependency"):
            group = node.findtext("groupId", "").strip()
            artifact = node.findtext("artifactId", "").strip()
            if group != "org.bouncycastle" and not artifact.startswith(
                ("bcprov-", "bcpkix-", "bctls-", "bc-fips"),
            ):
                continue
            declared = node.findtext("version", "").strip()
            if declared.startswith("$" + "{") and declared.endswith("}"):
                declared = props.get(declared[2:-1], "")
            version = declared if _SAFE_VERSION.fullmatch(declared) else None
            line_match = re.search(
                r"<(?:\w+:)?artifactId>\s*" + re.escape(artifact) + r"\s*</",
                source.text,
            )
            line = source.line_at(line_match.start()) if line_match else 1
            yield "bouncycastle", version, line, "maven_dependency"

    @staticmethod
    def _docker(source: Source):
        for match in _FROM_IMAGE.finditer(source.text):
            # Report image tags as image evidence, not as versions of bundled libraries.
            image = match[1].split("@", 1)[0].rsplit("/", 1)[-1]
            family, sep, tag = image.partition(":")
            if not re.fullmatch(r"[\w.-]+", family):
                continue
            version = tag if sep and re.fullmatch(r"[\w.-]{1,80}", tag) else None
            yield family, version, source.line_at(match.start()), "docker_base_image"
        in_run = False
        for line, instruction in enumerate(source.text.splitlines(), 1):
            if not in_run:
                in_run = bool(re.match(r"(?i)\s*RUN\s+", instruction))
            if not in_run:
                continue
            for match in _CONTAINER_TLS_PACKAGE.finditer(instruction.removesuffix("\\")):
                yield "openssl", match[2], line, "docker_package"
            in_run = instruction.rstrip().endswith("\\")
