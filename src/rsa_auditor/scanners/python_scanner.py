"""Python crypto API discovery based on the standard-library AST."""

from __future__ import annotations

import ast
from collections import defaultdict
from pathlib import Path
import re

from .base import BaseScanner, ScanResult, Source, curve_parameters


_ASYM = "cryptography.hazmat.primitives.asymmetric."
_EC = _ASYM + "ec."
_ED_OR_X_KEY = re.compile(
    re.escape(_ASYM) + r"(ed25519|ed448|x25519|x448)\.(Ed25519|Ed448|X25519|X448)"
    r"(PrivateKey|PublicKey)(?:\.(generate|from_private_bytes|from_public_bytes))?$"
)
_SIGNATURE_METHODS = {"sign", "verify"}
_ENCRYPTION_METHODS = {"encrypt", "decrypt"}
_PADDINGS = {"PKCS1v15": "PKCS1-v1_5", "PSS": "PSS", "OAEP": "OAEP"}
_PQC_PACKAGES = {
    "oqs", "liboqs", "mlkem", "ml_kem", "kyber", "kyber_py", "pykyber",
    "mldsa", "ml_dsa", "dilithium", "dilithium_py", "slhdsa", "slh_dsa",
    "sphincs", "sphincsplus", "pqcrypto",
}
_PQC_KEY_FORMS = {
    "generate", "from_seed_bytes", "from_private_bytes", "from_public_bytes",
    "from_expanded_bytes", "from_private_bytes_raw",
}
_KEM_METHODS = {
    "encap_secret", "decap_secret", "encaps", "decaps", "encapsulate", "decapsulate",
    "keygen", "keypair", "key_derive", "generate_keypair", "encrypt", "decrypt",
}
_PQC_SIGNATURE_METHODS = {
    "sign", "verify", "sign_mu", "verify_mu", "sign_external_mu", "generate_keypair", "keygen",
}
_HYBRID_TOKEN = re.compile(
    r"(?:(X25519|ECDH)MLKEM(512|768|1024)|MLKEM(512|768|1024)(X25519|ECDH))(?:SHA(?:256|384|512))?$"
)


def _pqc_identity(label: str) -> str | None:
    """Recognize explicit parameter sets. Keep pre-standard schemes distinct."""
    token = re.sub(r"[-_ +]", "", label).upper()
    if match := re.fullmatch(r"MLKEM(512|768|1024)?", token):
        return "ML-KEM" + (f"-{match[1]}" if match[1] else "")
    if match := re.fullmatch(r"MLDSA(44|65|87)?(?:EXTMU)?", token):
        return "ML-DSA" + (f"-{match[1]}" if match[1] else "")
    if match := re.fullmatch(r"SLHDSA(?:PURE)?(?:(SHA2|SHAKE)(128|192|256)([SF]))?", token):
        return "SLH-DSA" + (f"-{match[1]}-{match[2]}{match[3].lower()}" if match[1] else "")
    if re.fullmatch(r"KYBER(?:512|768|1024)?(?:90S|DRAFT(?:00)?|ROUND3)?", token):
        return "Kyber-Draft"
    if re.fullmatch(r"DILITHIUM(?:2|3|5)?(?:AES)?|MLDSA(?:44|65|87)IPD", token):
        return "Dilithium-Draft"
    if re.fullmatch(r"SPHINCS(?:PLUS)?(?:(?:SHA2|SHAKE|HARAKA)(?:128|192|256)[SF](?:SIMPLE|ROBUST)?)?", token):
        return "SPHINCS+-Draft"
    if match := _HYBRID_TOKEN.fullmatch(token):
        classical = match[1] or match[4]
        size = match[2] or match[3]
        return f"X25519MLKEM{size}" if classical == "X25519" else f"ECDH-ML-KEM-{size}"
    return None


def _pqc_usage(algorithm: str) -> str:
    return (
        "key_exchange" if algorithm.startswith(("ML-KEM", "Kyber", "X25519MLKEM", "ECDH-ML-KEM"))
        else "signature"
    )


def _exits_suite(statements: list[ast.stmt]) -> bool:
    for statement in statements:
        if isinstance(statement, (ast.Return, ast.Raise)):
            return True
        if (
            isinstance(statement, ast.If)
            and _exits_suite(statement.body) and _exits_suite(statement.orelse)
        ):
            return True
    return False


def _try_exits(statement: ast.Try) -> tuple[bool, bool]:
    if statement.finalbody or not statement.handlers:
        return False, False
    success_exits = _exits_suite(statement.body) or _exits_suite(statement.orelse)
    handlers_exit = all(_exits_suite(handler.body) for handler in statement.handlers)
    return success_exits, handlers_exit


def _following_choices(statement: ast.AST) -> str | None:
    if isinstance(statement, ast.If):
        then_exits = _exits_suite(statement.body)
        else_exits = _exits_suite(statement.orelse)
        if then_exits != else_exits:
            return "else" if then_exits else "body"
    elif isinstance(statement, ast.Try):
        success_exits, handlers_exit = _try_exits(statement)
        if success_exits != handlers_exit:
            return "handler" if success_exits else "success"
    return None


def _qualified_name(node: ast.AST | None) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        prefix = _qualified_name(node.value)
        return f"{prefix}.{node.attr}" if prefix else ""
    return ""


def _arg(node: ast.Call, name: str, position: int) -> ast.AST | None:
    for keyword in node.keywords:
        if keyword.arg == name:
            return keyword.value
    return node.args[position] if position < len(node.args) else None


def _integer(node: ast.AST | None) -> int | None:
    value = node.value if isinstance(node, ast.Constant) else None
    return value if type(value) is int and value > 0 else None


def _family_constructor(name: str) -> tuple[str, str] | None:
    match = _ED_OR_X_KEY.fullmatch(name)
    if match and match[1] == match[2].casefold():
        key_kind, method = match[3], match[4]
        if method is None or (
            key_kind == "PrivateKey" and method in {"generate", "from_private_bytes"}
        ) or (key_kind == "PublicKey" and method == "from_public_bytes"):
            return match[2], "cryptography"
    if name in {"nacl.signing.SigningKey", "nacl.signing.VerifyKey", "nacl.signing.SigningKey.generate"}:
        return "Ed25519", "pynacl"
    if name.startswith(_EC) and name[len(_EC):] in {
        "generate_private_key", "derive_private_key", "EllipticCurvePublicKey.from_encoded_point",
    }:
        return "EC", "cryptography"
    if name == _ASYM + "rsa.generate_private_key":
        return "RSA", "cryptography"
    return None


class _PythonCalls(ast.NodeVisitor):
    def __init__(self, source: Source, tree: ast.AST):
        self.source = source
        self.result = ScanResult(parser_mode="python_ast")
        self.scopes: list[ast.AST] = []
        self.imports: list[dict[str, str]] = [{}]
        self.references: dict[ast.AST, str] = {}
        self.scope_by_node: dict[ast.AST, tuple[ast.AST, ...]] = {}
        self.assignments: dict[tuple[ast.AST | None, str], list[ast.AST]] = defaultdict(list)
        self.class_fields: dict[tuple[ast.ClassDef, str], list[ast.AST]] = defaultdict(list)
        self.methods: dict[tuple[ast.ClassDef, str], ast.AST] = {}
        self.functions: dict[str, ast.AST] = {}
        self.hybrid_declarations: dict[ast.AST | None, set[str]] = defaultdict(set)
        self.branches: dict[ast.AST, dict[ast.AST, ast.AST | str]] = {}
        self.returns: dict[ast.AST, list[ast.AST]] = defaultdict(list)
        self.calls: list[ast.Call] = []
        self.curves: list[ast.AST] = []
        self.ec_context: dict[ast.AST | None, set[str]] = defaultdict(set)
        self.families: dict[ast.AST, tuple[str, str] | None] = {}
        self.parents = {
            child: parent for parent in ast.walk(tree) for child in ast.iter_child_nodes(parent)
        }

    def visit_Import(self, node: ast.Import) -> None:
        for imp in node.names:
            if imp.asname:
                self.imports[-1][imp.asname] = imp.name
            else:
                root = imp.name.split(".")[0]
                self.imports[-1][root] = root

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        if node.level or not node.module:
            return
        for imp in node.names:
            if imp.name != "*":
                self.imports[-1][imp.asname or imp.name] = f"{node.module}.{imp.name}"

    def _visit_scope(self, node: ast.AST) -> None:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
            args = node.args
            # Defaults and annotations resolve in the defining scope.
            for default in (*args.defaults, *args.kw_defaults):
                if default is not None:
                    self.visit(default)
            if not isinstance(node, ast.Lambda):
                if self.scopes and isinstance(self.scopes[-1], ast.ClassDef):
                    self.methods[self.scopes[-1], node.name] = node
                elif not self.scopes:
                    self.functions[node.name] = node
        self.scopes.append(node)
        self.imports.append({})
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
            args = node.args
            all_args = [*args.posonlyargs, *args.args, *args.kwonlyargs]
            all_args.extend(arg for arg in (args.vararg, args.kwarg) if arg is not None)
            self.imports[-1].update((arg.arg, "") for arg in all_args)
        body = node.body
        if isinstance(body, list):
            for statement in body:
                self.visit(statement)
        else:
            self.visit(body)
        self.imports.pop()
        self.scopes.pop()

    visit_FunctionDef = _visit_scope
    visit_AsyncFunctionDef = _visit_scope
    visit_ClassDef = _visit_scope
    visit_Lambda = _visit_scope

    def _resolve(self, node: ast.AST | None) -> str:
        name = _qualified_name(node)
        first, sep, rest = name.partition(".")
        for aliases in reversed(self.imports):
            if first in aliases:
                imported = aliases[first]
                return f"{imported}{sep}{rest}" if imported else ""
        return ""

    def _observe_reference(self, node: ast.AST) -> None:
        resolved = self._resolve(node)
        self.references[node] = resolved
        self.scope_by_node[node] = tuple(self.scopes)
        parent = self.parents.get(node)
        if (
            isinstance(getattr(node, "ctx", None), ast.Load)
            and self._curve(resolved)
            and not (isinstance(parent, ast.Call) and parent.func is node)
            and not self._embedded_curve(node)
        ):
            self.curves.append(node)
        self.generic_visit(node)

    visit_Name = _observe_reference
    visit_Attribute = _observe_reference

    def visit_Call(self, node: ast.Call) -> None:
        self.scope_by_node[node] = tuple(self.scopes)
        self.calls.append(node)
        self.generic_visit(node)

    def _preserves_optional_import(self, target: ast.Name, value: ast.AST | None) -> bool:
        """An ImportError fallback to None leaves the guarded library as possible evidence."""
        if not isinstance(value, ast.Constant) or value.value is not None:
            return False
        statement = self.parents.get(target)
        handler = self.parents.get(statement)
        if not isinstance(handler, ast.ExceptHandler):
            return False
        accepted = handler.type.elts if isinstance(handler.type, ast.Tuple) else [handler.type]
        if not accepted or any(_qualified_name(kind) not in {"ImportError", "ModuleNotFoundError"} for kind in accepted):
            return False
        guarded = self.parents.get(handler)
        if not isinstance(guarded, ast.Try) or not self.imports[-1].get(target.id):
            return False
        return any(
            (alias.asname or alias.name.split(".")[0]) == target.id
            for item in guarded.body if isinstance(item, (ast.Import, ast.ImportFrom))
            for alias in item.names
        )

    def _bind(self, target: ast.AST, value: ast.AST | None) -> None:
        name = _qualified_name(target)
        scope = self.scopes[-1] if self.scopes else None
        if isinstance(target, ast.Name):
            if value is not None:
                self.assignments[scope, name].append(value)
            if not self._preserves_optional_import(target, value):
                self.imports[-1][name] = self._resolve(value)
            if isinstance(value, ast.Constant) and isinstance(value.value, str):
                if name.casefold() in {"name", "algorithm", "kex_algorithm", "kex_name", "hybrid_group", "protocol"}:
                    algorithm = _pqc_identity(value.value)
                    if algorithm and algorithm.startswith(("X25519MLKEM", "ECDH-ML-KEM")):
                        self.hybrid_declarations[scope].add(algorithm)
        elif name.startswith(("self.", "cls.")) and name.count(".") == 1 and value is not None:
            owner = self._owner(tuple(self.scopes))
            if owner is not None:
                self.class_fields[owner, name.split(".", 1)[1]].append(value)
        elif isinstance(target, (ast.Tuple, ast.List)):
            if isinstance(value, (ast.Tuple, ast.List)) and len(target.elts) == len(value.elts):
                for item, binding in zip(target.elts, value.elts):
                    self._bind(item, binding)
            else:
                for item in target.elts:
                    self._bind(item, None)

    def visit_Assign(self, node: ast.Assign) -> None:
        self.visit(node.value)
        for target in node.targets:
            self._bind(target, node.value)

    def visit_AnnAssign(self, node: ast.AnnAssign) -> None:
        if node.value is not None:
            self.visit(node.value)
        self._bind(node.target, node.value)

    def visit_With(self, node: ast.With | ast.AsyncWith) -> None:
        for item in node.items:
            self.visit(item.context_expr)
            if item.optional_vars is not None:
                self._bind(item.optional_vars, item.context_expr)
        for statement in node.body:
            self.visit(statement)

    visit_AsyncWith = visit_With

    def visit_Return(self, node: ast.Return) -> None:
        if node.value is not None and self.scopes:
            self.returns[self.scopes[-1]].append(node.value)
            self.visit(node.value)

    @staticmethod
    def _owner(scopes: tuple[ast.AST, ...]) -> ast.ClassDef | None:
        return next((scope for scope in reversed(scopes) if isinstance(scope, ast.ClassDef)), None)

    def _known_family(
        self, node: ast.AST, seen: frozenset[ast.AST] = frozenset(),
    ) -> tuple[str, str] | None:
        """Resolve straightforward local key values and same-class fields/method returns."""
        if node in seen or len(seen) >= 12:
            return None
        if node in self.families:
            return self.families[node]
        visited = seen | {node}
        scopes = self.scope_by_node.get(node, ())
        owner = self._owner(scopes)
        family = None
        if isinstance(node, ast.Call):
            name = self.references.get(node.func, "")
            family = self._pqc_family(node, name, constructor_only=True) or _family_constructor(name)
            if family is None and isinstance(node.func, ast.Attribute):
                if node.func.attr == "public_key":
                    family = self._known_family(node.func.value, visited)
                elif owner is not None and _qualified_name(node.func.value) in {"self", "cls"}:
                    method = self.methods.get((owner, node.func.attr))
                    if method is not None:
                        family = self._consistent_family(self.returns[method], visited)
        elif isinstance(node, ast.Name):
            scope = scopes[-1] if scopes else None
            values = self.assignments[scope, node.id]
            family = self._consistent_family(
                [value for value in values if value.lineno < node.lineno], visited,
            )
        elif isinstance(node, ast.Subscript):
            family = self._sequence_item_family(node, self.scope_by_node.get(node.value, scopes), visited)
        elif (
            isinstance(node, ast.Attribute) and owner is not None
            and _qualified_name(node.value) in {"self", "cls"}
        ):
            family = self._consistent_family(self.class_fields[owner, node.attr], visited)
        if family is not None:
            self.families[node] = family
        return family

    def _sequence_item_family(
        self, node: ast.Subscript, scopes: tuple[ast.AST, ...], seen: frozenset[ast.AST],
    ) -> tuple[str, str] | None:
        if not isinstance(node.value, ast.Name) or not isinstance(node.slice, ast.Constant):
            return None
        if type(node.slice.value) is not int:
            return None
        scope = scopes[-1] if scopes else None
        definitions = self.assignments[scope, node.value.id]
        if len(definitions) != 1 or not isinstance(definitions[0], (ast.List, ast.Tuple)):
            return None
        values = list(definitions[0].elts)
        for call in self.calls:
            if (
                self.scope_by_node[call] == scopes and definitions[0].lineno < call.lineno <= node.lineno
                and isinstance(call.func, ast.Attribute)
                and _qualified_name(call.func.value) == node.value.id
            ):
                if call.func.attr != "append" or len(call.args) != 1 or call.keywords:
                    return None
                values.append(call.args[0])
        return self._consistent_family(values, seen)

    def _consistent_family(self, values: list[ast.AST], seen: frozenset[ast.AST]) -> tuple[str, str] | None:
        families = {
            self._known_family(value, seen)
            for value in values if not (isinstance(value, ast.Constant) and value.value is None)
        }
        return next(iter(families)) if len(families) == 1 else None

    def _curve(self, qualified: str) -> str:
        prefix, _, token = qualified.rpartition(".")
        if (prefix == _EC.rstrip(".") or prefix == "ecdsa") and curve_parameters(token):
            return token
        return ""

    def _curve_arg(self, node: ast.AST | None, depth: int = 0) -> str:
        if node is None:
            return ""
        key = node.func if isinstance(node, ast.Call) else node
        curve = self._curve(self.references.get(key, ""))
        if curve or depth >= 4 or not isinstance(node, ast.Name):
            return curve
        scopes = self.scope_by_node.get(node, ())
        scope = scopes[-1] if scopes else None
        values = self.assignments[scope, node.id]
        candidates = {
            self._curve_arg(value, depth + 1) for value in values if value.lineno < node.lineno
        }
        return next(iter(candidates)) if len(candidates) == 1 else ""

    def _embedded_curve(self, node: ast.AST) -> bool:
        parent = self.parents.get(node)
        if isinstance(parent, ast.keyword):
            parent = self.parents.get(parent)
        if not isinstance(parent, ast.Call):
            return False
        return self.references.get(parent.func, self._resolve(parent.func)) in {
            _EC + "generate_private_key", _EC + "derive_private_key",
            _EC + "EllipticCurvePublicKey.from_encoded_point", "ecdsa.SigningKey.generate",
        }

    def _ec_direct_role(self, node: ast.Call) -> str | None:
        name = self.references.get(node.func, "")
        if name in {_EC + "ECDH", _EC + "ECDSA"}:
            return "key_exchange" if name.endswith("ECDH") else "signature"
        if not isinstance(node.func, ast.Attribute):
            return None
        role = (
            "key_exchange" if node.func.attr == "exchange" else
            "signature" if node.func.attr in _SIGNATURE_METHODS else None
        )
        return role if role and self._known_family(node.func.value) == ("EC", "cryptography") else None

    def _ec_role(self, node: ast.AST) -> str | None:
        for scope in (*reversed(self.scope_by_node.get(node, ())), None):
            roles = self.ec_context.get(scope, set())
            if roles:
                return next(iter(roles)) if len(roles) == 1 else None
        return None

    def _pqc_family(
        self, node: ast.Call, name: str, *, constructor_only: bool = False,
    ) -> tuple[str, str] | None:
        tokens = name.split(".")
        package = tokens[0]
        if name.startswith(_ASYM):
            parts = name[len(_ASYM):].split(".")
            if len(parts) not in {2, 3} or parts[0] not in {"mlkem", "mldsa", "slhdsa"}:
                return None
            key_name = re.sub(r"(?:Private|Public)Key$", "", parts[1])
            if key_name == parts[1] or (len(parts) == 3 and parts[2] not in _PQC_KEY_FORMS):
                return None
            identity = _pqc_identity(key_name)
            if identity and identity.replace("-", "").lower().startswith(parts[0]):
                return identity, "cryptography"
            return None
        if package not in _PQC_PACKAGES:
            return None
        if package in {"oqs", "liboqs"}:
            factory = tokens[-1]
            if factory not in {"KeyEncapsulation", "Signature"}:
                return None
            mechanism = _arg(node, "alg_name", 0)
            if not isinstance(mechanism, ast.Constant) or not isinstance(mechanism.value, str):
                return None
            algorithm = _pqc_identity(mechanism.value)
            role = "key_exchange" if factory == "KeyEncapsulation" else "signature"
            return (algorithm, "liboqs-python") if algorithm and _pqc_usage(algorithm) == role else None
        method = tokens[-1]
        operations = _KEM_METHODS | _PQC_SIGNATURE_METHODS | _PQC_KEY_FORMS
        if constructor_only and method in operations:
            return None
        # Recognize variants from qualified import names, not from local variable names.
        candidates = tokens[:-1] if method in operations else tokens
        algorithm = next((identity for part in reversed(candidates) if (identity := _pqc_identity(part))), None)
        if algorithm is None or (method not in operations and not _pqc_identity(method)):
            return None
        role_operations = _KEM_METHODS if _pqc_usage(algorithm) == "key_exchange" else _PQC_SIGNATURE_METHODS
        if method in operations and method not in (role_operations | _PQC_KEY_FORMS):
            return None
        return algorithm, package.replace("_", "-")

    def emit(self) -> None:
        for call in self.calls:
            role = self._ec_direct_role(call)
            if role:
                for scope in (*self.scope_by_node[call], None):
                    self.ec_context[scope].add(role)
        observations = []
        for call in self.calls:
            evidence = self._classify(call, self.references.get(call.func, ""))
            if evidence:
                symbol = _qualified_name(call.func) or getattr(call.func, "attr", "call")
                observations.append((call, symbol, evidence))
        for node in self.curves:
            curve = self._curve(self.references[node])
            library = "ecdsa" if self.references[node].startswith("ecdsa.") else "cryptography"
            observations.append((
                node, _qualified_name(node), self._elliptic(node, curve, library, "curve_selection"),
            ))
        linked = self._hybrid_components(observations)
        for node, symbol, evidence in observations:
            if node in linked:
                evidence = {
                    **evidence, "algorithm": linked[node], "curve": None, "key_size": None,
                }
            self._finding(node, symbol, evidence)

    def _hybrid_components(self, observations: list[tuple[ast.AST, str, dict]]) -> dict[ast.AST, str]:
        """Join co-used KEM and classical components; unrelated functions keep their evidence."""
        groups: dict[ast.AST | None, set[ast.AST | None]] = defaultdict(set)
        by_scope: dict[ast.AST | None, list[tuple[ast.AST, str]]] = defaultdict(list)
        for node, _, evidence in observations:
            if evidence["usage_hint"] != "key_exchange":
                continue
            algorithm = evidence["algorithm"]
            if not (algorithm == "X25519" or algorithm.startswith(("ML-KEM-", "ECDH"))):
                continue
            scopes = self.scope_by_node[node]
            scope = scopes[-1] if scopes else None
            groups[self._owner(scopes)].add(scope)
            by_scope[scope].append((node, algorithm))

        edges: dict[ast.AST | None, set[ast.AST]] = defaultdict(set)
        for call in self.calls:
            scopes = self.scope_by_node[call]
            scope = scopes[-1] if scopes else None
            owner = self._owner(scopes)
            destination = None
            if isinstance(call.func, ast.Attribute) and owner is not None:
                if _qualified_name(call.func.value) in {"self", "cls"}:
                    destination = self.methods.get((owner, call.func.attr))
            elif owner is None and isinstance(call.func, ast.Name):
                if not self.references.get(call.func):
                    destination = self.functions.get(call.func.id)
            if destination is not None and destination is not scope:
                edges[scope].add(destination)

        hypotheses: dict[ast.AST, set[str]] = defaultdict(set)
        for owner, scopes in groups.items():
            for scope in scopes:
                # Start with a scope containing at least one component. An unrelated
                # dispatcher which merely calls two independent operations is not evidence.
                active = [scope]
                seen = {scope}
                while active and len(seen) <= 64:
                    for child in edges.get(active.pop(), ()):
                        if child not in seen:
                            seen.add(child)
                            active.append(child)
                related = [observation for child in seen for observation in by_scope.get(child, ())]
                declared = self.hybrid_declarations.get(scope, set()) | self.hybrid_declarations.get(owner, set())
                if hybrid := self._select_hybrid(related, declared):
                    self._mark_hybrid(hypotheses, related, hybrid)
            # An explicit protocol name plus directly observed components in that
            # class can link methods even when dispatch happens outside the file.
            # If an execution path was resolved above, do not widen it to siblings.
            declaration = self.hybrid_declarations.get(owner, set())
            group_observations = [observation for scope in scopes for observation in by_scope[scope]]
            if (
                isinstance(owner, ast.ClassDef) and len(declaration) == 1
                and not any(node in hypotheses for node, _ in group_observations)
            ):
                if hybrid := self._select_hybrid(group_observations, declaration):
                    self._mark_hybrid(hypotheses, group_observations, hybrid)
        return {node: next(iter(names)) for node, names in hypotheses.items() if len(names) == 1}

    @staticmethod
    def _hybrid_classical(algorithm: str) -> str | None:
        if algorithm == "X25519":
            return "X25519"
        return "ECDH" if algorithm == "ECDH" or algorithm.startswith("ECDH-P") else None

    def _branch_context(self, node: ast.AST) -> dict[ast.AST, ast.AST | str]:
        if node not in self.branches:
            branches: dict[ast.AST, ast.AST | str] = {}
            child = node
            while (parent := self.parents.get(child)) is not None:
                if isinstance(child, ast.stmt):
                    # Earlier terminal branches of this suite cannot reach this statement.
                    for _, block in ast.iter_fields(parent):
                        if not isinstance(block, list) or child not in block:
                            continue
                        for statement in block:
                            if statement is child:
                                break
                            if choice := _following_choices(statement):
                                branches[statement] = choice
                        break
                if isinstance(parent, ast.If):
                    if child in parent.body:
                        branches[parent] = "body"
                    elif child in parent.orelse:
                        branches[parent] = "else"
                elif isinstance(parent, ast.IfExp):
                    if child in {parent.body, parent.orelse}:
                        branches[parent] = child
                elif isinstance(parent, ast.Match) and child in parent.cases:
                    branches[parent] = child
                elif isinstance(parent, ast.Try) and any(_try_exits(parent)):
                    if child in parent.body or child in parent.orelse:
                        branches[parent] = "success"
                    elif child in parent.handlers:
                        branches[parent] = "handler"
                child = parent
            self.branches[node] = branches
        return self.branches[node]

    def _can_coexist(self, first: ast.AST, second: ast.AST) -> bool:
        choices = self._branch_context(first)
        other = self._branch_context(second)
        return all(branch not in other or side == other[branch] for branch, side in choices.items())

    def _select_hybrid(self, observations: list[tuple[ast.AST, str]], declared: set[str]) -> str | None:
        classical: dict[str, list[ast.AST]] = defaultdict(list)
        modern: dict[str, list[ast.AST]] = defaultdict(list)
        for node, algorithm in observations:
            if family := self._hybrid_classical(algorithm):
                classical[family].append(node)
            elif match := re.fullmatch(r"ML-KEM-(512|768|1024)", algorithm):
                modern[match[1]].append(node)
        candidates = set()
        for classic, classic_nodes in classical.items():
            for size, modern_nodes in modern.items():
                name = f"X25519MLKEM{size}" if classic == "X25519" else f"ECDH-ML-KEM-{size}"
                if declared and name not in declared:
                    continue
                if any(self._can_coexist(c, m) for c in classic_nodes for m in modern_nodes):
                    candidates.add(name)
        return next(iter(candidates)) if len(candidates) == 1 else None

    def _mark_hybrid(
        self, hypotheses: dict[ast.AST, set[str]], observations: list[tuple[ast.AST, str]], hybrid: str,
    ) -> None:
        size = hybrid.rsplit("-", 1)[-1] if hybrid.startswith("ECDH-") else hybrid.removeprefix("X25519MLKEM")
        family = "ECDH" if hybrid.startswith("ECDH-") else "X25519"
        kem_sites = [node for node, algorithm in observations if algorithm == f"ML-KEM-{size}"]
        for node, algorithm in observations:
            if self._hybrid_classical(algorithm) == family and any(
                self._can_coexist(node, kem_site) for kem_site in kem_sites
            ):
                # Keep the ML-KEM sites as direct positive evidence for the standard primitive.
                hypotheses[node].add(hybrid)

    def _finding(self, node: ast.AST, symbol: str, evidence: dict) -> None:
        context = None
        scopes = self.scope_by_node.get(node, ())
        if scopes:
            scope = scopes[-1]
            if scope.end_lineno - scope.lineno < 40:
                context = self.source.excerpt(scope.lineno, scope.end_lineno)
            elif node.lineno <= scope.lineno + 39:
                context = self.source.excerpt(scope.lineno, scope.lineno + 39)
            else:
                context = (
                    self.source.excerpt(scope.lineno, scope.lineno + 2) + "\n...\n"
                    + self.source.excerpt(node.lineno - 16, node.lineno + 19)
                )
        self.result.findings.append(self.source.finding(
            scanner="python_ast", language="python", line=node.lineno,
            end_line=node.end_lineno, symbol_name=symbol, asset_type="algorithm",
            enclosing_context=context, **evidence,
        ))

    @staticmethod
    def _asset(algorithm: str, library: str, usage: str, *, bits: int | None = None) -> dict:
        return {
            "algorithm": algorithm, "library": library, "usage_hint": usage,
            "key_size": bits, "confidence": "high",
        }

    def _classify(self, node: ast.Call, name: str) -> dict:
        if pqc := self._pqc_family(node, name):
            return self._asset(pqc[0], pqc[1], _pqc_usage(pqc[0]))
        if name == _ASYM + "rsa.generate_private_key":
            return self._sized("RSA", _integer(_arg(node, "key_size", 1)), "cryptography", "key_generation")
        if name in {"Crypto.PublicKey.RSA.generate", "Cryptodome.PublicKey.RSA.generate"}:
            return self._sized("RSA", _integer(_arg(node, "bits", 0)), "pycryptodome", "key_generation")
        if name == "rsa.newkeys":
            return self._sized("RSA", _integer(_arg(node, "nbits", 0)), "rsa", "key_generation")
        if name == _ASYM + "dsa.generate_private_key":
            return self._sized("DSA", _integer(_arg(node, "key_size", 0)), "cryptography", "signature")
        if name == _ASYM + "dh.generate_parameters":
            return self._sized("DH", _integer(_arg(node, "key_size", 1)), "cryptography", "key_exchange")
        if name == _EC + "ECDH":
            return self._asset("ECDH", "cryptography", "key_exchange")
        if name == _EC + "ECDSA":
            return self._asset("ECDSA", "cryptography", "signature")
        if name in {
            _EC + "generate_private_key", _EC + "derive_private_key",
            _EC + "EllipticCurvePublicKey.from_encoded_point", "ecdsa.SigningKey.generate",
        }:
            position = 1 if name == _EC + "derive_private_key" else 0
            curve = self._curve_arg(_arg(node, "curve", position))
            library = "ecdsa" if name.startswith("ecdsa.") else "cryptography"
            usage = "curve_selection" if name.endswith("from_encoded_point") else "key_generation"
            return self._elliptic(node, curve, library, usage)
        if name.startswith(_EC) and self._curve(name) and not self._embedded_curve(node):
            return self._elliptic(node, self._curve(name), "cryptography", "curve_selection")
        if name.startswith(_ASYM + "padding."):
            padding = _PADDINGS.get(name.rsplit(".", 1)[-1])
            if padding:
                return self._asset(padding, "cryptography", self._padding_role(node))
        if name == "cryptography.hazmat.primitives.hashes.SHA1":
            return self._asset("SHA-1", "cryptography", "hash")
        if family := _family_constructor(name):
            if family[0] not in {"EC", "RSA"}:
                return self._key_use(family)
        if isinstance(node.func, ast.Attribute):
            if key_evidence := self._key_method(node):
                return key_evidence
        if name.startswith(("coincurve.", "eth_keys.")) and name.rsplit(".", 1)[-1] in {
            "PrivateKey", "PublicKey", "PublicKeyXOnly", "sign", "sign_msg",
            "sign_msg_hash", "verify_signature", "recover_public_key_from_msg",
        }:
            member = name.rsplit(".", 1)[-1]
            library = name.split(".", 1)[0]
            if member == "PublicKeyXOnly":
                return {
                    "algorithm": "Schnorr-secp256k1", "curve": "secp256k1",
                    "key_size": 256, "library": library,
                    "usage_hint": "library_usage", "confidence": "medium",
                }
            usage = "signature" if member.startswith(("sign", "verify", "recover")) else "library_usage"
            return self._elliptic(node, "secp256k1", library, usage)
        return {}

    def _sized(self, family: str, bits: int | None, library: str, usage: str) -> dict:
        return self._asset(f"{family}-{bits}" if bits is not None else family, library, usage, bits=bits)

    def _elliptic(self, node: ast.AST, token: str, library: str, usage: str) -> dict:
        curve = curve_parameters(token)
        role = self._ec_role(node) if library == "cryptography" else None
        if library == "ecdsa" or (curve and curve[1] == "secp256k1"):
            family = "ECDSA"
            if library == "ecdsa" or role == "signature":
                usage = "signature"
        elif role:
            family = "ECDH" if role == "key_exchange" else "ECDSA"
            usage = role
        else:
            family = "EC"
        return {
            **self._asset(f"{family}-{curve[0]}" if curve else family, library, usage,
                          bits=curve[2] if curve else None),
            "curve": curve[1] if curve else None,
        }

    def _key_use(self, family: tuple[str, str]) -> dict:
        name, library = family
        usage = "key_exchange" if name in {"X25519", "X448"} else "signature"
        return {**self._asset(name, library, usage), "curve": name}

    def _key_method(self, node: ast.Call) -> dict:
        member = node.func.attr
        if member not in _PQC_SIGNATURE_METHODS | _KEM_METHODS | {"exchange"}:
            return {}
        family = self._known_family(node.func.value)
        if family is None:
            return {}
        algorithm, library = family
        if _pqc_identity(algorithm):
            role = _pqc_usage(algorithm)
            operations = _KEM_METHODS if role == "key_exchange" else _PQC_SIGNATURE_METHODS
            return self._asset(algorithm, library, role) if member in operations else {}
        if algorithm in {"Ed25519", "Ed448"} and member in _SIGNATURE_METHODS:
            return self._key_use(family)
        if algorithm in {"X25519", "X448"} and member == "exchange":
            return self._key_use(family)
        if algorithm == "EC":
            # The explicit ec.ECDH/ec.ECDSA argument is reported at its own location.
            explicit = any(
                isinstance(value, ast.Call) and self.references.get(value.func) in {_EC + "ECDH", _EC + "ECDSA"}
                for value in (*node.args, *(arg.value for arg in node.keywords))
            )
            if not explicit and member == "exchange":
                return self._asset("ECDH", library, "key_exchange")
            if not explicit and member in _SIGNATURE_METHODS:
                return self._asset("ECDSA", library, "signature")
        if algorithm == "RSA" and member in _SIGNATURE_METHODS | _ENCRYPTION_METHODS:
            usage = "signature" if member in _SIGNATURE_METHODS else "asymmetric_encryption"
            return self._asset("RSA", library, usage)
        return {}

    def _padding_role(self, node: ast.Call) -> str:
        parent = self.parents.get(node)
        if isinstance(parent, ast.keyword):
            parent = self.parents.get(parent)
        if isinstance(parent, ast.Call):
            name = (
                parent.func.attr if isinstance(parent.func, ast.Attribute) else
                parent.func.id if isinstance(parent.func, ast.Name) else ""
            )
            if name in _SIGNATURE_METHODS:
                return "signature"
            if name in _ENCRYPTION_METHODS:
                return "asymmetric_encryption"
        return "padding"


class PythonScanner(BaseScanner):
    def supports(self, path: Path) -> bool:
        return path.suffix.casefold() == ".py"

    def scan(self, source: Source) -> ScanResult:
        try:
            tree = ast.parse(source.text, filename=source.relative)
        except (SyntaxError, ValueError) as exc:
            line = getattr(exc, "lineno", None)
            location = f":{line}" if line else ""
            return ScanResult(
                warnings=[f"{source.relative}{location}: Python AST parse failed"],
                parser_mode="python_ast_error",
                parse_failed=True,
            )
        visitor = _PythonCalls(source, tree)
        visitor.visit(tree)
        visitor.emit()
        return visitor.result
