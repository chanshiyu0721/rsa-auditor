"""Static JavaScript and TypeScript cryptographic evidence from trusted imports."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
import re

from .base import BaseScanner, CLikeSource, ScanResult, Source, c_like_source, curve_parameters


_TYPESCRIPT = {".ts", ".mts", ".cts"}
_EXTENSIONS = _TYPESCRIPT | {".js", ".mjs", ".cjs"}
_MODULES = {
    "crypto": "node:crypto", "node:crypto": "node:crypto",
    "jsonwebtoken": "jsonwebtoken", "jose": "jose", "ethers": "ethers",
    "viem": "viem", "viem/accounts": "viem", "@noble/secp256k1": "@noble/secp256k1",
    "secp256k1": "secp256k1",
}
_IDENTIFIER = re.compile(r"(?:[^\W\d]|[$])(?:[\w$])*")
_TOKEN = re.compile(
    r"""\s+|//[^\r\n]*|/\*[\s\S]*?(?:\*/|\Z)|"""
    r""""(?:\\[\s\S]|[^"\\\r\n])*"|'(?:\\[\s\S]|[^'\\\r\n])*'|"""
    r"""\x60(?:\\[\s\S]|[^\x60\\])*(?:\x60|\Z)|"""
    r"""(?:[^\W\d]|[$])(?:[\w$])*|\d+|\?\.|=>|\.\.\.|[^\s]"""
)
_REGEX_LITERAL = re.compile(r"/(?:\\[^\r\n]|\[(?:\\[^\r\n]|[^\]\\\r\n])*\]|[^/\\\[\r\n])+/[a-zA-Z]*")
_REGEX_START = frozenset({"=", "(", "[", "{", ",", ":", ";", "return", "case", "=>", "!", "?", "&", "|"})
_OPEN = {"(": ")", "[": "]", "{": "}"}
_SIGNATURE_METHODS = frozenset({"sign", "verify"})
_RSA_ENCRYPT = frozenset({"publicEncrypt", "privateDecrypt", "privateEncrypt", "publicDecrypt"})
_JWA = {
    "RS256": ("RSA-RS256", None, None),
    "RS384": ("RSA-RS384", None, None),
    "RS512": ("RSA-RS512", None, None),
    "ES256": ("ECDSA-P256", "secp256r1", 256),
    "ES256K": ("ECDSA-secp256k1", "secp256k1", 256),
}
_JOSE_SIGNERS = {"SignJWT", "CompactSign", "FlattenedSign", "GeneralSign"}
_VIEM_ACCOUNTS = {"privateKeyToAccount", "mnemonicToAccount", "hdKeyToAccount"}
_VIEM_SIGN = {"sign", "signMessage", "signTypedData", "signTransaction", "signAuthorization"}
_ETHERS_KEYS = {"Wallet", "SigningKey", "HDNodeWallet"}
_NOBLE_SIGNS = {
    "sign", "signAsync", "verify", "getPublicKey", "recoverPublicKey", "recoverPublicKeyAsync",
    "ecdsaSign", "ecdsaVerify", "ecdsaRecover", "publicKeyCreate",
}


@dataclass(frozen=True, slots=True)
class _Token:
    text: str
    start: int
    end: int
    kind: str


@dataclass(frozen=True, slots=True)
class _Binding:
    library: str
    members: tuple[str, ...] = ()
    instance: bool = False

    def child(self, member: str) -> _Binding:
        if not self.members and not self.instance and member in {"default", self.library}:
            return self
        return _Binding(self.library, (*self.members, member), self.instance)


@dataclass(frozen=True, slots=True)
class _Expression:
    name: str
    start: int
    binding: _Binding | None


def _tokenize(text: str) -> list[_Token]:
    tokens: list[_Token] = []
    offset = 0
    if text.startswith("#!"):
        offset = text.find("\n")
        if offset < 0:
            return tokens
    while offset < len(text):
        match = _TOKEN.match(text, offset)
        if match is None:
            offset += 1
            continue
        literal = match[0]
        end = match.end()
        if literal.isspace() or literal.startswith(("//", "/*")):
            offset = end
            continue
        if literal == "/" and (not tokens or tokens[-1].text in _REGEX_START):
            if regex := _REGEX_LITERAL.match(text, offset):
                tokens.append(_Token(regex[0], offset, regex.end(), "opaque"))
                offset = regex.end()
                continue
        if literal[0] in "'\x22" and len(literal) >= 2:
            token = _Token(literal[1:-1], offset, end, "string")
        elif literal.startswith("\x60"):
            token = _Token(literal, offset, end, "opaque")
        elif _IDENTIFIER.fullmatch(literal):
            token = _Token(literal, offset, end, "name")
        elif literal.isdecimal() and literal.isascii():
            token = _Token(literal, offset, end, "number")
        else:
            token = _Token(literal, offset, end, "punct")
        tokens.append(token)
        offset = end
    return tokens


class _JavaScriptEvidence:
    def __init__(self, parsed: CLikeSource, language: str):
        self.parsed = parsed
        self.language = language
        self.tokens = _tokenize(parsed.source.text)
        self.pairs = self._match_delimiters()
        self.scopes: list[dict[str, _Binding | None]] = [{}]
        self.scope_ends: list[int] = []
        self.declaration_names: set[int] = set()
        self.calls: list[tuple[int, _Binding | None]] = []
        self.result = ScanResult(parser_mode=parsed.mode, parse_failed=parsed.parse_failed)

    def _text(self, index: int) -> str:
        return self.tokens[index].text if 0 <= index < len(self.tokens) else ""

    def _punct(self, index: int, text: str) -> bool:
        return 0 <= index < len(self.tokens) and self.tokens[index].kind == "punct" and self._text(index) == text

    def _match_delimiters(self) -> dict[int, int]:
        pairs: dict[int, int] = {}
        stack: list[tuple[int, str]] = []
        for i, token in enumerate(self.tokens):
            if token.kind != "punct":
                continue
            if token.text in _OPEN:
                stack.append((i, _OPEN[token.text]))
            elif stack and token.text == stack[-1][1]:
                start, _ = stack.pop()
                pairs.update({start: i, i: start})
        return pairs

    def _lookup(self, name: str) -> _Binding | None:
        for scope in reversed(self.scopes):
            if name in scope:
                return scope[name]
        return None

    def _bound(self, name: str) -> bool:
        return any(name in scope for scope in reversed(self.scopes))

    def _segments(self, start: int, end: int) -> list[tuple[int, int]]:
        """Break a comma list into item bounds without descending into nested expressions."""
        begin = start
        sections = []
        index = start
        while index < end:
            if self.tokens[index].kind == "punct":
                if self._text(index) in _OPEN and index in self.pairs:
                    index = self.pairs[index] + 1
                    continue
                if self._text(index) == ",":
                    if begin < index:
                        sections.append((begin, index))
                    begin = index + 1
            index += 1
        if begin < end:
            sections.append((begin, end))
        return sections

    def _literal(self, section: tuple[int, int], kind: str = "string") -> str | None:
        first, stop = section
        if stop == first + 1 and self.tokens[first].kind == kind:
            return self._text(first)
        return None

    def _module(self, index: int) -> _Binding | None:
        if self.tokens[index].kind != "string":
            return None
        name = _MODULES.get(self._text(index))
        return _Binding(name) if name else None

    def _import(self, start: int) -> None:
        if self._text(start + 1) == "type" or self._punct(start + 1, "("):
            return
        end = start + 1
        while end < min(len(self.tokens), start + 200):
            token = self.tokens[end]
            if token.kind == "string" or token.text in {";", "="}:
                break
            if token.text in {"import", "const", "let", "export", "function"}:
                return
            end += 1
        if end >= len(self.tokens):
            return
        if self._punct(end, "="):
            if end == start + 2 and self._text(end + 1) == "require":
                self._bind(end - 1, self._initializer(end + 1))
            return
        if self._text(end - 1) != "from" or not (module := self._module(end)):
            return
        cursor = start + 1
        if self.tokens[cursor].kind == "name":
            self._bind(cursor, module)
            cursor += 1
            if self._punct(cursor, ","):
                cursor += 1
        if self._punct(cursor, "*") and self._text(cursor + 1) == "as":
            self._bind(cursor + 2, module)
        elif self._punct(cursor, "{") and cursor in self.pairs:
            for first, stop in self._segments(cursor + 1, self.pairs[cursor]):
                if self._text(first) == "type" or self.tokens[first].kind != "name":
                    continue
                identifier = first + 2 if self._text(first + 1) == "as" else first
                if identifier < stop:
                    self._bind(identifier, module.child(self._text(first)))

    def _bind(self, index: int, binding: _Binding | None) -> None:
        if 0 <= index < len(self.tokens) and self.tokens[index].kind == "name":
            self.scopes[-1][self._text(index)] = binding
            self.declaration_names.add(index)

    def _declaration(self, start: int) -> None:
        left = start + 1
        if left >= len(self.tokens):
            return
        pattern = self._punct(left, "{") and left in self.pairs
        if not pattern and self.tokens[left].kind != "name":
            return
        terminal = self.pairs[left] if pattern else left
        equals = terminal + 1
        if self._punct(equals, ":"):
            # TypeScript annotation. Require a local assignment, not a later statement.
            equals += 1
            while equals < len(self.tokens) and equals <= terminal + 48:
                if self._punct(equals, "=") or self._text(equals) in {";", ",", "}", "const", "let", "var"}:
                    break
                equals += 1
        binding = self._initializer(equals + 1) if self._punct(equals, "=") else None
        if not pattern:
            self._bind(left, binding)
            return
        for first, stop in self._segments(left + 1, terminal):
            key = self._text(first)
            if self.tokens[first].kind not in {"name", "string"}:
                continue
            identifier = first + 2 if self._punct(first + 1, ":") else first
            if identifier < stop:
                self._bind(identifier, binding.child(key) if binding else None)

    def _initializer(self, start: int) -> _Binding | None:
        while self._text(start) in {"new", "await"}:
            start += 1
        if start >= len(self.tokens) or self.tokens[start].kind != "name":
            return None
        end = start
        while end - start < 250:
            if self._text(end + 1) in {".", "?."} and end + 2 < len(self.tokens):
                if self.tokens[end + 2].kind != "name":
                    break
                end += 2
            elif self._punct(end + 1, "(") and end + 1 in self.pairs:
                end = self.pairs[end + 1]
            else:
                break
        if self._text(end + 1) in {"?", "&", "|", "+"}:
            return None
        expression = self._expression(end)
        return expression.binding if expression else None

    def _expression(self, end: int, depth: int = 0) -> _Expression | None:
        if end < 0 or depth > 32:
            return None
        token = self.tokens[end]
        if self._punct(end, ")") and end in self.pairs:
            start = self.pairs[end]
            call = self._expression(start - 1, depth + 1)
            if call is None:
                return None
            arguments = self._segments(start + 1, end)
            if call.name in {"require", "import"} and not self._bound(call.name) and len(arguments) == 1:
                module = self._module(arguments[0][0]) if self._literal(arguments[0]) else None
                return _Expression(call.name, call.start, module)
            if call.binding:
                return _Expression(call.name, call.start, self._return_binding(call.binding))
            return call
        if token.kind != "name":
            return None
        if self._punct(end - 1, ".") or self._punct(end - 1, "?."):
            left = self._expression(end - 2, depth + 1)
            if left:
                binding = left.binding.child(token.text) if left.binding else None
                return _Expression(f"{left.name}.{token.text}", left.start, binding)
            return None
        return _Expression(token.text, end, self._lookup(token.text))

    @staticmethod
    def _return_binding(binding: _Binding) -> _Binding | None:
        members = binding.members
        if binding.instance:
            if (
                binding.library == "jose" and len(members) == 2 and members[0] in _JOSE_SIGNERS
                and members[1] in {
                    "setProtectedHeader", "setIssuedAt", "setExpirationTime", "setNotBefore",
                    "setIssuer", "setAudience", "setSubject", "setJti", "addSignature",
                }
            ):
                return _Binding(binding.library, members[:1], True)
            return None
        if binding.library == "node:crypto" and members in {("createSign",), ("createVerify",)}:
            return _Binding(binding.library, members, True)
        if binding.library == "jose" and len(members) == 1 and members[0] in _JOSE_SIGNERS:
            return _Binding(binding.library, members, True)
        if binding.library == "ethers" and members and members[0] in _ETHERS_KEYS:
            if len(members) == 1 or members[1] in {"createRandom", "fromPhrase", "fromMnemonic"}:
                return _Binding(binding.library, members[:1], True)
        if binding.library == "viem" and len(members) == 1 and members[0] in _VIEM_ACCOUNTS:
            return _Binding(binding.library, ("account",), True)
        return None

    def _parameter_bindings(self, last: int, *, single: bool = False) -> dict[str, None]:
        if single and last >= 0 and self.tokens[last].kind == "name":
            return {self._text(last): None}
        if not self._punct(last, ")") or last not in self.pairs:
            return {}
        start = self.pairs[last]
        if self._text(start - 1) in {"if", "while", "for", "switch", "with"}:
            return {}
        names: dict[str, None] = {}
        for first, stop in self._segments(start + 1, last):
            if self._punct(first, "..."):
                first += 1
            if first >= stop:
                continue
            if self.tokens[first].kind == "name":
                names[self._text(first)] = None
            elif self._punct(first, "{") and first in self.pairs:
                for key, end in self._segments(first + 1, self.pairs[first]):
                    binding = key + 2 if self._punct(key + 1, ":") else key
                    if self._punct(binding, "..."):
                        binding += 1
                    if binding < end and self.tokens[binding].kind == "name":
                        names[self._text(binding)] = None
        return names

    def _block_bindings(self, opener: int) -> dict[str, None]:
        arrow = self._punct(opener - 1, "=>")
        return self._parameter_bindings(opener - (2 if arrow else 1), single=arrow)

    def _arrow_end(self, first: int) -> int:
        current = first
        while current < len(self.tokens):
            token = self.tokens[current]
            if token.kind == "punct":
                if token.text in _OPEN and current in self.pairs:
                    current = self.pairs[current] + 1
                    continue
                if token.text in {",", ";", ")", "]", "}"}:
                    return current
            elif current > first and token.kind == "name" and token.text in {
                "const", "let", "var", "return", "throw", "function", "export", "import", "class",
            }:
                if "\n" in self.parsed.source.text[self.tokens[current - 1].end:token.start]:
                    return current
            current += 1
        return current

    def _property(self, section: tuple[int, int], name: str) -> tuple[int, int] | None:
        start, stop = section
        if not self._punct(start, "{") or self.pairs.get(start) != stop - 1:
            return None
        # Reject spreads and computed keys, which may override the visible value.
        properties = self._segments(start + 1, stop - 1)
        if any(self._text(first) in {"...", "["} for first, _ in properties):
            return None
        matching = [
            (first + 2, end) for first, end in properties
            if self._text(first) == name and self._punct(first + 1, ":") and end > first + 2
        ]
        return matching[-1] if matching else None

    def _list_literals(self, section: tuple[int, int] | None) -> list[str]:
        if not section:
            return []
        first, stop = section
        if not self._punct(first, "[") or self.pairs.get(first) != stop - 1:
            return []
        return [
            value for item in self._segments(first + 1, stop - 1)
            if (value := self._literal(item)) is not None
        ]

    @staticmethod
    def _direct_role(binding: _Binding | None) -> str | None:
        if not binding or binding.library != "node:crypto" or not binding.members:
            return None
        member = binding.members[-1]
        if not binding.instance and len(binding.members) == 1:
            if member in _SIGNATURE_METHODS:
                return "signature"
            if member in _RSA_ENCRYPT:
                return "asymmetric_encryption"
        if binding.instance and binding.members in {("createSign", "sign"), ("createVerify", "verify")}:
            return "signature"
        return None

    def _emit(
        self, start: int, end: int, library: str, symbol: str, algorithm: str, usage: str,
        *, bits: int | None = None, curve: str | None = None,
    ) -> None:
        source = self.parsed.source
        offset = self.tokens[start].start
        self.result.findings.append(source.finding(
            line=source.line_at(offset), end_line=source.line_at(self.tokens[end].end - 1),
            scanner="js_ts_scanner", language=self.language, symbol_name=symbol,
            asset_type="algorithm", algorithm=algorithm, key_size=bits, curve=curve,
            usage_hint=usage, library=library, confidence="high",
            enclosing_context=self.parsed.context(offset),
        ))

    def _node_crypto(self, expression: _Expression, close: int, arguments: list[tuple[int, int]]) -> None:
        if expression.binding.instance or len(expression.binding.members) != 1:
            return
        function = expression.binding.members[0]
        selector = self._literal(arguments[0]) if arguments else None
        if function in {"generateKeyPair", "generateKeyPairSync"} and selector:
            name = selector.casefold()
            bits = curve = None
            usage = "key_generation"
            if name in {"rsa", "rsa-pss", "dsa"}:
                size = self._property(arguments[1], "modulusLength") if len(arguments) > 1 else None
                literal = self._literal(size, "number") if size else None
                bits = (int(literal) or None) if literal and len(literal) <= 8 else None
                algorithm = name.upper() + (f"-{bits}" if bits else "")
                if name in {"rsa-pss", "dsa"}:
                    usage = "signature"
            elif name == "ec":
                group = self._property(arguments[1], "namedCurve") if len(arguments) > 1 else None
                token = self._literal(group) if group else None
                params = curve_parameters(token) if token else None
                if params:
                    display, curve, bits = params
                    family = "ECDSA" if curve == "secp256k1" else "EC"
                    algorithm = f"{family}-{display}"
                else:
                    algorithm = "EC"
            elif name in {"ed25519", "ed448", "x25519", "x448"}:
                algorithm = name.capitalize() if name.startswith("ed") else name.upper()
                curve = algorithm
                usage = "signature" if name.startswith("ed") else "key_exchange"
            else:
                return
            self._emit(expression.start, close, "node:crypto", expression.name, algorithm, usage, bits=bits, curve=curve)
        elif function in {"createSign", "createVerify"} and selector:
            rsa = re.fullmatch(r"(?i)(?:RSA-(SHA(?:1|224|256|384|512))|(SHA(?:1|224|256|384|512))withRSA(?:Encryption)?)", selector)
            ecdsa = re.fullmatch(r"(?i)ECDSA-(?:WITH-)?(SHA(?:1|224|256|384|512))", selector)
            digest = re.fullmatch(r"(?i)SHA-?(1|224|256|384|512)", selector)
            if rsa:
                algorithm = (rsa[1] or rsa[2]).upper() + "withRSA"
            elif ecdsa:
                algorithm = "ECDSA-with-" + ecdsa[1].upper()
            elif digest:
                algorithm = f"DigitalSignature-SHA-{digest[1]}"
            else:
                algorithm = "DigitalSignature"
            self._emit(expression.start, close, "node:crypto", expression.name, algorithm, "signature")
        elif function == "createECDH" and selector:
            parameters = curve_parameters(selector)
            display, curve, bits = parameters or (None, None, None)
            algorithm = f"ECDH-{display}" if display else "ECDH"
            self._emit(
                expression.start, close, "node:crypto", expression.name,
                algorithm, "key_exchange", bits=bits, curve=curve,
            )

    def _jwt(self, expression: _Expression, close: int, arguments: list[tuple[int, int]]) -> None:
        binding = expression.binding
        members = binding.members
        if not members:
            return
        member = members[-1]
        ids: list[str] = []
        if binding.library == "jsonwebtoken" and not binding.instance and len(members) == 1:
            options = arguments[2] if len(arguments) > 2 else None
            if member == "sign" and options and (field := self._property(options, "algorithm")):
                if value := self._literal(field):
                    ids.append(value)
            elif member == "verify" and options:
                ids.extend(self._list_literals(self._property(options, "algorithms")))
        elif binding.library == "jose":
            if binding.instance and len(members) == 2 and members[0] in _JOSE_SIGNERS:
                if member == "setProtectedHeader" and arguments:
                    if (field := self._property(arguments[0], "alg")) and (value := self._literal(field)):
                        ids.append(value)
            elif not binding.instance and len(members) == 1:
                if member in {"jwtVerify", "compactVerify", "flattenedVerify", "generalVerify"}:
                    if len(arguments) > 2:
                        ids.extend(self._list_literals(self._property(arguments[2], "algorithms")))
                elif member in {"importPKCS8", "importSPKI", "importJWK", "generateKeyPair"}:
                    index = 0 if member == "generateKeyPair" else 1
                    if len(arguments) > index and (value := self._literal(arguments[index])):
                        ids.append(value)
        for jwa in dict.fromkeys(ids):
            if jwa in _JWA:
                algorithm, curve, bits = _JWA[jwa]
                self._emit(
                    expression.start, close, binding.library, f"{expression.name} [{jwa}]",
                    algorithm, "signature", bits=bits, curve=curve,
                )

    def _web3(self, expression: _Expression, close: int) -> None:
        binding = expression.binding
        members = binding.members
        if not members:
            return
        last = members[-1]
        recognized = False
        if binding.library == "ethers":
            if binding.instance:
                recognized = members[0] in _ETHERS_KEYS and (
                    last in _VIEM_SIGN | {"signDigest", "recoverPublicKey"}
                )
            elif len(members) == 1:
                recognized = last in _ETHERS_KEYS | {"recoverAddress", "verifyMessage", "verifyTypedData"}
            else:
                recognized = members[0] in _ETHERS_KEYS and last in {
                    "createRandom", "fromPhrase", "fromMnemonic", "computePublicKey", "recoverPublicKey",
                }
        elif binding.library == "viem":
            recognized = (
                binding.instance and members[0] == "account" and last in _VIEM_SIGN
            ) or (
                not binding.instance and len(members) == 1 and last in _VIEM_ACCOUNTS | _VIEM_SIGN | {
                    "recoverAddress", "recoverMessageAddress", "recoverTypedDataAddress",
                    "recoverTransactionAddress", "recoverPublicKey",
                }
            )
        elif binding.library in {"@noble/secp256k1", "secp256k1"}:
            recognized = not binding.instance and len(members) == 1 and last in _NOBLE_SIGNS
        if recognized:
            self._emit(
                expression.start, close, binding.library, expression.name,
                "ECDSA-secp256k1", "signature", bits=256, curve="secp256k1",
            )
        elif (
            binding.library in {"@noble/secp256k1", "secp256k1"} and len(members) == 1
            and last in {"getSharedSecret", "ecdh"}
        ) or (binding.library == "ethers" and binding.instance and last == "computeSharedSecret"):
            self._emit(
                expression.start, close, binding.library, expression.name,
                "ECDH-secp256k1", "key_exchange", bits=256, curve="secp256k1",
            )

    def _usable(self, index: int, *types: str) -> bool:
        if self.parsed.tree is None:
            return True
        offset = self.tokens[index].start
        return (
            not self.parsed.has_structure(offset, "regex", "template_string", "string", "comment")
            and self.parsed.has_structure(offset, *types)
        )

    def _call(self, opening: int) -> None:
        if opening not in self.pairs:
            return
        close = self.pairs[opening]
        prior = opening - 2 if self._punct(opening - 1, "?.") else opening - 1
        expression = self._expression(prior)
        binding = expression.binding if expression else None
        self.calls.append((close, binding))
        if binding is None or not self._usable(prior, "call_expression", "new_expression"):
            return
        arguments = self._segments(opening + 1, close)
        if binding.library == "node:crypto":
            self._node_crypto(expression, close, arguments)
        elif binding.library in {"jose", "jsonwebtoken"}:
            self._jwt(expression, close, arguments)
        else:
            self._web3(expression, close)

    def scan(self) -> ScanResult:
        padding = _Binding("node:crypto", ("constants", "RSA_PKCS1_PADDING"))
        for i, token in enumerate(self.tokens):
            while self.scope_ends and self.scope_ends[-1] <= i:
                self.scope_ends.pop()
                self.scopes.pop()
            while self.calls and self.calls[-1][0] <= i:
                self.calls.pop()
            if token.kind == "name":
                if token.text == "import":
                    self._import(i)
                elif token.text in {"const", "let", "var"}:
                    self._declaration(i)
                elif token.text == "function" and self._punct(i + 2, "("):
                    self._bind(i + 1, None)
                elif (
                    i not in self.declaration_names and self._punct(i + 1, "=")
                    and not (self._punct(i - 1, ".") or self._punct(i - 1, "?."))
                    and self._bound(token.text)
                    and not self._punct(i + 2, "=")
                ):
                    self._bind(i, self._initializer(i + 2))
                elif i not in self.declaration_names and (
                    token.text == "RSA_PKCS1_PADDING" or self._lookup(token.text) == padding
                ) and self._usable(i, "identifier", "member_expression"):
                    expression = self._expression(i)
                    if expression and expression.binding == padding:
                        role = self._direct_role(self.calls[-1][1]) if self.calls else None
                        self._emit(
                            expression.start, i, "node:crypto", expression.name,
                            "PKCS1-v1_5", role or "padding",
                        )
            elif token.kind == "punct":
                if token.text == "(":
                    self._call(i)
                elif token.text == "{":
                    self.scopes.append(self._block_bindings(i))
                    self.scope_ends.append(self.pairs.get(i, len(self.tokens)))
                elif token.text == "=>" and not self._punct(i + 1, "{"):
                    parameters = self._parameter_bindings(i - 1, single=True)
                    if parameters:
                        self.scopes.append(parameters)
                        self.scope_ends.append(self._arrow_end(i + 1))
        return self.result


class JsTsScanner(BaseScanner):
    def supports(self, path: Path) -> bool:
        return path.suffix.casefold() in _EXTENSIONS

    def scan(self, source: Source) -> ScanResult:
        language = "typescript" if source.path.suffix.casefold() in _TYPESCRIPT else "javascript"
        return _JavaScriptEvidence(c_like_source(source, language), language).scan()
