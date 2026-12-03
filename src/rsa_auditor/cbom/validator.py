"""Validate JSON CBOMs without remote schema resolution."""

from __future__ import annotations

import json
from collections.abc import Iterator
from functools import lru_cache
from importlib.resources import files
from typing import Any

from jsonschema import Draft7Validator
from referencing import Registry, Resource

from ..security.redactor import redact_text

_MAIN_SCHEMA = "bom-1.6.schema.json"
_SCHEMA_NAMES = (_MAIN_SCHEMA, "spdx.schema.json", "jsf-0.82.schema.json")
_CRYPTO_REF_FIELDS = {"algorithmRef", "signatureAlgorithmRef", "subjectPublicKeyRef"}


@lru_cache(maxsize=1)
def _validator() -> Draft7Validator:
    schema_dir = files("rsa_auditor").joinpath("resources", "schemas")
    schemas = {
        name: json.loads(schema_dir.joinpath(name).read_text(encoding="utf-8")) for name in _SCHEMA_NAMES
    }
    registry: Registry = Registry()
    for schema in schemas.values():
        resource = Resource.from_contents(schema)
        identifier = schema["$id"]
        registry = registry.with_resource(identifier, resource)
        registry = registry.with_resource(identifier.replace("http://", "https://", 1), resource)
    return Draft7Validator(schemas[_MAIN_SCHEMA], registry=registry, format_checker=Draft7Validator.FORMAT_CHECKER)


def _objects(value: Any, location: tuple[str | int, ...] = ()) -> Iterator[tuple[tuple[str | int, ...], dict]]:
    if isinstance(value, dict):
        yield location, value
        for key, child in value.items():
            yield from _objects(child, (*location, key))
    elif isinstance(value, list):
        for index, child in enumerate(value):
            yield from _objects(child, (*location, index))


def _pointer(path: tuple[str | int, ...]) -> str:
    escaped = (redact_text(str(part)).text.replace("~", "~0").replace("/", "~1") for part in path)
    return "/" + "/".join(escaped)


def _check_inventory_contract(document: dict) -> Iterator[str]:
    """Enforce CBOM invariants that are outside the CycloneDX JSON Schema."""
    if document.get("specVersion") != "1.6":
        yield "/specVersion: expected CycloneDX 1.6"
    if "serialNumber" not in document:
        yield "/serialNumber: missing UUID URN"

    definitions: dict[str, tuple[str | int, ...]] = {}
    links: list[tuple[str, str]] = []
    for path, node in _objects(document):
        if isinstance(reference := node.get("bom-ref"), str):
            current = (*path, "bom-ref")
            prior = definitions.setdefault(reference, current)
            if prior != current:
                yield f"{_pointer(current)}: duplicate bom-ref (first defined at {_pointer(prior)})"

        if node.get("type") == "cryptographic-asset" and "cryptoProperties" not in node:
            yield f"{_pointer((*path, 'cryptoProperties'))}: required for a cryptographic asset"
        if "cryptoProperties" in node and node.get("type") != "cryptographic-asset":
            yield f"{_pointer((*path, 'type'))}: expected cryptographic-asset with cryptoProperties"

        if "cryptoProperties" in path:
            for field in _CRYPTO_REF_FIELDS:
                if isinstance(reference := node.get(field), str):
                    links.append((_pointer((*path, field)), reference))
            for field in ("cryptoRefArray", "algorithms"):
                for index, reference in enumerate(node.get(field, [])):
                    links.append((_pointer((*path, field, index)), reference))
        if len(path) == 2 and path[0] == "dependencies":
            if isinstance(reference := node.get("ref"), str):
                links.append((_pointer((*path, "ref")), reference))
            for key in ("dependsOn", "provides"):
                for index, reference in enumerate(node.get(key, [])):
                    links.append((_pointer((*path, key, index)), reference))

    for location, reference in links:
        if reference not in definitions:
            yield f"{location}: unresolved bom-ref"


def validate_cbom(document: object) -> list[str]:
    """Return path-specific errors; an empty list indicates a valid CBOM."""
    failures = [
        f"{_pointer(tuple(error.absolute_path))}: failed JSON Schema constraint {error.validator!r}"
        for error in _validator().iter_errors(document)
    ]
    # Schema validation covers shapes before the cross-reference checks inspect them.
    if failures:
        return sorted(set(failures))
    if not isinstance(document, dict):
        return ["/: expected a JSON object"]
    return sorted(set(_check_inventory_contract(document)))
