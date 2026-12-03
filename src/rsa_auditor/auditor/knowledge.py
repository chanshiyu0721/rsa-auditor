"""Match only packaged, version-specific guidance. No runtime retrieval."""

import json
import re
from functools import lru_cache
from importlib.resources import files

from ..models import RawFinding
from .schemas import CryptoRole, MigrationReference

_EXACT_VERSION = re.compile(r"(?:(?:==|=)[ \t]*)?[vV]?(\d+(?:\.\d+){1,3})")


def exact_version(text: str | None) -> tuple[int, ...] | None:
    if not text or len(text) > 32:
        return None
    match = _EXACT_VERSION.fullmatch(text.strip())
    if not match:
        return None
    parts = tuple(int(part) for part in match[1].split("."))
    return parts + (0,) * (4 - len(parts))


@lru_cache(maxsize=1)
def _sources() -> tuple[dict, ...]:
    resource = files("rsa_auditor").joinpath("resources", "migration_sources.json")
    return tuple(json.loads(resource.read_text(encoding="utf-8"))["sources"])


def references_for(finding: RawFinding, role: CryptoRole) -> list[MigrationReference]:
    version = exact_version(finding.library_version)
    if version is None or not finding.library:
        return []

    language = finding.language.casefold()
    library = finding.library.casefold()
    matches = []
    for source in _sources():
        if role not in source["roles"]:
            continue
        if "languages" in source and language not in source["languages"]:
            continue
        if "libraries" in source and library not in source["libraries"]:
            continue
        minimum = exact_version(source.get("minimum"))
        maximum = exact_version(source.get("maximum_exclusive"))
        if (minimum is not None and version < minimum) or (maximum is not None and version >= maximum):
            continue
        matches.append(
            MigrationReference(
                title=source["title"], url=source["url"], source_version=source["source_version"]
            )
        )
    return matches
