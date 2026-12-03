"""Local command line interface for scanning, reporting and comparing inventories."""

import json
import os
import tempfile
from enum import Enum
from pathlib import Path
from typing import Annotated

import typer
from pydantic import ValidationError
from rich.console import Console
from rich.table import Table
from typer.core import TyperGroup

try:
    from typer._click.exceptions import UsageError
except ImportError:  # Older Typer releases depend on external Click.
    from click.exceptions import UsageError

from .auditor.cache import CACHE_FILENAME
from .auditor.gpt_auditor import audit_findings
from .auditor.waivers import apply_waivers, is_waived, read_waivers
from .cbom.cyclonedx import build_cbom
from .cbom.validator import validate_cbom as validate_bom
from .config import Settings
from .reporting.diff import compare_documents, render_diff_markdown
from .reporting.markdown_report import (
    AuditDocument,
    build_audit_document,
    render_markdown,
    safe_text,
)
from .reporting.sarif import build_sarif
from .scanners.custom_rules import load_custom_rules
from .scanners.orchestrator import scan_repository


class _AuditorGroup(TyperGroup):
    def main(self, *args, standalone_mode=True, **kwargs):
        if not standalone_mode:
            return super().main(*args, standalone_mode=False, **kwargs)
        try:
            status = super().main(*args, standalone_mode=False, **kwargs)
        except UsageError as error:
            typer.echo(f"Error: {safe_text(error.format_message())}", err=True)
            raise SystemExit(1) from None
        except typer.Abort:
            typer.echo("Aborted!", err=True)
            raise SystemExit(1) from None
        raise SystemExit(status)


app = typer.Typer(
    cls=_AuditorGroup,
    help="Read-only cryptographic inventory and migration assessment.",
    no_args_is_help=True,
    pretty_exceptions_show_locals=False,
)
console = Console()


class FailThreshold(str, Enum):
    P0 = "P0"
    P1 = "P1"


def _fail(message: str) -> None:
    typer.echo(f"Error: {safe_text(message)}", err=True)
    raise typer.Exit(1)


def _atomic_write(path: Path, text: str) -> None:
    """Replace the directory entry instead of modifying any pre-existing linked inode."""
    temporary: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            dir=path.parent, prefix=f".{path.name}.", suffix=".tmp",
            delete=False, mode="w", encoding="utf-8", newline="\n",
        ) as handle:
            temporary = Path(handle.name)
            handle.write(text)
        os.replace(temporary, path)
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)


def _read_json(path: Path) -> object:
    with path.open(encoding="utf-8-sig") as handle:
        return json.load(handle)


def _read_diff_json(path: Path) -> object:
    def unique_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
        result: dict[str, object] = {}
        for name, value in pairs:
            if name in result:
                raise ValueError("duplicate JSON object member")
            result[name] = value
        return result

    def reject_constant(_: str) -> None:
        raise ValueError("non-finite JSON number")

    with path.open(encoding="utf-8-sig") as handle:
        return json.load(handle, object_pairs_hook=unique_object, parse_constant=reject_constant)


def _same_destination(left: Path, right: Path) -> bool:
    if left.resolve() == right.resolve():
        return True
    try:
        return left.samefile(right)
    except FileNotFoundError:
        return False


def _check_diff_destinations(inputs: tuple[Path, ...], destinations: tuple[Path, ...]) -> None:
    used = list(inputs)
    for destination in destinations:
        if any(_same_destination(destination, previous) for previous in used):
            raise ValueError("diff outputs must be separate from inputs and each other")
        used.append(destination)


def _cache_location(output: Path) -> Path:
    cache = output / ".rsa_auditor_cache"
    if cache.resolve() != cache:
        raise ValueError("the audit cache directory must not be a link")
    return cache


def _reject_cbom_errors(payload: object) -> None:
    errors = validate_bom(payload)
    if errors:
        _fail("\n".join(errors))


@app.command()
def scan(
    target_path: Annotated[Path, typer.Argument(help="Local repository directory.")],
    output_dir: Annotated[Path, typer.Option(help="Directory outside the scan target.")],
    no_llm: Annotated[bool, typer.Option("--no-llm", help="Explicitly select offline rules.")] = False,
    llm: Annotated[bool, typer.Option("--llm", help="Explicitly enable model review.")] = False,
    fail_on: Annotated[FailThreshold | None, typer.Option(help="Risk threshold.")] = None,
    exclude: Annotated[list[str] | None, typer.Option(help="Exclude a relative glob; repeatable.")] = None,
    sarif: Annotated[bool, typer.Option(help="Write results.sarif for SARIF 2.1.0 consumers.")] = False,
    sarif_include_suppressed: Annotated[
        bool, typer.Option(help="Include suppressed test and ignored findings in SARIF."),
    ] = False,
    waivers: Annotated[Path | None, typer.Option(help="Local YAML waiver policy.")] = None,
    rules_file: Annotated[Path | None, typer.Option(help="Local YAML rules for custom crypto APIs.")] = None,
    strict_coverage: Annotated[
        bool, typer.Option(help="Return 3 for incomplete scan coverage. A risk gate takes precedence."),
    ] = False,
) -> None:
    """Scan read-only. Exit codes are 0 success, 1 input error, 2 risk gate, and 3 coverage gate."""
    if no_llm and llm:
        _fail("--no-llm and --llm are mutually exclusive")
    if sarif_include_suppressed and not sarif:
        _fail("--sarif-include-suppressed requires --sarif")
    try:
        root = target_path.resolve(strict=True)
        output = output_dir.resolve()
        if not root.is_dir():
            _fail("the scan target must be a directory")
        if output.is_relative_to(root):
            _fail("the output directory must be outside the scan target")
        report_names = ["cbom.json", "audited_findings.json", "audit_report.md"]
        if sarif:
            report_names.append("results.sarif")
        destinations = [output / name for name in report_names]
        cache = _cache_location(output) if llm else None
        if cache is not None:
            destinations.append(cache / CACHE_FILENAME)
        skip_files = []
        for policy, label in ((waivers, "waiver"), (rules_file, "custom rules")):
            if policy is None:
                continue
            policy_path = policy.resolve(strict=True)
            if any(_same_destination(policy_path, destination) for destination in destinations):
                _fail(f"the {label} file must be separate from scan outputs")
            if policy_path.is_relative_to(root):
                skip_files.append(policy_path.relative_to(root).as_posix())
        waiver_set = read_waivers(waivers.resolve(strict=True)) if waivers is not None else None
        custom_rules = load_custom_rules(rules_file) if rules_file is not None else ()
        # Pass the spelling of the original target so the scanner can reject a linked root.
        raw, summary = scan_repository(
            target_path.absolute(), exclude=tuple(exclude or ()), skip_files=tuple(skip_files),
            custom_rules=custom_rules,
        )
        bom = build_cbom(raw, target_name=summary.target_name)
        _reject_cbom_errors(bom)
        settings = Settings.from_env() if llm else Settings()
        if llm and raw:
            typer.echo(
                f"模型审计开始（{settings.resolved_api_mode}，{len(raw)} 条发现，"
                f"网络超时 {settings.api_timeout:g} 秒）。",
                err=True,
            )
        result = audit_findings(raw, settings, use_llm=llm, cache_dir=cache)
        document = build_audit_document(
            raw, result.findings, summary, mode=result.mode,
            cbom_component_count=len(bom["components"]), redacted_count=result.redacted_count,
            warnings=result.warnings,
        )
        if waiver_set is not None:
            document = apply_waivers(document, waiver_set)
        for warning in document.warnings:
            typer.echo(safe_text(warning), err=True)
        rendered = render_markdown(document)
        sarif_data = build_sarif(document, include_suppressed=sarif_include_suppressed) if sarif else None
        output.mkdir(parents=True, exist_ok=True)
        _atomic_write(output / "cbom.json", json.dumps(bom, ensure_ascii=False, indent=2) + "\n")
        _atomic_write(output / "audited_findings.json", document.model_dump_json(indent=2) + "\n")
        _atomic_write(output / "audit_report.md", rendered)
        if sarif_data is not None:
            _atomic_write(output / "results.sarif", json.dumps(sarif_data, ensure_ascii=False, indent=2) + "\n")
    except ValidationError:
        _fail("scan or audit data failed internal validation")
    except (OSError, ValueError, RuntimeError) as error:
        _fail(str(error))

    table = Table("Mode", "Files scanned", "CBOM assets", "Findings")
    table.add_row(result.mode, str(summary.files_scanned), str(len(bom["components"])), str(len(raw)))
    console.print(table)
    typer.echo(f"Reports: {output}")

    coverage_failed = strict_coverage and (summary.files_skipped > 0 or bool(summary.unreadable_directories))
    if coverage_failed:
        typer.echo(
            f"Coverage incomplete: {summary.files_skipped} supported file(s) skipped, "
            f"{len(summary.unreadable_directories)} unreadable directory(s).", err=True,
        )
    if fail_on is not None:
        failing_tiers = {"P0"} if fail_on == FailThreshold.P0 else {"P0", "P1"}
        if any(
            item.hndl_risk_tier in failing_tiers
            and not item.is_false_positive
            and item.recommended_action != "IgnoreTestOrMock"
            and not is_waived(item)
            for item in document.findings
        ):
            raise typer.Exit(2)
    if coverage_failed:
        raise typer.Exit(3)


@app.command()
def report(
    audited_findings_json: Annotated[Path, typer.Argument(help="Generated audited_findings.json.")],
    output: Annotated[Path, typer.Option(help="Destination Markdown file.")],
) -> None:
    try:
        source = audited_findings_json.resolve(strict=True)
        destination = output.absolute()
        if destination.suffix.lower() != ".md" or destination.resolve() == source:
            _fail("select a Markdown destination separate from the input")
        document = AuditDocument.model_validate(_read_json(source))
        destination.parent.mkdir(parents=True, exist_ok=True)
        _atomic_write(destination, render_markdown(document))
    except ValidationError as error:
        locations = ["/".join(map(str, item["loc"])) for item in error.errors(include_input=False)]
        _fail(f"invalid audit document at {', '.join(locations)}")
    except (OSError, ValueError, RuntimeError) as error:
        _fail(str(error))
    typer.echo(f"Report: {destination}")


@app.command("validate-cbom")
def validate_cbom(
    cbom_json: Annotated[Path, typer.Argument(help="CycloneDX 1.6 JSON document.")],
) -> None:
    try:
        payload = _read_json(cbom_json)
    except (OSError, ValueError) as error:
        _fail(str(error))
    _reject_cbom_errors(payload)
    typer.echo("CycloneDX 1.6 CBOM is valid.")


@app.command()
def diff(
    baseline_json: Annotated[Path, typer.Argument(help="Baseline CBOM or audited_findings.json.")],
    current_json: Annotated[Path, typer.Argument(help="Current snapshot of the same type.")],
    output: Annotated[Path | None, typer.Option(help="Markdown destination; otherwise prints to stdout.")] = None,
    json_output: Annotated[Path | None, typer.Option(help="Optional JSON diff destination.")] = None,
    fail_on_regression: Annotated[bool, typer.Option(help="Return 2 on a new regression.")] = False,
    waivers: Annotated[Path | None, typer.Option(help="Local YAML waiver policy.")] = None,
) -> None:
    """Compare two snapshots without scanning source files or contacting a model."""
    try:
        baseline, current = baseline_json.resolve(strict=True), current_json.resolve(strict=True)
        markdown = output.absolute() if output is not None else None
        machine = json_output.absolute() if json_output is not None else None
        destinations = tuple(path for path in (markdown, machine) if path is not None)
        waiver_file = waivers.resolve(strict=True) if waivers is not None else None
        inputs = (baseline, current) if waiver_file is None else (baseline, current, waiver_file)
        _check_diff_destinations(inputs, destinations)
        waiver_set = read_waivers(waiver_file) if waiver_file is not None else None
        result = compare_documents(_read_diff_json(baseline), _read_diff_json(current), waivers=waiver_set)
        rendered = render_diff_markdown(result)
        for destination in destinations:
            destination.parent.mkdir(parents=True, exist_ok=True)
        if markdown is not None:
            _atomic_write(markdown, rendered)
        if machine is not None:
            _atomic_write(machine, json.dumps(result, ensure_ascii=False, indent=2) + "\n")
    except (OSError, ValueError, RuntimeError) as error:
        _fail(str(error))

    if markdown is None:
        typer.echo(rendered, nl=False)
    else:
        typer.echo(f"Diff report: {safe_text(str(markdown))}")
    if fail_on_regression and result["regressions"]:
        raise typer.Exit(2)


if __name__ == "__main__":
    app()
