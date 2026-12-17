#!/usr/bin/env python3
"""Scan every scanner input of the corpus and write a summary.

Usage::

    python corpus/agentcore/corpus_run.py
    python corpus/agentcore/corpus_run.py --scanner "python -m threatcode"
    python corpus/agentcore/corpus_run.py --only awslabs/agentcore-samples

For every unit of the manifest the script takes the scanner inputs that its recorded
outcome names (a template as it is, the templates of ``cdk synth``, the plan JSON of
``terraform plan``), runs ``threatcode scan <input> --format json --no-llm`` on each,
and writes one result file per unit under ``scan/`` in the cache. Then it writes
``scan/summary.json`` and ``scan/summary.md``:

- units scanned, and units that could not be evaluated, with the cause;
- findings by rule and severity;
- the findings of the access analysis, in three kinds, each by class and certainty:
  attack paths, role-level findings, and the notes on roles that were not evaluated.

The script reads a report as data and knows nothing about particular rules, so it
needs no change when the scanner gains AgentCore rules and path findings. Which kind
a finding of the access analysis is comes from its rule family, as
``corpus_label.classify`` reads it from the rule id (the one place that does); its
class is its rule id and its certainty is what the finding states.

``threatcode scan`` writes its report in every case and exits 0 when nothing is at or
above its gate, 1 when something is, and 2 when the scan is incomplete or failed. An
input scanned with 0 or 1 and a report is scanned. With 2 the report says why in its
coverage errors, which the result keeps: an input of which the scanner parsed something
is scanned, with those errors beside its findings (an AgentCore role it could not
evaluate is one), and an input it parsed nothing of (a file that is not valid YAML) is
a scanner error whose detail is the errors. Any other exit, or no report, is a scanner
error too.

The scanner reads files that came out of a container or a clone. They are passed as
paths only, and only when they are regular files reached through no link.
"""

from __future__ import annotations

import argparse
import json
import os
import shlex
import shutil
import subprocess
import sys
import tempfile
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any, Final

import corpus_common as common
import corpus_label
from corpus_common import Cache, CorpusError, Manifest, Unit

SCAN_TIMEOUT_SECONDS: Final = 600
MAX_INPUT_BYTES: Final = 100_000_000
NOT_STATED: Final = "not stated"
SEVERITIES: Final = ("critical", "high", "medium", "low", "info")
# The exit codes of ``threatcode scan`` that leave a complete report, and the one of an
# incomplete or failed scan, whose report says why in its coverage errors.
EXITS_COMPLETE: Final = (0, 1)
EXIT_INCOMPLETE: Final = 2
MAX_ERROR_TEXT: Final = 300

# Unit statuses.
SCANNED: Final = "scanned"
PARTLY_SCANNED: Final = "partly_scanned"
NOT_EVALUATED: Final = "not_evaluated"

# Why a unit could not be evaluated.
CAUSE_NO_OUTCOME: Final = "no recorded outcome"
CAUSE_SKIPPED: Final = "synthesis skipped"
CAUSE_FAILED: Final = "synthesis failed"
CAUSE_MISSING: Final = "scanner input missing from the cache"
CAUSE_SCANNER: Final = "scanner error"


def default_scanner() -> list[str]:
    """The ``threatcode`` of this checkout's virtual environment, else the one on PATH."""
    local = common.REPO_ROOT / ".venv" / "bin" / "threatcode"
    if local.is_file():
        return [str(local)]
    found = shutil.which("threatcode")
    if found is None:
        raise CorpusError("no threatcode program found: give one with --scanner")
    return [found]


def scanner_environment() -> dict[str, str]:
    """The environment of a scan: the caller's, without anything that looks like a secret.

    A scan needs none: it runs with ``--no-llm`` and reads one local file.
    """
    hidden = ("KEY", "TOKEN", "SECRET", "PASSWORD", "CREDENTIAL", "AWS_")
    return {
        name: value
        for name, value in os.environ.items()
        if not any(word in name.upper() for word in hidden)
    }


def scanner_version(scanner: Sequence[str]) -> str:
    try:
        done = subprocess.run(  # noqa: S603 - the scanner command the caller named, no shell
            [*scanner, "--version"],
            capture_output=True,
            timeout=120,
            check=False,
            env=scanner_environment(),
        )
    except (OSError, subprocess.TimeoutExpired) as error:
        raise CorpusError(f"the scanner {list(scanner)} cannot be started: {error}") from error
    if done.returncode != 0:
        text = done.stderr.decode("utf-8", "replace").strip()
        raise CorpusError(f"the scanner {list(scanner)} does not run: {common.tail(text, 300)}")
    return common.safe_text(done.stdout.decode("utf-8", "replace")).strip()


def is_plain_file(path: Path, base: Path) -> bool:
    """Whether ``path`` is a regular file below ``base`` that no link leads to."""
    try:
        relative = path.relative_to(base)
    except ValueError:
        return False
    current = base
    for part in relative.parts:
        current = current / part
        if current.is_symlink():
            return False
    return current.is_file() and current.stat().st_size <= MAX_INPUT_BYTES


def scan_input(scanner: Sequence[str], path: Path, workdir: Path) -> dict[str, Any]:
    """Scan one file. The result holds the report, or the error text when none was left."""
    report_path = workdir / "report.json"
    report_path.unlink(missing_ok=True)
    command = [
        *scanner,
        "scan",
        str(path),
        "--format",
        "json",
        "--output",
        str(report_path),
        "--no-llm",
    ]
    try:
        done = subprocess.run(  # noqa: S603 - the scanner command the caller named, no shell
            command,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            timeout=SCAN_TIMEOUT_SECONDS,
            check=False,
            env=scanner_environment(),
            cwd=workdir,
        )
    except subprocess.TimeoutExpired:
        return {"status": "error", "error": f"timed out after {SCAN_TIMEOUT_SECONDS} s"}
    except OSError as error:
        return {"status": "error", "error": f"the scanner could not be started: {error}"}
    result: dict[str, Any] = {"exit_code": done.returncode}
    try:
        # where text of a downloaded repository enters: the report echoes its names
        report = common.safe_json(json.loads(report_path.read_text(encoding="utf-8")))
    except (OSError, ValueError, RecursionError):
        report = None
    if not isinstance(report, dict) or not isinstance(report.get("threats"), list):
        report = None
    if report is not None and done.returncode in EXITS_COMPLETE:
        result.update(status=SCANNED, report=report)
    elif report is not None and done.returncode == EXIT_INCOMPLETE:
        errors = coverage_errors(report)
        result["coverage_errors"] = errors
        if parsed_anything(report):
            result.update(status=SCANNED, report=report)
        else:
            detail = " | ".join(f"{error['code']}: {error['message']}" for error in errors)
            result.update(status="error", error=common.tail(detail, 1000) or "nothing was parsed")
    else:
        text = common.safe_text(done.stderr.decode("utf-8", "replace")).strip()
        written = "a report" if report is not None else "no report"
        result.update(
            status="error",
            error=common.tail(text, 1000) or f"exit code {done.returncode} with {written}",
        )
    return result


def coverage_errors(report: Mapping[str, Any]) -> list[dict[str, str]]:
    """The coverage errors of a report, each as its code and message."""
    coverage = report.get("coverage")
    errors = coverage.get("errors") if isinstance(coverage, dict) else None
    found = []
    for error in errors if isinstance(errors, list) else []:
        if isinstance(error, dict):
            code = error.get("code")
            message = error.get("message")
            found.append(
                {
                    "code": code if isinstance(code, str) and code else NOT_STATED,
                    "message": common.tail(str(message or ""), MAX_ERROR_TEXT),
                }
            )
    return found


def parsed_anything(report: Mapping[str, Any]) -> bool:
    """Whether the scanner parsed any of the input, as the report's coverage counts it."""
    coverage = report.get("coverage")
    parsed = coverage.get("units_parsed") if isinstance(coverage, dict) else None
    return isinstance(parsed, int) and not isinstance(parsed, bool) and parsed > 0


def scan_unit(
    unit: Unit, manifest: Manifest, cache: Cache, scanner: Sequence[str], workdir: Path
) -> dict[str, Any]:
    """Scan every input of a unit and return its result, which is also what is stored."""
    repo = manifest.repository(unit.repository)
    result: dict[str, Any] = {
        "repository": unit.repository,
        "commit": repo.commit,
        "unit": unit.id,
        "path": unit.path,
        "kind": unit.kind,
        "state": unit.outcome["state"] if unit.outcome else None,
        "inputs": [],
    }
    outcome = unit.outcome
    if outcome is None:
        return {**result, "status": NOT_EVALUATED, "cause": CAUSE_NO_OUTCOME, "detail": ""}
    if outcome["state"] == common.STATE_SKIPPED:
        detail = outcome.get("reason", "")
        return {**result, "status": NOT_EVALUATED, "cause": CAUSE_SKIPPED, "detail": detail}
    if outcome["state"] == common.STATE_FAILED:
        detail = outcome.get("error", "")
        return {**result, "status": NOT_EVALUATED, "cause": CAUSE_FAILED, "detail": detail}

    base = cache.worktree(repo) if outcome["state"] == common.STATE_AS_IS else cache.output(unit)
    paths = common.scanner_inputs(cache, manifest, unit)
    for label, path in zip(outcome["inputs"], paths, strict=True):
        if not is_plain_file(path, base):
            entry: dict[str, Any] = {
                "status": "missing",
                "error": "not a regular file in the cache",
            }
        else:
            entry = scan_input(scanner, path, workdir)
        result["inputs"].append({"input": label, **entry})

    scanned = [entry for entry in result["inputs"] if entry["status"] == SCANNED]
    if len(scanned) == len(result["inputs"]):
        return {**result, "status": SCANNED}
    if scanned:
        return {**result, "status": PARTLY_SCANNED}
    missing = all(entry["status"] == "missing" for entry in result["inputs"])
    errors = sorted({entry.get("error", "") for entry in result["inputs"]})
    return {
        **result,
        "status": NOT_EVALUATED,
        "cause": CAUSE_MISSING if missing else CAUSE_SCANNER,
        "detail": common.tail(" | ".join(errors), 600),
    }


# -- The summary ---------------------------------------------------------------------------

# The three kinds of finding the access analysis makes, by what ``corpus_label.classify``
# says of the rule id: the key in the summary, the heading and the name in the totals.
ATTACK_PATHS: Final = "attack_paths"
ROLE_FINDINGS: Final = "role_level_findings"
ROLES_NOT_EVALUATED: Final = "roles_not_evaluated"
ACCESS_KINDS: Final = {
    (corpus_label.STRATUM_PATH, ""): ATTACK_PATHS,
    (corpus_label.STRATUM_UNSCOPED, ""): ROLE_FINDINGS,
    (None, corpus_label.OUTSIDE_NOT_EVALUABLE): ROLES_NOT_EVALUATED,
}
ACCESS_HEADINGS: Final = {
    ATTACK_PATHS: "Attack paths by class and certainty",
    ROLE_FINDINGS: "Role-level findings by class and certainty",
    ROLES_NOT_EVALUATED: "Roles not evaluated, by class and certainty",
}


def access_kind(threat: Mapping[str, Any]) -> str | None:
    """Which of the three kinds of the access analysis a finding is; None for no kind."""
    return ACCESS_KINDS.get(corpus_label.classify(threat.get("rule_id")))


def path_certainty(threat: Mapping[str, Any]) -> str:
    """The certainty a finding of the access analysis states, wherever the report puts it:
    ``agent_path`` since ThreatCode 1.0.0, ``path`` in the reports of the scans before it."""
    for holder in (threat.get("agent_path"), threat.get("path"), threat.get("metadata")):
        if isinstance(holder, dict):
            certainty = holder.get("certainty")
            if isinstance(certainty, str) and certainty:
                return certainty
    return NOT_STATED


def rule_of(threat: Mapping[str, Any]) -> str:
    """The rule a finding comes from; a finding without a rule id is named by its source."""
    rule = threat.get("rule_id")
    if isinstance(rule, str) and rule:
        return rule
    return f"({threat.get('source') or 'no source'})"


def _count(table: dict[str, dict[str, int]], row: str, column: str) -> None:
    table.setdefault(row, {})
    table[row][column] = table[row].get(column, 0) + 1


def summarize(results: Sequence[Mapping[str, Any]], scanner: str = "") -> dict[str, Any]:
    """Count what the result files hold. Nothing here names a rule or a rule family: the
    kind of a finding of the access analysis is ``corpus_label.classify``'s to say."""
    units: dict[str, dict[str, int]] = {}
    causes: dict[str, int] = {}
    findings: dict[str, dict[str, int]] = {}
    access: dict[str, dict[str, dict[str, int]]] = {kind: {} for kind in ACCESS_HEADINGS}
    not_evaluable: dict[str, dict[str, int]] = {}
    errors_by_code: dict[str, int] = {}
    totals = {
        "units": 0,
        "inputs_scanned": 0,
        "inputs_scanned_with_coverage_errors": 0,
        "inputs_not_scanned": 0,
        "resources": 0,
        "findings": 0,
        ATTACK_PATHS: 0,
        ROLE_FINDINGS: 0,
        ROLES_NOT_EVALUATED: 0,
        "findings_on_agentcore_resources": 0,
        "agents_with_blast_radius": 0,
    }
    not_evaluated_units = []
    for result in results:
        totals["units"] += 1
        _count(units, str(result["kind"]), str(result["status"]))
        if result["status"] == NOT_EVALUATED:
            causes[str(result["cause"])] = causes.get(str(result["cause"]), 0) + 1
            not_evaluated_units.append(
                {
                    "repository": result["repository"],
                    "unit": result["unit"],
                    "cause": result["cause"],
                    "detail": result.get("detail", ""),
                }
            )
        for entry in result["inputs"]:
            for error in entry.get("coverage_errors", []):
                code = str(error.get("code") or NOT_STATED)
                errors_by_code[code] = errors_by_code.get(code, 0) + 1
            report = entry.get("report")
            if entry["status"] != SCANNED or not isinstance(report, dict):
                totals["inputs_not_scanned"] += 1
                continue
            totals["inputs_scanned"] += 1
            if entry.get("coverage_errors"):
                totals["inputs_scanned_with_coverage_errors"] += 1
            resources = report.get("scanned_resources")
            totals["resources"] += resources if isinstance(resources, int) else 0
            for threat in report.get("threats", []):
                if not isinstance(threat, dict):
                    continue
                totals["findings"] += 1
                severity = str(threat.get("severity") or NOT_STATED)
                _count(findings, rule_of(threat), severity)
                if "bedrockagentcore" in str(threat.get("resource_type", "")).lower():
                    totals["findings_on_agentcore_resources"] += 1
                kind = access_kind(threat)
                if kind is not None:
                    totals[kind] += 1
                    _count(access[kind], rule_of(threat), path_certainty(threat))
            for gap in report.get("not_evaluable", []) or []:
                if isinstance(gap, dict):
                    _count(
                        not_evaluable,
                        str(gap.get("kind") or NOT_STATED),
                        str(gap.get("reason") or NOT_STATED),
                    )
            radius = report.get("agent_blast_radius")
            if isinstance(radius, (list, dict)):
                totals["agents_with_blast_radius"] += len(radius)
    return {
        "scanner": scanner,
        "totals": totals,
        "units_by_kind_and_status": units,
        "not_evaluated_by_cause": causes,
        "not_evaluated_units": not_evaluated_units,
        "findings_by_rule_and_severity": findings,
        "access_findings_by_kind_class_and_certainty": access,
        "not_evaluable_by_kind_and_reason": not_evaluable,
        "coverage_errors_by_code": errors_by_code,
    }


def _cell(value: object) -> str:
    """A table cell: printable, on one line, with no ``|`` that would end it early."""
    return " ".join(common.safe_text(str(value)).split()).replace("|", "\\|")


def _table(header: Sequence[str], rows: Sequence[Sequence[object]]) -> list[str]:
    lines = ["| " + " | ".join(header) + " |", "|" + "|".join(" --- " for _ in header) + "|"]
    lines += ["| " + " | ".join(_cell(cell) for cell in row) + " |" for row in rows]
    return lines


def render_summary(summary: Mapping[str, Any]) -> str:
    """The summary as Markdown tables."""
    totals = summary["totals"]
    units = summary["units_by_kind_and_status"]
    statuses = (SCANNED, PARTLY_SCANNED, NOT_EVALUATED)
    lines = ["# Corpus scan summary", "", f"Scanner: {summary['scanner'] or 'not recorded'}", ""]
    lines += ["## Units", ""]
    rows: list[list[object]] = [
        [kind, *(units[kind].get(status, 0) for status in statuses), sum(units[kind].values())]
        for kind in sorted(units)
    ]
    rows.append(
        [
            "all",
            *(sum(units[kind].get(status, 0) for kind in units) for status in statuses),
            totals["units"],
        ]
    )
    lines += _table(["kind", "scanned", "partly scanned", "could not be evaluated", "all"], rows)
    lines += ["", "## Units that could not be evaluated, by cause", ""]
    causes = summary["not_evaluated_by_cause"]
    lines += _table(["cause", "units"], [[cause, causes[cause]] for cause in sorted(causes)])
    lines += ["", "## Coverage errors by code", ""]
    errors = summary.get("coverage_errors_by_code") or {}
    if errors:
        lines += _table(["code", "errors"], [[code, errors[code]] for code in sorted(errors)])
    else:
        lines.append("None: every scan that left a report was complete.")
    lines += ["", "## Findings by rule and severity", ""]
    findings = summary["findings_by_rule_and_severity"]
    extra = sorted({name for row in findings.values() for name in row} - set(SEVERITIES))
    columns = [*SEVERITIES, *extra]
    ordered = sorted(findings, key=lambda rule: (-sum(findings[rule].values()), rule))
    lines += _table(
        ["rule", *columns, "all"],
        [
            [rule, *(findings[rule].get(name, 0) for name in columns), sum(findings[rule].values())]
            for rule in ordered
        ],
    )
    access = summary["access_findings_by_kind_class_and_certainty"]
    for kind, heading in ACCESS_HEADINGS.items():
        lines += ["", f"## {heading}", ""]
        table = access.get(kind) or {}
        if not table:
            lines.append("None: this scanner reports none.")
            continue
        certainties = sorted({name for row in table.values() for name in row})
        lines += _table(
            ["class", *certainties, "all"],
            [
                [name, *(table[name].get(c, 0) for c in certainties), sum(table[name].values())]
                for name in sorted(table)
            ],
        )
    lines += ["", "## Totals", ""]
    lines += _table(["what", "count"], [[name.replace("_", " "), totals[name]] for name in totals])
    return "\n".join(lines) + "\n"


def run(
    manifest: Manifest, cache: Cache, scanner: Sequence[str], units: Sequence[Unit]
) -> dict[str, Any]:
    """Scan ``units``, write one result file each and the summary; return the summary."""
    version = scanner_version(scanner)
    results = []
    with tempfile.TemporaryDirectory(prefix="tc-corpus-scan-") as scratch:
        for index, unit in enumerate(units, 1):
            result = scan_unit(unit, manifest, cache, scanner, Path(scratch))
            results.append(result)
            target = cache.scan(unit)
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(json.dumps(result, indent=1) + "\n", encoding="utf-8", newline="\n")
            found = sum(
                len(entry["report"]["threats"])
                for entry in result["inputs"]
                if entry["status"] == SCANNED
            )
            note = f"{found} findings" if result["status"] != NOT_EVALUATED else result["cause"]
            print(f"[{index}/{len(units)}] {result['status']:15} {unit.key}  {note}", flush=True)
    summary = summarize(results, scanner=version)
    cache.summary.parent.mkdir(parents=True, exist_ok=True)
    cache.summary.write_text(json.dumps(summary, indent=1) + "\n", encoding="utf-8", newline="\n")
    cache.summary.with_suffix(".md").write_text(
        render_summary(summary), encoding="utf-8", newline="\n"
    )
    return summary


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--manifest", type=Path, default=common.MANIFEST_PATH)
    parser.add_argument("--cache", help=f"cache directory (default: {common.DEFAULT_CACHE})")
    parser.add_argument("--scanner", help='the scanner command, for example "python -m threatcode"')
    parser.add_argument("--only", action="append", default=[], metavar="OWNER/NAME[:UNIT_ID]")
    arguments = parser.parse_args(argv)
    try:
        manifest = common.load_manifest(arguments.manifest)
        cache = common.cache_from(arguments.cache)
        scanner = shlex.split(arguments.scanner) if arguments.scanner else default_scanner()
        units = [
            unit
            for unit in manifest.units()
            if not arguments.only or unit.repository in arguments.only or unit.key in arguments.only
        ]
        if not units:
            raise CorpusError(f"no unit of the manifest matches {arguments.only}")
        summary = run(manifest, cache, scanner, units)
    except CorpusError as error:
        print(f"error: {error}", file=sys.stderr)
        return 2
    print()
    print(render_summary(summary))
    print(f"result files and the summary are under {cache.summary.parent}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
