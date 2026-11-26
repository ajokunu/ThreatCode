"""Filesystem scanner - walk a directory tree and run all selected scanners."""

from __future__ import annotations

import logging
import os
from pathlib import Path
from typing import Any

from threatcode.constants import LOCKFILE_NAMES
from threatcode.exceptions import (
    MalformedInputError,
    NoResourcesError,
    ThreatCodeError,
    UnsupportedFormatError,
)

logger = logging.getLogger(__name__)

# Directories to always skip
_SKIP_DIRS: frozenset[str] = frozenset(
    {
        ".git",
        "node_modules",
        "vendor",
        "__pycache__",
        ".mypy_cache",
        ".ruff_cache",
        ".tox",
        ".venv",
        "venv",
        ".terraform",
        "dist",
        "build",
        ".eggs",
    }
)

# IaC file patterns
_IAC_EXTENSIONS: frozenset[str] = frozenset({".tf", ".json", ".yml", ".yaml"})

# Dot-directories where MCP clients keep a project-level mcp.json (Cursor, VS Code).
# The walk prunes every dot-directory, so these files are collected explicitly.
_MCP_CONFIG_DIRS: tuple[str, ...] = (".cursor", ".vscode")

# The file that makes a directory a Helm chart
_HELM_CHART_FILE = "Chart.yaml"

# Dockerfile name patterns
_DOCKERFILE_NAMES: frozenset[str] = frozenset({"Dockerfile", "dockerfile"})

# Longest error text kept for a file that could not be analyzed
_MAX_ERROR_LENGTH = 500


def _is_dockerfile(name: str) -> bool:
    """Check if a filename is a Dockerfile variant."""
    lower = name.lower()
    return lower == "dockerfile" or lower.startswith("dockerfile.") or lower.endswith(".dockerfile")


def _is_iac_candidate(path: Path) -> bool:
    """Check if a file might be an IaC file worth scanning."""
    if path.suffix in _IAC_EXTENSIONS:
        return True
    if _is_dockerfile(path.name):
        return True
    return False


def scan_filesystem(
    target: str | Path,
    *,
    scanners: tuple[str, ...] = ("vuln", "secret", "misconfig", "license"),
    ignore_unfixed: bool = False,
    min_severity: str = "info",
    no_llm: bool = True,
    config_path: str | Path | None = None,
    extra_rule_paths: list[str | Path] | None = None,
    skip_dirs: frozenset[str] | None = None,
) -> dict[str, Any]:
    """Scan a filesystem directory for vulnerabilities, secrets, misconfigs, and licenses.

    Walks the directory tree, discovers lockfiles, IaC files, Dockerfiles,
    and K8s manifests, then runs the selected scanners against them.

    Args:
        target: Directory path to scan.
        scanners: Scanner types to run.
        ignore_unfixed: Skip vulnerabilities without a fix.
        min_severity: Minimum severity to include.
        no_llm: Disable LLM analysis for misconfig scanner.
        config_path: Path to .threatcode.yml config file.
        extra_rule_paths: Additional rule files for misconfig scanner.
        skip_dirs: Additional directory names to skip.

    Returns:
        Dict with per-scanner results and file discovery metadata.
    """
    from threatcode.parsers import MAX_INPUT_SIZE_BYTES

    target = Path(target).resolve()
    if not target.is_dir():
        raise ThreatCodeError(f"Target is not a directory: {target}")

    dirs_to_skip = _SKIP_DIRS | (skip_dirs or frozenset())

    # Phase 1: discover files
    lockfiles: list[Path] = []
    iac_files: list[Path] = []
    helm_charts: list[Path] = []
    all_files: list[Path] = []

    for root, dirs, filenames in os.walk(target):
        root_path = Path(root)
        # os.walk lists a directory in whatever order the file system returns it.
        # Sorted, the same tree gives the same output on every machine.
        filenames.sort()

        # Collect project-level MCP configs before the dot-directories are pruned
        mcp_configs = [
            root_path / d / "mcp.json"
            for d in _MCP_CONFIG_DIRS
            if d in dirs and d not in dirs_to_skip and (root_path / d / "mcp.json").is_file()
        ]

        # Prune skip directories; the walk descends in the order this leaves them in
        dirs[:] = sorted(d for d in dirs if d not in dirs_to_skip and not d.startswith("."))

        for fpath in [*(root_path / f for f in filenames), *mcp_configs]:
            fname = fpath.name
            found: list[Path] | None = None
            if fname in LOCKFILE_NAMES:
                found = lockfiles
            elif fname == _HELM_CHART_FILE:
                found = helm_charts
            elif _is_iac_candidate(fpath):
                found = iac_files

            try:
                size = fpath.stat().st_size
            except OSError:
                continue
            # A file a scanner reads goes to it whatever its size, and the scanner reads it
            # as `threatcode scan` does (detect_and_parse): a snapshot of the AgentCore
            # collector up to the limit of a snapshot, any other input up to
            # MAX_INPUT_SIZE_BYTES. A file it refuses is listed with the error, like every
            # file a scanner could not analyze, never left out unseen. Any other file is
            # counted only within that limit, as it always was.
            if found is None and size > MAX_INPUT_SIZE_BYTES:
                continue

            all_files.append(fpath)
            if found is not None:
                found.append(fpath)

    logger.info(
        "Discovered %d files (%d lockfiles, %d IaC candidates, %d Helm charts) in %s",
        len(all_files),
        len(lockfiles),
        len(iac_files),
        len(helm_charts),
        target,
    )

    result: dict[str, Any] = {
        "target": str(target),
        "scanners": list(scanners),
        "files_scanned": len(all_files),
        "lockfiles_found": len(lockfiles),
        "iac_files_found": len(iac_files),
        "helm_charts_found": len(helm_charts),
    }

    has_issues = False

    # Phase 2: run vuln scanner on lockfiles
    if "vuln" in scanners:
        result["vuln"] = _scan_vulns(lockfiles, ignore_unfixed=ignore_unfixed)
        if result["vuln"].get("total_vulnerabilities", 0) > 0:
            has_issues = True

    # Phase 3: run secret scanner on entire directory
    if "secret" in scanners:
        result["secret"] = _scan_secrets(target)
        if result["secret"].get("total_secrets", 0) > 0:
            has_issues = True

    # Phase 4: run misconfig scanner on IaC files (including rendered Helm charts)
    misconfig_files = list(iac_files)
    for chart_yaml in helm_charts:
        misconfig_files.append(chart_yaml)
    if "misconfig" in scanners:
        result["misconfig"] = _scan_misconfigs(
            misconfig_files,
            no_llm=no_llm,
            min_severity=min_severity,
            config_path=config_path,
            extra_rule_paths=extra_rule_paths,
        )
        if result["misconfig"].get("total_threats", 0) > 0:
            has_issues = True

    # Phase 5: run license scanner on lockfiles
    if "license" in scanners:
        result["license"] = _scan_licenses(lockfiles)
        if result["license"].get("total_issues", 0) > 0:
            has_issues = True

    result["has_issues"] = has_issues
    return result


def _scan_vulns(lockfiles: list[Path], *, ignore_unfixed: bool = False) -> dict[str, Any]:
    """Scan lockfiles for known vulnerabilities.

    A lockfile that could not be loaded or scanned is listed under ``failed_files``
    with the error, like an IaC file the misconfig scanner could not analyze: its
    dependencies were not checked, so it must not pass for a lockfile without findings.
    """
    from threatcode.engine.vulns.db import VulnDB
    from threatcode.engine.vulns.scanner import VulnerabilityScanner
    from threatcode.parsers import detect_and_parse

    all_findings: list[dict[str, Any]] = []
    failed_files: list[dict[str, str]] = []
    total_deps = 0

    db = VulnDB()
    if not db.exists():
        # Without the database no lockfile is loaded, so none can fail
        return {
            "total_vulnerabilities": 0,
            "dependencies_scanned": 0,
            "lockfiles_failed": 0,
            "failed_files": failed_files,
            "findings": [],
            "warning": "Vulnerability database not found. Run 'threatcode db update' first.",
        }

    scanner = VulnerabilityScanner(db=db)

    for lockfile in lockfiles:
        try:
            parsed = detect_and_parse(lockfile)
            deps = [
                r.properties for r in parsed.resources if r.resource_type.startswith("dependency_")
            ]
            if not deps:
                continue

            total_deps += len(deps)
            findings = scanner.scan_dependencies(deps, ignore_unfixed=ignore_unfixed)
            for f in findings:
                d = f.to_dict()
                d["source_lockfile"] = str(lockfile)
                all_findings.append(d)
        except Exception as e:
            logger.info("Could not scan %s for vulnerabilities: %s", lockfile, e)
            failed_files.append(_failed_file(lockfile, e))

    return {
        "total_vulnerabilities": len(all_findings),
        "dependencies_scanned": total_deps,
        "lockfiles_scanned": len(lockfiles),
        "lockfiles_failed": len(failed_files),
        "failed_files": failed_files,
        "findings": all_findings,
    }


def _scan_secrets(target: Path) -> dict[str, Any]:
    """Scan directory for hardcoded secrets."""
    from threatcode.engine.secrets.scanner import SecretScanner

    scanner = SecretScanner()
    findings = scanner.scan(target)
    return {
        "total_secrets": len(findings),
        "findings": [f.to_dict() for f in findings],
    }


def _scan_misconfigs(
    iac_files: list[Path],
    *,
    no_llm: bool = True,
    min_severity: str = "info",
    config_path: str | Path | None = None,
    extra_rule_paths: list[str | Path] | None = None,
) -> dict[str, Any]:
    """Scan IaC files for misconfigurations.

    Every file in ``iac_files`` ends up in exactly one of four places:

    - analyzed: its resources are counted and its findings listed;
    - failed: listed under ``failed_files`` with the error. This is every file that was
      recognized as an input ThreatCode reads and then could not be analyzed, every
      file that could not be read at all, and every file that could not be loaded as
      YAML or JSON while its text looks like such an input (see
      ``MalformedInputError.looks_like``);
    - without resources: a CloudFormation template that holds no resources, such as the
      file ``cdk synth`` writes for an empty stack. Nothing in it could have been
      analyzed, so it is not a failure and does not make the scan incomplete; it is
      listed under ``templates_without_resources`` and counted in
      ``iac_templates_without_resources``, both written only when there is such a file;
    - passed over: not an input ThreatCode reads. Every ``.json`` and ``.yml`` file in
      the tree is a candidate, and most of them are not IaC.

    One kind of file is decided by another file: a template of a Helm chart, which is
    usually not valid YAML by itself. It is analyzed by rendering its chart, so when it
    cannot be loaded it goes where its ``Chart.yaml`` went: nowhere of its own when the
    chart was analyzed or is listed as failed, and to the failed files when the chart
    was passed over, because then nothing looked at the template at all.

    An analyzed file can still hold a resource or a role that was not evaluated
    (``ThreatReport.not_evaluable``). Every such entry is listed under ``not_evaluable``,
    whatever ``min_severity`` is, with its ``source_file`` and with ``scan_incomplete``,
    which says whether it leaves the scan incomplete: whether the reason is of the
    class "the input is there and could not be analyzed"
    (``threatcode.models.report.NotEvaluableClass``). ``resources_not_evaluable`` counts
    the entries that do.

    A file with agents adds what ``threatcode scan`` reports about them: each entry of
    its ``ThreatReport.agent_blast_radius``, with its ``source_file``, under
    ``agent_blast_radius``, and the counts of the summary line, summed over the files and
    taken before ``min_severity`` drops path findings, under ``agent_summary``
    (``threatcode.formatters.coverage.AgentCounts``).

    When ``min_severity`` left at least one finding out, the section has ``filter``
    (``SeverityFilter.to_dict``, summed over the files), and each row of
    ``agent_blast_radius`` whose finding was left out has ``left_out_by_filter``.

    The keys about what was not evaluated, about agents and about the filter are written
    only when they hold something, so a scan of a tree without either has the keys it always had.
    """
    from threatcode.config import load_config
    from threatcode.engine.hybrid import HybridEngine
    from threatcode.formatters.coverage import AgentCounts
    from threatcode.formatters.severity_filter import (
        SeverityFilter,
        left_out_threat_ids,
        mark_left_out_rows,
    )
    from threatcode.ir.graph import InfraGraph
    from threatcode.models.threat import Severity
    from threatcode.parsers import detect_and_parse

    cfg_path = Path(config_path) if config_path else None
    config = load_config(cfg_path)
    config.no_llm = no_llm

    extra = [Path(p) for p in (extra_rule_paths or [])]
    engine = HybridEngine(config=config, extra_rule_paths=extra)

    all_threats: list[dict[str, Any]] = []
    failed_files: list[dict[str, str]] = []
    templates_without_resources: list[dict[str, str]] = []
    not_evaluable: list[dict[str, Any]] = []
    not_evaluable_count = 0
    blast_radius: list[dict[str, Any]] = []
    agent_counts: AgentCounts | None = None
    total_resources = 0
    # What the severity filter left out over all the files; its minimum is the one given
    severity_filter = SeverityFilter(Severity.INFO, 0)
    # The templates directories of the charts that were rendered and analyzed, or are
    # listed as failed themselves
    covered_template_dirs: set[Path] = set()
    # Files that could not be loaded while their text looks like IaC, with the error
    unloadable: list[tuple[Path, str]] = []

    for iac_file in iac_files:
        try:
            parsed = detect_and_parse(iac_file)
            graph = InfraGraph.from_parsed(parsed)
            report = engine.analyze(graph, input_file=str(iac_file))
            # Counted before the severity filter drops path findings, as scan counts them
            counts = AgentCounts.of(report)

            left_out_ids: set[str] = set()
            if min_severity != "info":
                try:
                    threshold = Severity(min_severity)
                    before = len(report.threats)
                    report.threats = report.filter_by_severity(threshold)
                    left_out_ids = left_out_threat_ids(report)
                    severity_filter = SeverityFilter(
                        threshold, severity_filter.left_out + before - len(report.threats)
                    )
                except ValueError:
                    pass

            threats = [t.to_dict() for t in report.threats]
        except MalformedInputError as e:
            # The file could not be loaded, so no detector saw its content. It was not
            # analyzed; whether that matters depends on what its text looks like.
            if e.looks_like is None:
                logger.debug("Skipping %s for misconfig scan: %s", iac_file, e)
            else:
                # Decided after the loop, once it is known which charts were analyzed
                unloadable.append((iac_file, _describe_error(e)))
            continue
        except NoResourcesError as e:
            # detect_and_parse raises it for a CloudFormation template with no resources
            # only; this scan does not call require_resources. The file was read and
            # holds nothing to analyze, so it is neither failed nor incomplete.
            logger.debug("%s is a template with no resources: %s", iac_file, e)
            templates_without_resources.append({"source_file": str(iac_file)})
            continue
        except UnsupportedFormatError as e:
            # Not an input ThreatCode reads. Every .json and .yml file in the tree is a
            # candidate, and most of them are not IaC.
            logger.debug("Skipping %s for misconfig scan: %s", iac_file, e)
            continue
        except Exception as e:
            # A file that was recognized, or could not even be read, and then failed. It
            # was not analyzed, so it must not pass for a file without findings.
            logger.info("Could not analyze %s: %s", iac_file, e)
            failed_files.append({"source_file": str(iac_file), "error": _describe_error(e)})
            if iac_file.name == _HELM_CHART_FILE:
                covered_template_dirs.add(iac_file.parent / "templates")
            continue

        if parsed.format_type == "helm":
            covered_template_dirs.add(iac_file.parent / "templates")
        total_resources += report.scanned_resources
        for d in threats:
            d["source_file"] = str(iac_file)
            all_threats.append(d)
        for entry in report.not_evaluable:
            incomplete = entry.leaves_scan_incomplete
            not_evaluable_count += incomplete
            not_evaluable.append(
                {**entry.to_dict(), "scan_incomplete": incomplete, "source_file": str(iac_file)}
            )
        file_blocks = [
            {**agent.to_dict(), "source_file": str(iac_file)} for agent in report.agent_blast_radius
        ]
        mark_left_out_rows(file_blocks, left_out_ids)
        blast_radius.extend(file_blocks)
        if counts is not None:
            agent_counts = counts if agent_counts is None else agent_counts.plus(counts)

    for iac_file, error in unloadable:
        if iac_file.name == _HELM_CHART_FILE:
            # The chart itself could not be loaded; it stands for its templates
            covered_template_dirs.add(iac_file.parent / "templates")
    for iac_file, error in unloadable:
        if any(directory in iac_file.parents for directory in covered_template_dirs):
            logger.debug("Skipping %s, a template analyzed through its Helm chart", iac_file)
            continue
        logger.info("Could not load %s, which looks like IaC: %s", iac_file, error)
        failed_files.append({"source_file": str(iac_file), "error": error})

    failed_files.sort(key=lambda failure: failure["source_file"])
    templates_without_resources.sort(key=lambda template: template["source_file"])

    section: dict[str, Any] = {
        "total_threats": len(all_threats),
        "resources_scanned": total_resources,
        "iac_files_scanned": len(iac_files),
        "iac_files_failed": len(failed_files),
        "failed_files": failed_files,
    }
    if templates_without_resources:
        section["iac_templates_without_resources"] = len(templates_without_resources)
        section["templates_without_resources"] = templates_without_resources
    if not_evaluable:
        section["resources_not_evaluable"] = not_evaluable_count
        section["not_evaluable"] = not_evaluable
    if agent_counts is not None:
        section["agent_summary"] = agent_counts.to_dict()
        section["agent_blast_radius"] = blast_radius
    # Only a filter that left something out is written, as scan does
    if min_severity != "info" and severity_filter.left_out > 0:
        section["filter"] = severity_filter.to_dict()
    section["findings"] = all_threats
    return section


def _failed_file(path: Path, error: Exception) -> dict[str, str]:
    """The ``failed_files`` entry of a lockfile that a scanner could not analyze.

    It has the shape of the entries the misconfig scanner lists for IaC files.
    """
    return {"source_file": str(path), "error": _describe_error(error)}


def _describe_error(error: Exception) -> str:
    """One line of bounded length that names an error: its type, then its message."""
    text = " ".join(f"{type(error).__name__}: {error}".split())
    if len(text) > _MAX_ERROR_LENGTH:
        text = text[: _MAX_ERROR_LENGTH - 3] + "..."
    return text


def _scan_licenses(lockfiles: list[Path]) -> dict[str, Any]:
    """Scan lockfiles for license compliance issues.

    A lockfile that could not be loaded or scanned is listed under ``failed_files``
    with the error, as ``_scan_vulns`` does.
    """
    from threatcode.engine.licenses.scanner import LicenseScanner
    from threatcode.parsers import detect_and_parse

    all_findings: list[dict[str, Any]] = []
    failed_files: list[dict[str, str]] = []
    total_deps = 0
    scanner = LicenseScanner()

    for lockfile in lockfiles:
        try:
            parsed = detect_and_parse(lockfile)
            deps = [
                r.properties for r in parsed.resources if r.resource_type.startswith("dependency_")
            ]
            if not deps:
                continue

            total_deps += len(deps)
            findings = scanner.scan_dependencies(deps)
            for f in findings:
                d = f.to_dict()
                d["source_lockfile"] = str(lockfile)
                all_findings.append(d)
        except Exception as e:
            logger.info("Could not scan %s for licenses: %s", lockfile, e)
            failed_files.append(_failed_file(lockfile, e))

    return {
        "total_issues": len(all_findings),
        "dependencies_scanned": total_deps,
        "lockfiles_failed": len(failed_files),
        "failed_files": failed_files,
        "findings": all_findings,
    }
