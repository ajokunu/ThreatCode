"""Click CLI for ThreatCode."""

from __future__ import annotations

import logging
import sys
from pathlib import Path
from typing import TYPE_CHECKING, Any, Final

import click

from threatcode import __version__
from threatcode.exceptions import ConfigError, LLMError, ThreatCodeError

logger = logging.getLogger(__name__)

if TYPE_CHECKING:
    from threatcode.config import ThreatCodeConfig
    from threatcode.engine.llm.client import BaseLLMClient
    from threatcode.formatters.severity_filter import SeverityFilter
    from threatcode.image.scanner import ImageScanResult
    from threatcode.ir.graph import InfraGraph
    from threatcode.models.report import ThreatReport


# The exit code of a scan that left something out: `fs` and `repo` could not analyze an
# IaC file or a lockfile, or `scan`, `fs` or `repo` could not evaluate a resource or a
# role that the input holds. Every command exits with 0 when nothing was found and with
# 1 for findings or an error, and with 2 for a usage error, such as an unknown option
# (Click, before any command runs) or an output path that cannot be written. A scan
# that is neither clean nor complete has a code of its own, so that a pipeline can tell
# it from all three.
EXIT_INCOMPLETE_SCAN: Final = 3
# The code of Click for a usage error, which an output path that cannot be written also
# ends with
EXIT_USAGE_ERROR: Final = 2

# Shared by `fs` and `repo`
_ALLOW_UNANALYZED_HELP = (
    f"Do not exit with code {EXIT_INCOMPLETE_SCAN} when an IaC file or a lockfile could "
    "not be analyzed, or a resource or a role in an IaC file could not be evaluated. "
    "They are still named on stderr and listed in the output; the exit code is 1 for "
    "findings and 0 for none."
)

# The same option on `scan`, which reads one file
_SCAN_ALLOW_UNANALYZED_HELP = (
    f"Do not exit with code {EXIT_INCOMPLETE_SCAN} when a resource or a role in the "
    "input could not be evaluated. It is still named on stderr and listed in the output; "
    "the exit code is 1 for findings and 0 for none."
)

_SCAN_MANAGED_POLICY_HELP = (
    "The document of a customer managed policy that the input names by ARN and does not "
    "define, as KEY=FILE; repeat for each policy. It applies wherever a role names the "
    "policy: as its permissions boundary or as an attached managed policy. KEY is a full "
    "ARN (arn:PARTITION:iam::ACCOUNT:policy/PATH/NAME), which matches an ARN that writes "
    "out the same partition and account, or NAME or /PATH/NAME, which matches that path "
    "and name in any partition and account, including ${AWS::Partition} and "
    "${AWS::AccountId}. An AWS managed policy (iam::aws:policy/) is never overridden. "
    "FILE is read and parsed as a policy document in the input is; one that is no valid "
    "managed policy, a key that matches nothing in the input, and a key for a policy the "
    "input defines are errors (exit code 2). Findings that rest on the document are as "
    "certain as the evaluator makes them, and their evidence names FILE. The file is what "
    "follows the last '='."
)

# Printed at the end of the help of `fs` and `repo`
_EXIT_CODES_HELP = f"""\b
Exit codes:
  0  nothing was found
  1  findings, or an error before the scan could run
  2  usage error, such as an unknown option
  {EXIT_INCOMPLETE_SCAN}  the scan is incomplete: an IaC file or a lockfile could not
     be analyzed, or a resource or a role in an IaC file could
     not be evaluated, with or without findings; they are named
     on stderr and listed under failed_files and not_evaluable
     in the output (see --allow-unanalyzed)
"""

# Printed at the end of the help of `scan`
_SCAN_EXIT_CODES_HELP = f"""\b
Exit codes:
  0  nothing was found
  1  findings, or an error before the scan could run
  2  usage error, such as an unknown option
  {EXIT_INCOMPLETE_SCAN}  the scan is incomplete: a resource or a role that the
     input holds could not be evaluated, with or without
     findings; it is named on stderr and listed under
     not_evaluable in the JSON output (see --allow-unanalyzed).
     What the input only names, such as a role or a policy of
     another stack, is reported and never ends a scan this way.
"""


@click.group()
@click.version_option(version=__version__, prog_name="threatcode")
def cli() -> None:
    """ThreatCode - STRIDE threat model generator from Infrastructure-as-Code."""


@cli.command(epilog=_SCAN_EXIT_CODES_HELP)
@click.argument("input_file", type=click.Path(exists=True))
@click.option(
    "--format",
    "-f",
    "output_format",
    default="json",
    type=click.Choice(["json", "sarif", "markdown", "bitbucket", "matrix", "diagram"]),
    help="Output format.",
)
@click.option(
    "--output",
    "-o",
    "output_path",
    type=click.Path(),
    default=None,
    help="Write output to file instead of stdout.",
)
@click.option("--no-llm", is_flag=True, default=False, help="Disable LLM analysis, use rules only.")
@click.option(
    "--dry-run",
    is_flag=True,
    default=False,
    help="Show what would be sent to LLM without calling it.",
)
@click.option(
    "--min-severity",
    default="info",
    type=click.Choice(["critical", "high", "medium", "low", "info"]),
    help="Minimum severity to include in output.",
)
@click.option(
    "--config",
    "-c",
    "config_path",
    type=click.Path(),
    default=None,
    help="Path to .threatcode.yml config file.",
)
@click.option(
    "--rules",
    "-r",
    "extra_rules",
    type=click.Path(exists=True),
    multiple=True,
    help="Additional rule files to load.",
)
@click.option(
    "--scanners",
    "-s",
    "scanners",
    default="misconfig",
    help="Comma-separated scanner types: misconfig,secret,vuln,license. Default: misconfig.",
)
@click.option(
    "--ignore-unfixed",
    is_flag=True,
    default=False,
    help="Skip unfixed vulnerabilities (for vuln scanner).",
)
@click.option(
    "--allow-unanalyzed",
    is_flag=True,
    default=False,
    help=_SCAN_ALLOW_UNANALYZED_HELP,
)
@click.option(
    "--managed-policy",
    "managed_policies",
    multiple=True,
    metavar="KEY=FILE",
    help=_SCAN_MANAGED_POLICY_HELP,
)
def scan(
    input_file: str,
    output_format: str,
    output_path: str | None,
    no_llm: bool,
    dry_run: bool,
    min_severity: str,
    config_path: str | None,
    extra_rules: tuple[str, ...],
    scanners: str,
    ignore_unfixed: bool,
    allow_unanalyzed: bool,
    managed_policies: tuple[str, ...],
) -> None:
    """Scan an IaC file and generate a STRIDE threat model."""
    import json as json_mod

    from threatcode.config import load_config
    from threatcode.engine.hybrid import HybridEngine
    from threatcode.iam.supplied import SuppliedPolicies, SuppliedPolicyError
    from threatcode.ir.graph import InfraGraph
    from threatcode.models.threat import Severity
    from threatcode.parsers import detect_and_parse, require_resources

    scanner_list = [s.strip() for s in scanners.split(",") if s.strip()]
    valid_scanners = {"misconfig", "secret", "vuln", "license"}
    for s in scanner_list:
        if s not in valid_scanners:
            click.echo(
                f"Unknown scanner '{s}'. Valid: {', '.join(sorted(valid_scanners))}",
                err=True,
            )
            sys.exit(1)

    hint = "'--managed-policy'"
    if managed_policies and "misconfig" not in scanner_list:
        raise click.BadParameter("it applies to the misconfig scanner only", param_hint=hint)
    try:
        supplied = SuppliedPolicies.from_pairs(managed_policies)
    except SuppliedPolicyError as e:
        raise click.BadParameter(str(e), param_hint=hint) from e

    has_issues = False
    combined: dict[str, Any] = {"scanners": scanner_list}
    # The report of the misconfig scanner, when it ran: the exit code reads what it
    # could not evaluate
    misconfig_report: ThreatReport | None = None

    # ── Misconfig scanner (default) ──────────────────────────────────
    if "misconfig" in scanner_list:
        cfg_path = Path(config_path) if config_path else None
        try:
            config = load_config(cfg_path)
        except ConfigError as e:
            click.echo(f"Error: {e}", err=True)
            sys.exit(1)
        config.no_llm = no_llm or config.no_llm
        config.dry_run = dry_run or config.dry_run
        config.output_format = output_format  # type: ignore[assignment]

        try:
            parsed = detect_and_parse(input_file)
            # A recognized file with nothing in it is an error, not a clean scan
            require_resources(parsed, input_file)
        except Exception as e:
            click.echo(f"Error parsing input file: {type(e).__name__}: {e}", err=True)
            sys.exit(1)

        try:
            graph = InfraGraph.from_parsed(parsed, managed_policies=supplied)
        except SuppliedPolicyError as e:
            raise click.BadParameter(str(e), param_hint=hint) from e
        except Exception as e:
            click.echo(
                f"Error building infrastructure graph: {type(e).__name__}: {e}",
                err=True,
            )
            sys.exit(1)

        llm_client = None
        if not config.no_llm:
            try:
                llm_client = _build_llm_client(config, dry_run)
            except LLMError as e:
                click.echo(f"Error: invalid LLM configuration: {e}", err=True)
                sys.exit(1)

        extra_paths = [Path(p) for p in extra_rules]
        try:
            engine = HybridEngine(
                config=config, extra_rule_paths=extra_paths, llm_client=llm_client
            )
            report = engine.analyze(graph, input_file=input_file)
        except Exception as e:
            click.echo(f"Error during analysis: {type(e).__name__}: {e}", err=True)
            sys.exit(1)

        from threatcode.formatters.coverage import AgentCounts

        # Counted on the report as the engine returned it: the severity filter below
        # drops findings it counts, and the line then says how many
        agent_counts = AgentCounts.of(report)
        misconfig_report = report

        from threatcode.formatters.json_out import report_dict
        from threatcode.formatters.severity_filter import SeverityFilter

        severity_filter: SeverityFilter | None = None
        if min_severity != "info":
            before = len(report.threats)
            report.threats = report.filter_by_severity(Severity(min_severity))
            severity_filter = SeverityFilter(Severity(min_severity), before - len(report.threats))
        agent_line = (
            None
            if agent_counts is None
            else agent_counts.line(
                shown=sum(1 for threat in report.threats if threat.path is not None)
            )
        )

        # If misconfig is the only scanner, use the original output path
        if len(scanner_list) == 1:
            output = _format_output(
                report,
                output_format,
                graph=graph,
                allow_unanalyzed=allow_unanalyzed,
                severity_filter=severity_filter,
            )
            _emit_output(output, output_path, json_text=output_format in _JSON_SCAN_FORMATS)

            total = len(report.threats)
            click.echo(
                f"\nScanned {report.scanned_resources} resources, found {total} threats.",
                err=True,
            )
            if agent_line:
                click.echo(agent_line, err=True)
            not_evaluated_line = _not_evaluated_line(_unanalyzed_in_report(report))
            if not_evaluated_line:
                click.echo(not_evaluated_line, err=True)
            exit_code = _scan_exit_code(
                report, has_findings=total > 0, allow_unanalyzed=allow_unanalyzed
            )
            if exit_code == EXIT_INCOMPLETE_SCAN:
                click.echo(_INCOMPLETE_SCAN_LINE, err=True)
            if exit_code:
                sys.exit(exit_code)
            return

        combined["misconfig"] = report_dict(report, severity_filter)
        if report.threats:
            has_issues = True
        click.echo(
            f"[misconfig] Scanned {report.scanned_resources} resources, "
            f"found {len(report.threats)} threats.",
            err=True,
        )
        if agent_line:
            click.echo(f"[misconfig] {agent_line}", err=True)
        not_evaluated_line = _not_evaluated_line(
            _unanalyzed_in_report(report), prefix="[misconfig] "
        )
        if not_evaluated_line:
            click.echo(not_evaluated_line, err=True)

    # ── Secret scanner ───────────────────────────────────────────────
    if "secret" in scanner_list:
        from threatcode.engine.secrets.scanner import SecretScanner

        secret_scanner = SecretScanner()
        secret_findings = secret_scanner.scan(input_file)
        combined["secret"] = {
            "total_secrets": len(secret_findings),
            "findings": [f.to_dict() for f in secret_findings],
        }
        if secret_findings:
            has_issues = True
        click.echo(f"[secret] Found {len(secret_findings)} secrets.", err=True)

    # ── Vulnerability scanner ────────────────────────────────────────
    if "vuln" in scanner_list:
        from threatcode.engine.vulns.db import VulnDB
        from threatcode.engine.vulns.scanner import VulnerabilityScanner

        try:
            parsed_vuln = detect_and_parse(input_file)
            deps = [
                r.properties
                for r in parsed_vuln.resources
                if r.resource_type.startswith("dependency_")
            ]
        except Exception as e:
            logger.warning("Failed to parse dependencies: %s", e)
            deps = []

        if not deps:
            combined["vuln"] = {
                "total_vulnerabilities": 0,
                "dependencies_scanned": 0,
                "findings": [],
            }
            click.echo("[vuln] No dependencies found.", err=True)
        else:
            db = VulnDB()
            if not db.exists():
                click.echo(
                    "[vuln] Database not found. Run 'threatcode db update' first.",
                    err=True,
                )
                combined["vuln"] = {"error": "Database not found"}
            else:
                vuln_scanner = VulnerabilityScanner(db=db)
                vuln_findings = vuln_scanner.scan_dependencies(deps, ignore_unfixed=ignore_unfixed)
                combined["vuln"] = {
                    "total_vulnerabilities": len(vuln_findings),
                    "dependencies_scanned": len(deps),
                    "findings": [f.to_dict() for f in vuln_findings],
                }
                if vuln_findings:
                    has_issues = True
                click.echo(
                    f"[vuln] Scanned {len(deps)} deps, found {len(vuln_findings)} vulnerabilities.",
                    err=True,
                )

    # ── License scanner ──────────────────────────────────────────────
    if "license" in scanner_list:
        from threatcode.engine.licenses.scanner import LicenseScanner

        try:
            parsed_lic = detect_and_parse(input_file)
            lic_deps = [
                r.properties
                for r in parsed_lic.resources
                if r.resource_type.startswith("dependency_")
            ]
        except Exception as e:
            logger.warning("Failed to parse dependencies: %s", e)
            lic_deps = []

        if not lic_deps:
            combined["license"] = {
                "total_issues": 0,
                "dependencies_scanned": 0,
                "findings": [],
            }
            click.echo("[license] No dependencies found.", err=True)
        else:
            lic_scanner = LicenseScanner()
            lic_findings = lic_scanner.scan_dependencies(lic_deps)
            combined["license"] = {
                "total_issues": len(lic_findings),
                "dependencies_scanned": len(lic_deps),
                "findings": [f.to_dict() for f in lic_findings],
            }
            if lic_findings:
                has_issues = True
            click.echo(
                f"[license] Scanned {len(lic_deps)} deps, "
                f"found {len(lic_findings)} license issues.",
                err=True,
            )

    # ── Multi-scanner output ─────────────────────────────────────────
    output = json_mod.dumps(combined, indent=2)
    _emit_output(output, output_path, json_text=True)

    if misconfig_report is None:
        exit_code = 1 if has_issues else 0
    else:
        exit_code = _scan_exit_code(
            misconfig_report, has_findings=has_issues, allow_unanalyzed=allow_unanalyzed
        )
    if exit_code == EXIT_INCOMPLETE_SCAN:
        click.echo(_INCOMPLETE_SCAN_LINE, err=True)
    if exit_code:
        sys.exit(exit_code)


@cli.command()
@click.argument("baseline", type=click.Path(exists=True))
@click.argument("current", type=click.Path(exists=True))
@click.option(
    "--format",
    "-f",
    "output_format",
    default="json",
    type=click.Choice(["json", "markdown"]),
    help="Output format for diff.",
)
def diff(baseline: str, current: str, output_format: str) -> None:
    """Compare two threat model reports and show differences."""
    from threatcode.formatters.diff import compute_diff, format_diff

    try:
        result = compute_diff(baseline, current)
        output = format_diff(result, output_format)
    except Exception as e:
        click.echo(f"Error computing diff: {type(e).__name__}: {e}", err=True)
        sys.exit(1)
    _emit_output(output, None, json_text=output_format == "json")


@cli.command()
@click.argument("path", type=click.Path(exists=True))
@click.option(
    "--format",
    "-f",
    "output_format",
    default="json",
    type=click.Choice(["json", "sarif", "markdown"]),
    help="Output format.",
)
@click.option(
    "--output",
    "-o",
    "output_path",
    type=click.Path(),
    default=None,
    help="Write output to file.",
)
def secret(path: str, output_format: str, output_path: str | None) -> None:
    """Scan files for hardcoded secrets."""
    import json

    from threatcode.engine.secrets.scanner import SecretScanner

    scanner = SecretScanner()
    findings = scanner.scan(path)

    output = json.dumps(
        {
            "total_secrets": len(findings),
            "findings": [f.to_dict() for f in findings],
        },
        indent=2,
    )

    _emit_output(output, output_path, json_text=True)

    click.echo(f"\nFound {len(findings)} secrets.", err=True)
    if findings:
        sys.exit(1)


@cli.command()
@click.argument("path", type=click.Path(exists=True))
@click.option(
    "--format",
    "-f",
    "output_format",
    default="json",
    type=click.Choice(["json", "sarif", "markdown"]),
    help="Output format.",
)
@click.option("--output", "-o", "output_path", type=click.Path(), default=None)
@click.option("--ignore-unfixed", is_flag=True, default=False, help="Skip unfixed vulnerabilities.")
def vuln(path: str, output_format: str, output_path: str | None, ignore_unfixed: bool) -> None:
    """Scan dependencies for known vulnerabilities."""
    import json as json_mod

    from threatcode.engine.vulns.db import VulnDB
    from threatcode.engine.vulns.scanner import VulnerabilityScanner
    from threatcode.parsers import detect_and_parse

    try:
        parsed = detect_and_parse(path)
    except Exception as e:
        click.echo(f"Error parsing input: {type(e).__name__}: {e}", err=True)
        sys.exit(1)

    # Extract dependencies from parsed resources
    deps = [r.properties for r in parsed.resources if r.resource_type.startswith("dependency_")]

    if not deps:
        click.echo("No dependencies found in the input file.", err=True)
        sys.exit(0)

    db = VulnDB()
    if not db.exists():
        click.echo(
            "Vulnerability database not found. Run 'threatcode db update' first.",
            err=True,
        )
        sys.exit(1)

    scanner = VulnerabilityScanner(db=db)
    findings = scanner.scan_dependencies(deps, ignore_unfixed=ignore_unfixed)

    output = json_mod.dumps(
        {
            "total_vulnerabilities": len(findings),
            "dependencies_scanned": len(deps),
            "findings": [f.to_dict() for f in findings],
        },
        indent=2,
    )

    _emit_output(output, output_path, json_text=True)

    click.echo(
        f"\nScanned {len(deps)} dependencies, found {len(findings)} vulnerabilities.",
        err=True,
    )
    if findings:
        sys.exit(1)


@cli.command()
@click.argument("path", type=click.Path(exists=True))
@click.option(
    "--format",
    "-f",
    "output_format",
    default="cyclonedx",
    type=click.Choice(["cyclonedx"]),
    help="SBOM format.",
)
@click.option("--output", "-o", "output_path", type=click.Path(), default=None)
def sbom(path: str, output_format: str, output_path: str | None) -> None:
    """Generate a Software Bill of Materials (SBOM)."""
    from threatcode.formatters.cyclonedx import format_cyclonedx
    from threatcode.parsers import detect_and_parse

    try:
        parsed = detect_and_parse(path)
    except Exception as e:
        click.echo(f"Error parsing input: {type(e).__name__}: {e}", err=True)
        sys.exit(1)

    deps = [r.properties for r in parsed.resources if r.resource_type.startswith("dependency_")]

    if not deps:
        click.echo("No dependencies found in the input file.", err=True)
        sys.exit(0)

    output = format_cyclonedx(deps, source_path=path)

    _emit_output(output, output_path, json_text=True, written="SBOM written to")

    click.echo(f"\nGenerated SBOM with {len(deps)} components.", err=True)


@cli.command(name="license")
@click.argument("path", type=click.Path(exists=True))
@click.option(
    "--format",
    "-f",
    "output_format",
    default="json",
    type=click.Choice(["json"]),
    help="Output format.",
)
@click.option("--output", "-o", "output_path", type=click.Path(), default=None)
def license_cmd(path: str, output_format: str, output_path: str | None) -> None:
    """Scan dependencies for license compliance issues."""
    import json as json_mod

    from threatcode.engine.licenses.scanner import LicenseScanner
    from threatcode.parsers import detect_and_parse

    try:
        parsed = detect_and_parse(path)
    except Exception as e:
        click.echo(f"Error parsing input: {type(e).__name__}: {e}", err=True)
        sys.exit(1)

    deps = [r.properties for r in parsed.resources if r.resource_type.startswith("dependency_")]

    if not deps:
        click.echo("No dependencies found in the input file.", err=True)
        sys.exit(0)

    scanner = LicenseScanner()
    findings = scanner.scan_dependencies(deps)

    output = json_mod.dumps(
        {
            "total_issues": len(findings),
            "dependencies_scanned": len(deps),
            "findings": [f.to_dict() for f in findings],
        },
        indent=2,
    )

    _emit_output(output, output_path, json_text=True)

    click.echo(
        f"\nScanned {len(deps)} dependencies, found {len(findings)} license issues.",
        err=True,
    )
    if findings:
        sys.exit(1)


@cli.command(name="fs", epilog=_EXIT_CODES_HELP)
@click.argument("path", type=click.Path(exists=True))
@click.option(
    "--format",
    "-f",
    "output_format",
    default="json",
    type=click.Choice(["json"]),
    help="Output format.",
)
@click.option("--output", "-o", "output_path", type=click.Path(), default=None)
@click.option(
    "--scanners",
    "-s",
    "scanners",
    default="vuln,secret,misconfig,license",
    help="Comma-separated scanner types: vuln,secret,misconfig,license.",
)
@click.option("--ignore-unfixed", is_flag=True, default=False, help="Skip unfixed vulnerabilities.")
@click.option(
    "--severity",
    default="info",
    type=click.Choice(["critical", "high", "medium", "low", "info"]),
    help="Minimum severity to report.",
)
@click.option("--no-llm", is_flag=True, default=False, help="Disable LLM analysis.")
@click.option(
    "--config",
    "-c",
    "config_path",
    type=click.Path(),
    default=None,
    help="Path to .threatcode.yml config file.",
)
@click.option(
    "--ignorefile",
    type=click.Path(),
    default=None,
    help="Path to .threatcodeignore file.",
)
@click.option(
    "--allow-unanalyzed",
    is_flag=True,
    default=False,
    help=_ALLOW_UNANALYZED_HELP,
)
def fs_cmd(
    path: str,
    output_format: str,
    output_path: str | None,
    scanners: str,
    ignore_unfixed: bool,
    severity: str,
    no_llm: bool,
    config_path: str | None,
    ignorefile: str | None,
    allow_unanalyzed: bool,
) -> None:
    """Scan a filesystem directory for security issues.

    Walks the directory tree, discovers lockfiles, IaC files, Dockerfiles,
    and Kubernetes manifests, then runs vuln, secret, misconfig, and license
    scanners against the discovered files.
    """
    import json as json_mod

    from threatcode.ignore import load_ignore_ids
    from threatcode.scanner.fs import scan_filesystem

    scanner_list = tuple(s.strip() for s in scanners.split(",") if s.strip())
    valid_scanners = {"vuln", "secret", "misconfig", "license"}
    for s in scanner_list:
        if s not in valid_scanners:
            click.echo(
                f"Unknown scanner '{s}'. Valid: {', '.join(sorted(valid_scanners))}",
                err=True,
            )
            sys.exit(1)

    ignore_ids = load_ignore_ids(
        search_dir=Path(path),
        ignore_path=Path(ignorefile) if ignorefile else None,
    )

    try:
        result = scan_filesystem(
            path,
            scanners=scanner_list,
            ignore_unfixed=ignore_unfixed,
            min_severity=severity,
            no_llm=no_llm,
            config_path=config_path,
        )
    except ThreatCodeError as e:
        click.echo(f"Error: {e}", err=True)
        sys.exit(1)

    # Apply ignore rules
    if ignore_ids:
        _apply_ignore_to_result(result, ignore_ids)

    _echo_scan_summary(result, allow_unanalyzed=allow_unanalyzed)

    if ignore_ids:
        click.echo(f"({len(ignore_ids)} rules suppressed via .threatcodeignore)", err=True)

    output = json_mod.dumps(result, indent=2)
    _emit_output(output, output_path, json_text=True)

    exit_code = _directory_scan_exit_code(result, allow_unanalyzed=allow_unanalyzed)
    if exit_code:
        sys.exit(exit_code)


@cli.command(name="repo", epilog=_EXIT_CODES_HELP)
@click.argument("url")
@click.option(
    "--format",
    "-f",
    "output_format",
    default="json",
    type=click.Choice(["json"]),
    help="Output format.",
)
@click.option("--output", "-o", "output_path", type=click.Path(), default=None)
@click.option("--branch", "-b", default=None, help="Branch to clone.")
@click.option(
    "--scanners",
    "-s",
    "scanners",
    default="vuln,secret,misconfig,license",
    help="Comma-separated scanner types: vuln,secret,misconfig,license.",
)
@click.option("--ignore-unfixed", is_flag=True, default=False, help="Skip unfixed vulnerabilities.")
@click.option(
    "--severity",
    default="info",
    type=click.Choice(["critical", "high", "medium", "low", "info"]),
    help="Minimum severity to report.",
)
@click.option("--no-llm", is_flag=True, default=False, help="Disable LLM analysis.")
@click.option(
    "--config",
    "-c",
    "config_path",
    type=click.Path(),
    default=None,
    help="Path to .threatcode.yml config file.",
)
@click.option(
    "--allow-unanalyzed",
    is_flag=True,
    default=False,
    help=_ALLOW_UNANALYZED_HELP,
)
def repo_cmd(
    url: str,
    output_format: str,
    output_path: str | None,
    branch: str | None,
    scanners: str,
    ignore_unfixed: bool,
    severity: str,
    no_llm: bool,
    config_path: str | None,
    allow_unanalyzed: bool,
) -> None:
    """Scan a Git repository for security issues.

    Clones the repository (shallow, depth=1) into a temporary directory
    and runs the filesystem scanner against it.

    Supports HTTPS and SSH URLs.
    """
    import json as json_mod

    from threatcode.scanner.repo import scan_repository

    scanner_list = tuple(s.strip() for s in scanners.split(",") if s.strip())
    valid_scanners = {"vuln", "secret", "misconfig", "license"}
    for s in scanner_list:
        if s not in valid_scanners:
            click.echo(
                f"Unknown scanner '{s}'. Valid: {', '.join(sorted(valid_scanners))}",
                err=True,
            )
            sys.exit(1)

    click.echo(f"Cloning {url} ...", err=True)

    try:
        result = scan_repository(
            url,
            branch=branch,
            scanners=scanner_list,
            ignore_unfixed=ignore_unfixed,
            min_severity=severity,
            no_llm=no_llm,
            config_path=config_path,
        )
    except ThreatCodeError as e:
        click.echo(f"Error: {e}", err=True)
        sys.exit(1)

    _echo_scan_summary(result, allow_unanalyzed=allow_unanalyzed)

    output = json_mod.dumps(result, indent=2)
    _emit_output(output, output_path, json_text=True)

    exit_code = _directory_scan_exit_code(result, allow_unanalyzed=allow_unanalyzed)
    if exit_code:
        sys.exit(exit_code)


# How many unanalyzed files the stderr summary names before it says "and N more"
_MAX_NAMED_UNANALYZED = 10

# The scanners of a directory scan in the order of the summary: the key of the scanner's
# section in the result, the field of the section that holds its total, and what the
# total counts
_SCANNER_TOTALS: Final = (
    ("vuln", "total_vulnerabilities", "vulnerabilities"),
    ("secret", "total_secrets", "secrets"),
    ("misconfig", "total_threats", "threats"),
    ("license", "total_issues", "license issues"),
)

# The scanners that analyze files one at a time and list the ones they could not analyze
# under failed_files in their section: the field that counts those files, and what the
# summary calls one of them
_FAILED_FILE_FIELDS: Final = {
    "vuln": ("lockfiles_failed", "lockfile"),
    "misconfig": ("iac_files_failed", "IaC file"),
    "license": ("lockfiles_failed", "lockfile"),
}

_INCOMPLETE_SCAN_LINE = (
    f"The scan is incomplete, so the exit code is {EXIT_INCOMPLETE_SCAN}. "
    "Pass --allow-unanalyzed to exit on findings alone."
)


def _echo_scan_summary(result: dict[str, Any], *, allow_unanalyzed: bool) -> None:
    """Print the summary of a directory scan on stderr.

    One line for what was scanned, then for each scanner that ran its total and, when
    it could not analyze some files, a line that names them; the misconfig scanner also
    names the resources and roles it could not evaluate inside the files it analyzed. A
    last line says what the exit code will be when the scan is incomplete.
    """
    click.echo(
        f"Scanned {result['files_scanned']} files "
        f"({result['lockfiles_found']} lockfiles, {result['iac_files_found']} IaC files)",
        err=True,
    )
    for scanner, total_field, counted in _SCANNER_TOTALS:
        if scanner not in result:
            continue
        click.echo(f"[{scanner}] {result[scanner].get(total_field, 0)} {counted}", err=True)
        if scanner == "misconfig":
            agent_line = _agent_summary_line_of_result(result)
            if agent_line:
                click.echo(f"[misconfig] {agent_line}", err=True)
        unanalyzed = _unanalyzed_files_line(result, scanner)
        if unanalyzed:
            click.echo(unanalyzed, err=True)
        if scanner == "misconfig":
            empty_templates = _templates_without_resources_line(result)
            if empty_templates:
                click.echo(empty_templates, err=True)
        if scanner == "misconfig":
            not_evaluated = _not_evaluated_line(
                _unanalyzed_in_result(result),
                prefix="[misconfig] ",
                suffix=" (see not_evaluable in the output)",
            )
            if not_evaluated:
                click.echo(not_evaluated, err=True)
    if _scan_is_incomplete(result) and not allow_unanalyzed:
        click.echo(_INCOMPLETE_SCAN_LINE, err=True)


def _directory_scan_exit_code(result: dict[str, Any], *, allow_unanalyzed: bool) -> int:
    """The exit code of ``threatcode fs`` and ``threatcode repo`` for a finished scan.

    0 when nothing was found and 1 when there are findings. When an IaC file or a
    lockfile could not be analyzed, or a resource or a role in an analyzed file could
    not be evaluated, the code is ``EXIT_INCOMPLETE_SCAN`` whether or not there are
    findings, because a result that left something out is neither "clean" nor a full
    list of what is wrong. ``allow_unanalyzed`` turns that off and leaves 0 and 1.
    """
    if _scan_is_incomplete(result) and not allow_unanalyzed:
        return EXIT_INCOMPLETE_SCAN
    return 1 if result.get("has_issues") else 0


def _scan_exit_code(report: ThreatReport, *, has_findings: bool, allow_unanalyzed: bool) -> int:
    """The exit code of ``threatcode scan`` for a finished scan.

    0 when nothing was found and 1 when there are findings. When the report lists a
    resource or a role that the input holds and that could not be evaluated, the code is
    ``EXIT_INCOMPLETE_SCAN`` whether or not there are findings, as it is for ``fs`` and
    ``repo`` when a file could not be analyzed: the result is neither clean nor a full
    list of what is wrong. ``allow_unanalyzed`` turns that off and leaves 0 and 1.

    What decides is ``ThreatReport.incomplete``: whether ``not_evaluable`` holds an
    entry whose reason says the input was present and could not be analyzed
    (``threatcode.models.report.NotEvaluableClass``): properties that cannot be read,
    a budget that ran out, an analysis that failed. An entry whose answer lies outside
    the input (a managed policy that is not vendored, a role of another stack, a policy
    computed when the plan is applied) is reported and never ends a scan with this
    code, because no scan of the same input could do better.

    The list is not filtered by ``--min-severity``, which only drops the info-severity
    findings about the same resources and roles, so a filtered scan does not exit 0 on
    a gap. ``has_findings`` is what the scan counts as findings after its filters, for
    every scanner it ran.

    ``fs`` and ``repo`` follow the same rule per file: the misconfig section of their
    result lists the entries of every file's report under ``not_evaluable`` (each
    ``NotEvaluable.to_dict()`` with ``source_file`` and ``scan_incomplete``) and counts
    the ones that leave the scan incomplete under ``resources_not_evaluable``, and
    ``_scan_is_incomplete`` is true when that count is not zero.
    """
    if not allow_unanalyzed and report.incomplete:
        return EXIT_INCOMPLETE_SCAN
    return 1 if has_findings else 0


def _scan_is_incomplete(result: dict[str, Any]) -> bool:
    """True when a directory scan left something out.

    A scanner counted a file it could not analyze, or the misconfig scanner counted a
    resource or a role it could not evaluate in a file it did analyze.
    """
    for scanner, (count_field, _noun) in _FAILED_FILE_FIELDS.items():
        section = result.get(scanner)
        if isinstance(section, dict) and section.get(count_field, 0):
            return True
    misconfig = result.get("misconfig")
    return isinstance(misconfig, dict) and bool(misconfig.get("resources_not_evaluable", 0))


def _agent_summary_line(report: ThreatReport) -> str | None:
    """The stderr line about the agents of an unfiltered report; None without agents.

    For example ``3 agents, 10 attack paths (6 definite), 1 role not evaluable``: the
    entries of the blast radius block, the findings that carry a path and how many of
    those are definite, and the roles among ``ThreatReport.not_evaluable``
    (``threatcode.formatters.coverage.AgentCounts``). ``scan`` counts on the report as
    the engine returned it and says how many paths a filter left out.
    """
    from threatcode.formatters.coverage import AgentCounts

    counts = AgentCounts.of(report)
    if counts is None:
        return None
    return counts.line(shown=counts.attack_paths)


def _agent_summary_line_of_result(result: dict[str, Any]) -> str | None:
    """The stderr line about the agents of a directory scan; None when it found none.

    The counts are those the misconfig scanner took on every file's report before the
    severity filter (``agent_summary``); the path findings in the output are counted
    after the filter and the ignore file, so the line says how many those left out.
    """
    from threatcode.formatters.coverage import AgentCounts

    section = result.get("misconfig")
    summary = section.get("agent_summary") if isinstance(section, dict) else None
    if not isinstance(summary, dict):
        return None
    findings = section.get("findings") if isinstance(section, dict) else None
    shown = sum(
        1
        for finding in (findings if isinstance(findings, list) else [])
        if isinstance(finding, dict) and finding.get("path") is not None
    )
    return AgentCounts.from_dict(summary).line(shown=shown)


def _unanalyzed_in_report(report: ThreatReport) -> list[tuple[str, str, str]]:
    """What ``_not_evaluated_line`` names for a report: address, kind and reason."""
    return [(entry.address, entry.kind.value, entry.reason.value) for entry in report.unanalyzed()]


def _unanalyzed_in_result(result: dict[str, Any]) -> list[tuple[str, str, str]]:
    """What ``_not_evaluated_line`` names for a directory scan.

    The entries of the misconfig section that leave the scan incomplete, each called by
    its file below the scanned directory and its address.
    """
    section = result.get("misconfig")
    listed = section.get("not_evaluable") if isinstance(section, dict) else None
    if not isinstance(listed, list):
        return []
    target = str(result.get("target", ""))
    named: list[tuple[str, str, str]] = []
    for entry in listed:
        if not isinstance(entry, dict) or not entry.get("scan_incomplete"):
            continue
        source = _display_path(str(entry.get("source_file", "")), target)
        named.append(
            (
                f"{source}: {entry.get('address', '')}",
                str(entry.get("kind", "")),
                str(entry.get("reason", "")),
            )
        )
    return named


def _not_evaluated_line(
    named: list[tuple[str, str, str]], *, prefix: str = "", suffix: str = ""
) -> str | None:
    """One line naming the resources and roles that leave a scan incomplete, or None.

    ``named`` holds one entry per reason: what to call the resource or the role, its
    kind (``resource`` or ``role``) and the reason. A resource or a role with several
    reasons is named once, with all of them.
    """
    reasons: dict[tuple[str, str], list[str]] = {}
    for label, kind, reason in named:
        found = reasons.setdefault((kind, label), [])
        if reason not in found:
            found.append(reason)
    if not reasons:
        return None

    counted: list[str] = []
    for kind in dict.fromkeys(kind for kind, _label in reasons):
        count = sum(1 for other, _label in reasons if other == kind)
        counted.append(f"{count} {_printable(kind)}{'' if count == 1 else 's'}")
    names = [
        f"{_printable(label)} ({', '.join(_printable(reason) for reason in found)})"
        for (_kind, label), found in reasons.items()
    ]
    listing = ", ".join(names[:_MAX_NAMED_UNANALYZED])
    if len(names) > _MAX_NAMED_UNANALYZED:
        listing += f" and {len(names) - _MAX_NAMED_UNANALYZED} more"
    return f"{prefix}{' and '.join(counted)} could not be evaluated: {listing}{suffix}"


def _unanalyzed_files_line(result: dict[str, Any], scanner: str) -> str | None:
    """One line naming the files a scanner of a directory scan could not analyze, or None.

    The misconfig scanner lists the IaC files, and the vuln and license scanners the
    lockfiles, with the error for each, under ``failed_files`` in their section of the
    result. Any other scanner has no such files.
    """
    section = result.get(scanner)
    failed = section.get("failed_files") if isinstance(section, dict) else None
    if not failed or scanner not in _FAILED_FILE_FIELDS:
        return None

    target = str(result.get("target", ""))
    names = [_display_path(str(entry.get("source_file", "")), target) for entry in failed]
    listing = ", ".join(names[:_MAX_NAMED_UNANALYZED])
    if len(names) > _MAX_NAMED_UNANALYZED:
        listing += f" and {len(names) - _MAX_NAMED_UNANALYZED} more"
    noun = _FAILED_FILE_FIELDS[scanner][1] + ("" if len(names) == 1 else "s")
    return (
        f"[{scanner}] {len(names)} {noun} could not be analyzed: {listing} "
        "(see failed_files in the output)"
    )


def _templates_without_resources_line(result: dict[str, Any]) -> str | None:
    """One line naming the CloudFormation templates with no resources, or None.

    The misconfig scanner lists them under ``templates_without_resources``, only when
    there are some. They are not failed files: nothing in them could have been analyzed,
    so they do not make the scan incomplete.
    """
    section = result.get("misconfig")
    found = section.get("templates_without_resources") if isinstance(section, dict) else None
    if not found:
        return None

    target = str(result.get("target", ""))
    names = [_display_path(str(entry.get("source_file", "")), target) for entry in found]
    listing = ", ".join(names[:_MAX_NAMED_UNANALYZED])
    if len(names) > _MAX_NAMED_UNANALYZED:
        listing += f" and {len(names) - _MAX_NAMED_UNANALYZED} more"
    noun = "CloudFormation template" + ("" if len(names) == 1 else "s")
    return (
        f"[misconfig] {len(names)} {noun} with no resources, nothing to analyze: {listing} "
        "(see templates_without_resources in the output)"
    )


def _display_path(source_file: str, target: str) -> str:
    """A file's path below the scanned directory, or its name, safe to print on one line."""
    try:
        shown = str(Path(source_file).relative_to(target))
    except ValueError:
        # A repository scan reports the URL as its target, not the directory it cloned to
        shown = Path(source_file).name
    return _printable(shown)


def _printable(text: str) -> str:
    """``text`` safe to print on one line: a name can hold line breaks and control characters."""
    return "".join(ch if ch.isprintable() else "?" for ch in text)


# The formats of scan whose report is JSON
_JSON_SCAN_FORMATS: Final = frozenset({"json", "sarif", "bitbucket", "matrix"})


def _emit_output(
    output: str,
    output_path: str | None,
    *,
    json_text: bool,
    written: str = "Output written to",
) -> None:
    """Write a report to ``output_path``, or print it when there is none.

    This is the one place where the text of a report leaves the program, so it is where
    the text is made valid Unicode, whatever reached it (``report_text``): a write that
    fails part way leaves no report at all.

    A path that cannot be written ends in one line on stderr and the exit code of a
    usage error, whatever the reason: a parent that cannot be created or is a file, no
    permission, a directory, a name that is too long.

    Args:
        output: The report as its formatter wrote it.
        output_path: The file to write, or None for standard output.
        json_text: The report is JSON, where a lone surrogate can be an escape.
        written: The start of the line that names the file written.
    """
    from threatcode.formatters.report_text import report_text

    text = report_text(output, json_text=json_text)
    if not output_path:
        click.echo(text)
        return
    out = Path(output_path)
    try:
        # Every call that touches the path is in this block: ``is_dir`` raises as well,
        # for a name that is too long
        if out.is_dir():
            click.echo("Error: output path is a directory, not a file.", err=True)
            sys.exit(EXIT_USAGE_ERROR)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(text, encoding="utf-8")
    except OSError as e:
        click.echo(
            f"Error: cannot write the output file {_printable(output_path)}: "
            f"{_printable(e.strerror or type(e).__name__)}",
            err=True,
        )
        sys.exit(EXIT_USAGE_ERROR)
    click.echo(f"{written} {_printable(out.name)}")


def _apply_ignore_to_result(result: dict[str, Any], ignore_ids: frozenset[str]) -> None:
    """Apply ignore rules to scan results in-place."""
    for scanner_key in ("vuln", "secret", "misconfig", "license"):
        section = result.get(scanner_key)
        if not isinstance(section, dict):
            continue
        findings = section.get("findings", [])
        if not findings:
            continue

        # Determine the ID key based on scanner type
        id_key = "id"
        if scanner_key == "vuln":
            id_key = "vuln_id"
        elif scanner_key == "secret":
            id_key = "rule_id"

        original_count = len(findings)
        section["findings"] = [f for f in findings if str(f.get(id_key, "")) not in ignore_ids]
        suppressed = original_count - len(section["findings"])

        # Update counts
        if scanner_key == "vuln":
            section["total_vulnerabilities"] = len(section["findings"])
        elif scanner_key == "secret":
            section["total_secrets"] = len(section["findings"])
        elif scanner_key == "misconfig":
            section["total_threats"] = len(section["findings"])
        elif scanner_key == "license":
            section["total_issues"] = len(section["findings"])

        if suppressed > 0:
            section["suppressed"] = suppressed


# Printed at the end of the help of `agentcore snapshot`
_SNAPSHOT_EXIT_CODES_HELP = f"""\b
Exit codes:
  0  the snapshot was written, and every call was answered
  1  nothing was written: an error, such as a failed caller
     identity, a directory that cannot be opened, or a snapshot
     larger than the limit of a snapshot, 256 MiB, which no scan
     reads
  2  refused before any AWS call (a missing or default profile,
     credentials from the environment, a container or the
     instance, a path inside git, an existing file, a missing
     aws extra) or for the root user; nothing was written
  {EXIT_INCOMPLETE_SCAN}  the snapshot was written and is incomplete, exactly when a
     scan of it lists something as not collected: a call was denied, throttled, failed or cut
     short at a cap; a call was not made because what it would
     carry could not be sent safely (a bucket of an unknown
     Region or of another partition, a value the call may not
     carry, an ARN of another account, Region or partition, a
     redirect or a request botocore would send after it), or not
     known (no endpoint names the runtime's version, a value of
     an earlier answer was withheld or missing); AWS answered a
     value the analysis needs in a form the collector withholds;
     or the account holds more resources than one scan takes.
     Each is named on stderr, and a scan of the file reports it
     as not evaluated
"""


@cli.group()
def agentcore() -> None:
    """Amazon Bedrock AgentCore: read a deployed account into a snapshot to scan."""


@agentcore.command("policy")
def agentcore_policy() -> None:
    """Print the IAM policy that lets `agentcore snapshot` make its calls and no other."""
    from threatcode.agentcore.collector.allowlist import shipped_policy_text

    click.echo(shipped_policy_text(), nl=False)


@agentcore.command("snapshot", epilog=_SNAPSHOT_EXIT_CODES_HELP)
@click.option(
    "--profile",
    required=True,
    help="The named profile to read the account with; 'default' is refused, and credentials "
    "in the environment, of a container or of the instance are never used.",
)
@click.option("--region", required=True, help="The one Region to read, for example us-west-2.")
# No -o: unlike the report a scan writes to -o, a snapshot is a new private file that
# is never overwritten
@click.option(
    "--output",
    "output_path",
    type=click.Path(dir_okay=False, path_type=Path),
    default=None,
    help="The file to write; it must not exist. Default: "
    "~/threatcode-snapshots/agentcore-REGION-UTC.json, in a directory of mode 0700.",
)
@click.option(
    "--allow-inside-git",
    is_flag=True,
    default=False,
    help="Write the snapshot even if the path lies inside a git work tree.",
)
@click.option(
    "--keep-account-ids",
    is_flag=True,
    default=False,
    help="Keep account and organization ids as they are; by default each is replaced one to "
    "one by 000000000000 and the ids that follow, which leaves the analysis unchanged.",
)
def agentcore_snapshot(
    profile: str,
    region: str,
    output_path: Path | None,
    allow_inside_git: bool,
    keep_account_ids: bool,
) -> None:
    """Read the AgentCore configuration of one account and Region into a snapshot file.

    Makes only the read calls that `threatcode agentcore policy` allows, keeps only the
    fields that the analysis needs and that hold no secret, and writes one file (mode
    0600) that `threatcode scan` reads. Needs the aws extra: pip install 'threatcode[aws]'.
    """
    from threatcode.agentcore.collector.aws import CollectorError, take_snapshot

    try:
        result = take_snapshot(
            profile=profile,
            region=region,
            output=output_path,
            allow_inside_git=allow_inside_git,
            keep_account_ids=keep_account_ids,
            say=lambda line: click.echo(line, err=True),
        )
    except CollectorError as e:
        click.echo(f"Error: {e}", err=True)
        sys.exit(e.exit_code)
    ids = "kept" if result.account_ids == "kept" else "replaced"
    click.echo(f"Wrote {result.path} ({result.calls} calls, account ids {ids}).", err=True)
    if not result.complete:
        click.echo(
            f"The snapshot is incomplete, as a scan of it will be ({len(result.gaps)} "
            f"gaps), so the exit code is {EXIT_INCOMPLETE_SCAN}:",
            err=True,
        )
        for line in result.gaps:
            click.echo(f"  {line}", err=True)
    click.echo(str(result.path))
    if result.exit_code:
        sys.exit(result.exit_code)


@cli.group()
def db() -> None:
    """Manage the vulnerability database."""


@db.command("status")
def db_status() -> None:
    """Show vulnerability database status."""
    from threatcode.engine.vulns.db import VulnDB

    info = VulnDB().status()
    if not info["exists"]:
        click.echo("Vulnerability database not found.")
        click.echo(f"Expected location: {info['path']}")
        click.echo("Run 'threatcode db update' to download it.")
        return

    click.echo(f"Database: {info['path']}")
    click.echo(f"Size: {info['size_mb']} MB")
    click.echo(f"Entries: {info['entry_count']}")
    click.echo(f"Last updated: {info['last_updated']}")


@db.command("update")
@click.option(
    "--os", "include_os", is_flag=True, default=False, help="Also download OS advisory data."
)
def db_update(include_os: bool) -> None:
    """Download/refresh the vulnerability database from OSV."""
    import io
    import json as json_mod
    import urllib.request
    import zipfile

    from threatcode.engine.vulns.db import VulnDB

    db_instance = VulnDB()
    db_instance.init_db()

    ecosystems = {
        "npm": "npm",
        "PyPI": "pypi",
        "Go": "go",
        "crates.io": "crates.io",
        "RubyGems": "rubygems",
        "Packagist": "packagist",
        "Hex": "hex",
        "Pub": "pub",
    }

    max_download_size = 500 * 1024 * 1024  # 500 MB

    total = 0
    for osv_eco, tc_eco in ecosystems.items():
        url = f"https://osv-vulnerabilities.storage.googleapis.com/{osv_eco}/all.zip"
        click.echo(f"Downloading {osv_eco} vulnerabilities...")

        try:
            with urllib.request.urlopen(url, timeout=120) as resp:
                chunks: list[bytes] = []
                downloaded = 0
                while True:
                    chunk = resp.read(1024 * 1024)
                    if not chunk:
                        break
                    downloaded += len(chunk)
                    if downloaded > max_download_size:
                        raise ThreatCodeError(
                            f"Download for {osv_eco} exceeds {max_download_size} byte limit"
                        )
                    chunks.append(chunk)
                zip_data = io.BytesIO(b"".join(chunks))

            records: list[dict[str, Any]] = []
            with zipfile.ZipFile(zip_data) as zf:
                for name in zf.namelist():
                    if not name.endswith(".json"):
                        continue
                    try:
                        entry = json_mod.loads(zf.read(name))
                    except (json_mod.JSONDecodeError, KeyError):
                        continue

                    vuln_id = entry.get("id", "")
                    summary = entry.get("summary", "")[:500]
                    aliases = entry.get("aliases", [])
                    severity = "medium"
                    cvss_score = 0.0

                    # Extract CVSS from severity field
                    for sev in entry.get("severity", []):
                        if isinstance(sev, dict) and sev.get("type") == "CVSS_V3":
                            score_str = sev.get("score", "")
                            try:
                                cvss_score = float(score_str)
                            except (ValueError, TypeError):
                                pass
                            if cvss_score >= 9.0:
                                severity = "critical"
                            elif cvss_score >= 7.0:
                                severity = "high"
                            elif cvss_score >= 4.0:
                                severity = "medium"
                            else:
                                severity = "low"

                    for affected in entry.get("affected", []):
                        pkg = affected.get("package", {})
                        pkg_name = pkg.get("name", "")
                        if not pkg_name:
                            continue

                        for rng in affected.get("ranges", []):
                            if rng.get("type") != "SEMVER" and rng.get("type") != "ECOSYSTEM":
                                continue
                            introduced = ""
                            fixed = ""
                            for evt in rng.get("events", []):
                                if "introduced" in evt:
                                    introduced = evt["introduced"]
                                if "fixed" in evt:
                                    fixed = evt["fixed"]

                            if introduced == "0":
                                introduced = ""

                            records.append(
                                {
                                    "id": vuln_id,
                                    "ecosystem": tc_eco,
                                    "package": pkg_name,
                                    "version_introduced": introduced,
                                    "version_fixed": fixed,
                                    "severity": severity,
                                    "cvss_score": cvss_score,
                                    "summary": summary,
                                    "aliases": aliases,
                                }
                            )

            count = db_instance.bulk_insert(records)
            total += count
            click.echo(f"  {osv_eco}: {count} entries")

        except Exception as e:
            click.echo(f"  {osv_eco}: Failed - {e}", err=True)

    click.echo(f"\nTotal: {total} vulnerability entries loaded.")
    if include_os:
        from threatcode.engine.vulns.os_advisories import OSAdvisoryDownloader

        click.echo("\nDownloading OS advisory data...")
        downloader = OSAdvisoryDownloader(db_instance)
        os_counts = downloader.update_all()
        for os_name, count in os_counts.items():
            click.echo(f"  {os_name}: {count} advisories")
        click.echo(f"OS advisories total: {sum(os_counts.values())}")

    info = db_instance.status()
    click.echo(f"Database size: {info['size_mb']} MB")


@cli.command()
@click.argument("image_ref")
@click.option(
    "--format",
    "-f",
    "output_format",
    default="json",
    type=click.Choice(["json", "sarif", "table"]),
    help="Output format.",
)
@click.option("--output", "-o", "output_path", type=click.Path(), default=None)
@click.option(
    "--severity",
    default="info",
    type=click.Choice(["critical", "high", "medium", "low", "info"]),
    help="Minimum severity to report.",
)
@click.option("--ignore-unfixed", is_flag=True, default=False, help="Skip unfixed vulnerabilities.")
@click.option(
    "--platform",
    default="linux/amd64",
    help="Target platform for multi-arch images (e.g. linux/arm64).",
)
@click.option(
    "--scanners",
    "-s",
    "image_scanners",
    default="vuln",
    help="Comma-separated: vuln,secret,misconfig. Default: vuln.",
)
@click.option("--insecure", is_flag=True, default=False, help="Allow HTTP registries.")
def image(
    image_ref: str,
    output_format: str,
    output_path: str | None,
    severity: str,
    ignore_unfixed: bool,
    platform: str,
    image_scanners: str,
    insecure: bool,
) -> None:
    """Scan a container image for vulnerabilities, secrets, and misconfigurations."""
    import json as json_mod

    from threatcode.engine.vulns.db import VulnDB
    from threatcode.image.auth import CredentialStore
    from threatcode.image.layer import LayerExtractor
    from threatcode.image.reference import ImageReference
    from threatcode.image.registry import RegistryClient
    from threatcode.image.scanner import ImageScanner

    scanner_set = {s.strip() for s in image_scanners.split(",") if s.strip()}

    # Parse platform
    platform_parts = platform.split("/")
    platform_os = platform_parts[0] if platform_parts else "linux"
    platform_arch = platform_parts[1] if len(platform_parts) > 1 else "amd64"

    # Parse image reference
    try:
        ref = ImageReference.parse(image_ref)
    except Exception as e:
        click.echo(f"Invalid image reference: {e}", err=True)
        sys.exit(1)

    click.echo(f"Pulling {ref.full_name} ...", err=True)

    # Pull and extract image
    try:
        cred_store = CredentialStore()
        with RegistryClient(
            cred_store,
            platform_os=platform_os,
            platform_arch=platform_arch,
        ) as client:
            manifest, _ = client.pull_manifest(ref)
            config = client.pull_config(ref, manifest)

            layers_descriptors = manifest.get("layers", [])
            click.echo(f"Pulling {len(layers_descriptors)} layer(s)...", err=True)

            layer_blobs: list[bytes] = []
            for desc in layers_descriptors:
                digest = desc.get("digest", "")
                if digest:
                    blob = client.pull_blob(ref, digest)
                    layer_blobs.append(blob)
    except Exception as e:
        click.echo(f"Error pulling image: {type(e).__name__}: {e}", err=True)
        sys.exit(1)

    click.echo("Extracting layers...", err=True)
    extractor = LayerExtractor()
    try:
        extracted = extractor.extract_from_blobs(layer_blobs, config)
    except Exception as e:
        click.echo(f"Error extracting image: {type(e).__name__}: {e}", err=True)
        sys.exit(1)

    try:
        db = VulnDB()
        scanner = ImageScanner(
            db=db,
            ignore_unfixed=ignore_unfixed,
            scan_secrets="secret" in scanner_set,
            scan_misconfig="misconfig" in scanner_set,
        )
        result = scanner.scan_extracted(image_ref, extracted)
    finally:
        extracted.cleanup()

    # Apply severity filter
    _sev_rank = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    min_idx = _sev_rank.get(severity, 4)

    def _passes(sev: str) -> bool:
        return _sev_rank.get(sev.lower(), 4) <= min_idx

    result.os_vulnerabilities = [v for v in result.os_vulnerabilities if _passes(v.severity.value)]
    result.app_vulnerabilities = [
        v for v in result.app_vulnerabilities if _passes(v.severity.value)
    ]

    if output_format == "table":
        output = _format_image_table(result)
    else:
        output = json_mod.dumps(result.to_dict(), indent=2)

    _emit_output(output, output_path, json_text=output_format != "table")

    total = result.total_vulnerabilities
    click.echo(
        f"\nScanned {len(result.os_packages)} OS packages, "
        f"{len(result.app_dependencies)} app dependencies. "
        f"Found {total} vulnerabilities.",
        err=True,
    )
    if total > 0 or result.secrets or result.misconfigs:
        sys.exit(1)


def _format_image_table(result: ImageScanResult) -> str:
    """Format image scan results as a text table."""
    lines: list[str] = []
    os_str = ""
    if result.os_info:
        os_str = f" ({result.os_info.name} {result.os_info.version})"
    lines.append(f"\n{result.image_ref}{os_str}")
    lines.append("")

    all_vulns = result.os_vulnerabilities + result.app_vulnerabilities
    if not all_vulns:
        lines.append("No vulnerabilities found.")
        return "\n".join(lines)

    sev_counts: dict[str, int] = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}
    for v in all_vulns:
        key = v.severity.value.upper()
        sev_counts[key] = sev_counts.get(key, 0) + 1

    total = len(all_vulns)
    lines.append(f"Total: {total} (" + ", ".join(f"{k}: {v}" for k, v in sev_counts.items()) + ")")
    lines.append("")

    col_widths = {
        "Library": 20,
        "Vulnerability": 18,
        "Severity": 10,
        "Version": 14,
        "Fixed": 16,
        "Title": 36,
    }
    header = (
        f"{'Library':<{col_widths['Library']}}  "
        f"{'Vulnerability':<{col_widths['Vulnerability']}}  "
        f"{'Severity':<{col_widths['Severity']}}  "
        f"{'Version':<{col_widths['Version']}}  "
        f"{'Fixed':<{col_widths['Fixed']}}  "
        f"{'Title':<{col_widths['Title']}}"
    )
    sep = "-" * len(header)
    lines.extend([sep, header, sep])

    sev_order = ["critical", "high", "medium", "low", "info"]
    sorted_vulns = sorted(all_vulns, key=lambda v: sev_order.index(v.severity.value))
    for v in sorted_vulns:
        title = (v.title or "")[: col_widths["Title"]]
        fixed = (v.fixed_version or "")[: col_widths["Fixed"]]
        ver = (v.package_version or "")[: col_widths["Version"]]
        cve = (v.cve_id or "")[: col_widths["Vulnerability"]]
        name = (v.package_name or "")[: col_widths["Library"]]
        lines.append(
            f"{name:<{col_widths['Library']}}  "
            f"{cve:<{col_widths['Vulnerability']}}  "
            f"{v.severity.value.upper():<{col_widths['Severity']}}  "
            f"{ver:<{col_widths['Version']}}  "
            f"{fixed:<{col_widths['Fixed']}}  "
            f"{title:<{col_widths['Title']}}"
        )
    lines.append(sep)
    return "\n".join(lines)


def _build_llm_client(config: ThreatCodeConfig, dry_run: bool) -> BaseLLMClient | None:
    """Build the appropriate LLM client based on config."""
    from threatcode.engine.llm.client import (
        AnthropicLLMClient,
        DryRunLLMClient,
        OpenAICompatibleLLMClient,
    )

    if dry_run:
        return DryRunLLMClient()

    if config.llm.provider == "anthropic":
        api_key = config.llm.api_key
        if not api_key:
            import os

            api_key = os.environ.get("ANTHROPIC_API_KEY", "")
        if not api_key:
            click.echo(
                "Warning: No Anthropic API key. Use --no-llm or set ANTHROPIC_API_KEY.",
                err=True,
            )
            return None
        return AnthropicLLMClient(
            api_key=api_key,
            model=config.llm.model,
            max_tokens=config.llm.max_tokens,
        )

    if config.llm.provider in ("openai", "ollama", "local"):
        if not config.llm.base_url:
            raise LLMError(f"provider '{config.llm.provider}' requires llm.base_url")
        return OpenAICompatibleLLMClient(
            base_url=config.llm.base_url,
            api_key=config.llm.api_key,
            model=config.llm.model,
            max_tokens=config.llm.max_tokens,
            # Config validation already limits this to ollama and local.
            allow_local_network=config.llm.allow_local_network,
        )

    click.echo(
        f"Warning: Unknown LLM provider '{config.llm.provider}'. "
        "Supported: anthropic, openai, ollama, local. Falling back to rules-only.",
        err=True,
    )
    return None


def _format_output(
    report: ThreatReport,
    fmt: str,
    *,
    graph: InfraGraph | None = None,
    allow_unanalyzed: bool = False,
    severity_filter: SeverityFilter | None = None,
) -> str:
    if fmt == "json":
        from threatcode.formatters.json_out import format_json

        return format_json(report, severity_filter=severity_filter)
    elif fmt == "sarif":
        from threatcode.formatters.sarif import format_sarif

        return format_sarif(report, severity_filter=severity_filter)
    elif fmt == "markdown":
        from threatcode.formatters.markdown import format_markdown

        return format_markdown(report, severity_filter=severity_filter)
    elif fmt == "bitbucket":
        from threatcode.formatters.bitbucket import format_bitbucket

        return format_bitbucket(
            report, allow_unanalyzed=allow_unanalyzed, severity_filter=severity_filter
        )
    elif fmt == "matrix":
        from threatcode.formatters.attack_navigator import format_attack_navigator

        return format_attack_navigator(report, severity_filter=severity_filter)
    elif fmt == "diagram":
        from threatcode.formatters.diagram import format_diagram

        if graph is None:
            raise click.ClickException("Diagram format requires graph context.")
        return format_diagram(report, graph, severity_filter=severity_filter)
    else:
        from threatcode.formatters.json_out import format_json

        return format_json(report)
