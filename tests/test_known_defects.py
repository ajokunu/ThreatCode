"""Known defects: tests that state the correct behaviour and fail until a plan step fixes it.

``plans/agentcore-attack-paths.md`` lists six defects found while planning the AgentCore
work ("Existing defects found during exploration"). Each test here asserts what ThreatCode
should do. Until its defect is fixed a test fails, and carries a strict xfail naming the
defect and the plan step that fixes it. When that step lands the test passes, strict xfail
reports the unexpected pass as a failure, and the step removes the marker.

Plan step 1 fixed defects 1, 3, 4 and 5; their tests carry no marker any more and stay
as regression tests. Defects 2 and 6 are open.

The fixtures under ``fixtures/defects`` are not edited once recorded. Where a test needs
a variant of one, it writes the variant to a temporary directory.

Every xfail is limited to ``AssertionError``. A test whose own setup is wrong (a missing
fixture, a control finding that stopped firing, a typo) raises something else and fails
outright; it cannot hide behind the expected failure. In an xfail test ``_require`` makes
those setup checks, and plain ``assert`` is kept for the behaviour under test.

The defects are driven through the real CLI wherever a user can see them. Defect 6 is
about dependency edges, which no CLI output lists, so it uses the parser and the graph.

Tests named ``test_guard_...`` and parameters without a marker pass today. They pin
behaviour that the fixes must keep.
"""

from __future__ import annotations

import json
import re
import shutil
from pathlib import Path
from typing import Any

import pytest
import yaml
from click.testing import CliRunner, Result

from threatcode.cli import cli
from threatcode.engine.hybrid import HybridEngine
from threatcode.formatters._utils import escape_md
from threatcode.ir.edges import EdgeType
from threatcode.ir.graph import InfraGraph
from threatcode.parsers import detect_and_parse

FIXTURES = Path(__file__).parent / "fixtures"
DEFECTS = FIXTURES / "defects"


class DefectTestSetupError(Exception):
    """A defect test's own setup is wrong; see the module docstring."""


def _require(condition: bool, message: str) -> None:
    if not condition:
        raise DefectTestSetupError(message)


def _invoke(*args: str) -> Result:
    return CliRunner().invoke(cli, list(args))


def _scan_report(path: Path, tmp_path: Path) -> tuple[Result, dict[str, Any] | None]:
    """Run ``threatcode scan --no-llm`` and load the JSON report it wrote, if it wrote one."""
    out = tmp_path / f"{path.name}.report.json"
    result = _invoke("scan", str(path), "--no-llm", "--format", "json", "--output", str(out))
    report = json.loads(out.read_text(encoding="utf-8")) if out.exists() else None
    return result, report


def _scan_report_or_fail(path: Path, tmp_path: Path) -> dict[str, Any]:
    """Scan an input that parses today; anything else is a setup error."""
    result, report = _scan_report(path, tmp_path)
    if report is None:
        raise DefectTestSetupError(f"{path.name} did not scan: {result.output}")
    return report


def _fired(report: dict[str, Any]) -> set[tuple[str, str]]:
    """The (rule id, resource address) of every rule finding in a JSON report."""
    return {(t["rule_id"], t["resource_address"]) for t in report["threats"] if t["rule_id"]}


# -- Defect 1: CloudFormation short-form intrinsic tags --------------------------------


def test_cfn_short_form_template_scans_like_its_long_form_twin(tmp_path: Path) -> None:
    """!Ref, !GetAtt, !Sub, !If, !Join, !Select and !GetAZs parse to their long forms."""
    long_report = _scan_report_or_fail(DEFECTS / "cfn_intrinsics_long.yml", tmp_path)
    _require(
        long_report["scanned_resources"] == 5 and long_report["total_threats"] > 0,
        "the long-form twin must scan to its five resources and some findings",
    )

    result, short_report = _scan_report(DEFECTS / "cfn_intrinsics_short.yml", tmp_path)

    assert short_report is not None, f"the short-form template did not scan: {result.output}"
    # Same resources and findings; only the run's timestamp and the file name may differ
    for report in (short_report, long_report):
        del report["timestamp"], report["input_file"]
    assert short_report == long_report
    # The findings do not depend on the intrinsics, so a loader that dropped each tag and
    # kept its bare value would pass the comparison above. The properties show it.
    short_properties = _parsed_properties(DEFECTS / "cfn_intrinsics_short.yml")
    assert short_properties == _parsed_properties(DEFECTS / "cfn_intrinsics_long.yml")
    assert short_properties["AppSubnet"]["VpcId"] == {"Ref": "AppVpc"}


def _parsed_properties(path: Path) -> dict[str, dict[str, Any]]:
    """The properties of every resource a template parses to, by resource address."""
    return {resource.address: resource.properties for resource in detect_and_parse(path).resources}


# -- Defect 2: IAM_WILDCARD_ACTION and IAM_OVERPERMISSIVE_ROLE -------------------------

IAM_PLAN = DEFECTS / "iam_rule_misses.plan.json"
IAM_TEMPLATE = DEFECTS / "iam_rule_misses.cfn.yml"


def _fired_on_iam_plan(tmp_path: Path) -> set[tuple[str, str]]:
    fired = _fired(_scan_report_or_fail(IAM_PLAN, tmp_path))
    # The two control resources use the one shape the rules match today
    controls = {
        ("IAM_WILDCARD_ACTION", "aws_iam_policy.minified_control"),
        ("IAM_OVERPERMISSIVE_ROLE", "aws_iam_role.minified_control"),
    }
    _require(controls <= fired, f"control findings are missing from {IAM_PLAN.name}: {fired}")
    return fired


@pytest.mark.xfail(
    strict=True,
    raises=AssertionError,
    reason="defect 2: IAM_WILDCARD_ACTION and IAM_OVERPERMISSIVE_ROLE never fire on "
    "CloudFormation; fixed in plan step 5",
)
@pytest.mark.parametrize(
    ("rule_id", "address"),
    [
        ("IAM_WILDCARD_ACTION", "WildcardPolicy"),
        ("IAM_OVERPERMISSIVE_ROLE", "OpenTrustRole"),
    ],
)
def test_iam_rules_fire_on_cloudformation(tmp_path: Path, rule_id: str, address: str) -> None:
    report = _scan_report_or_fail(IAM_TEMPLATE, tmp_path)
    _require(report["scanned_resources"] == 3, f"{IAM_TEMPLATE.name} must parse to 3 resources")

    assert (rule_id, address) in _fired(report)


@pytest.mark.xfail(
    strict=True,
    raises=AssertionError,
    reason='defect 2: IAM_WILDCARD_ACTION misses a list-form action such as ["*"]; '
    "fixed in plan step 5",
)
def test_iam_wildcard_action_fires_on_list_form_action(tmp_path: Path) -> None:
    fired = _fired_on_iam_plan(tmp_path)

    assert ("IAM_WILDCARD_ACTION", "aws_iam_policy.list_form_action") in fired


@pytest.mark.xfail(
    strict=True,
    raises=AssertionError,
    reason="defect 2: IAM_WILDCARD_ACTION misses a role's inline policies; fixed in plan step 5",
)
@pytest.mark.parametrize(
    "addresses",
    [
        # An inline_policy block lives on the role itself
        ("aws_iam_role.inline_block",),
        # An aws_iam_role_policy may be reported on itself or on the role it belongs to
        ("aws_iam_role_policy.inline_resource", "aws_iam_role.inline_resource"),
    ],
    ids=["inline_policy_block", "aws_iam_role_policy_resource"],
)
def test_iam_wildcard_action_fires_on_role_inline_policy(
    tmp_path: Path, addresses: tuple[str, ...]
) -> None:
    fired = _fired_on_iam_plan(tmp_path)
    accepted = {("IAM_WILDCARD_ACTION", address) for address in addresses}

    assert accepted & fired, f"none of {sorted(accepted)} fired: {sorted(fired)}"


@pytest.mark.xfail(
    strict=True,
    raises=AssertionError,
    reason='defect 2: the IAM rules miss policy JSON that is not minified ("Action": "*"); '
    "fixed in plan step 5",
)
@pytest.mark.parametrize(
    ("rule_id", "address"),
    [
        ("IAM_WILDCARD_ACTION", "aws_iam_policy.pretty_printed"),
        ("IAM_OVERPERMISSIVE_ROLE", "aws_iam_role.pretty_printed_trust"),
    ],
)
def test_iam_rules_fire_on_pretty_printed_policy_json(
    tmp_path: Path, rule_id: str, address: str
) -> None:
    fired = _fired_on_iam_plan(tmp_path)

    assert (rule_id, address) in fired


IAM_TRUST_PLAN = DEFECTS / "iam_trust_principal.plan.json"


@pytest.mark.xfail(
    strict=True,
    raises=AssertionError,
    reason='defect 2: IAM_OVERPERMISSIVE_ROLE misses a trust principal of {"AWS": "*"} or '
    '{"AWS": ["*"]} with no Condition; fixed in plan step 5',
)
@pytest.mark.parametrize(
    "address",
    ["aws_iam_role.aws_wildcard", "aws_iam_role.aws_wildcard_list"],
    ids=["aws_wildcard_string", "aws_wildcard_list"],
)
def test_iam_overpermissive_role_fires_on_unconditioned_aws_wildcard_principal(
    tmp_path: Path, address: str
) -> None:
    """A trust policy for {"AWS": "*"} with no Condition lets any AWS account assume the role."""
    fired = _fired(_scan_report_or_fail(IAM_TRUST_PLAN, tmp_path))
    # The control role trusts the bare "*", the one shape the rule matches today
    control = ("IAM_OVERPERMISSIVE_ROLE", "aws_iam_role.minified_control")
    _require(
        control in fired, f"the control finding is missing from {IAM_TRUST_PLAN.name}: {fired}"
    )

    assert ("IAM_OVERPERMISSIVE_ROLE", address) in fired


def test_guard_wildcard_action_on_scoped_resource_still_fires(tmp_path: Path) -> None:
    """realistic/01 allows every action on one bucket prefix; step 5 must keep the finding."""
    plan = FIXTURES / "realistic" / "01_aws_ecommerce_platform.json"
    resources = json.loads(plan.read_text(encoding="utf-8"))["planned_values"]["root_module"][
        "resources"
    ]
    policy = next(r for r in resources if r["address"] == "aws_iam_policy.s3_full_access")
    statement = json.loads(policy["values"]["policy"])["Statement"][0]
    assert statement["Action"] == "*"
    assert statement["Resource"] == "arn:aws:s3:::ecommerce-*"

    fired = _fired(_scan_report_or_fail(plan, tmp_path))

    assert ("IAM_WILDCARD_ACTION", "aws_iam_policy.s3_full_access") in fired


def test_guard_org_restricted_wildcard_principal_does_not_fire(tmp_path: Path) -> None:
    """realistic/09 trusts any AWS principal inside one organization; that is not open trust."""
    template = FIXTURES / "realistic" / "09_aws_healthcare_hipaa.yaml"
    role = yaml.safe_load(template.read_text(encoding="utf-8"))["Resources"]["EmergencyAdminRole"]
    statement = role["Properties"]["AssumeRolePolicyDocument"]["Statement"][0]
    assert statement["Principal"] == {"AWS": "*"}
    assert "aws:PrincipalOrgID" in statement["Condition"]["StringEquals"]

    fired = _fired(_scan_report_or_fail(template, tmp_path))

    assert ("IAM_OVERPERMISSIVE_ROLE", "EmergencyAdminRole") not in fired


# -- Defect 3: Terraform state files ----------------------------------------------------


def test_terraform_state_file_is_rejected_as_unsupported() -> None:
    """The state holds a public bucket and a public database, so a clean scan is wrong."""
    result = _invoke("scan", str(DEFECTS / "terraform_state.json"), "--no-llm")

    assert result.exit_code != 0, f"a state file scanned clean: {result.output}"
    # The fixture's file name has no standalone word "state", so this reads the message
    assert re.search(r"\bstate\b", result.output, re.IGNORECASE)
    assert re.search(r"not (yet )?supported|unsupported", result.output, re.IGNORECASE)


# -- Defect 4: threatcode fs and files it cannot analyze --------------------------------


def _fs_misconfig(target: Path) -> Result:
    return _invoke("fs", str(target), "--scanners", "misconfig", "--no-llm")


def test_fs_names_iac_file_it_cannot_analyze() -> None:
    """A real input: a recognized CloudFormation template whose graph cannot be built.

    ``threatcode scan`` stops on this template with an error. Whether a fix reports it as
    a failed file or analyzes what it can, the file has to show up in what ``fs`` prints.
    """
    result = _fs_misconfig(DEFECTS / "fs_unanalyzable")
    _require(
        re.search(r'"iac_files_found":\s*1\b', result.output) is not None,
        f"threatcode fs must find the one template: {result.output}",
    )

    assert "list_properties.yml" in result.output


def test_fs_names_iac_file_when_analysis_raises(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Any failure in analysis, here a simulated one, must be visible for that file."""
    shutil.copyfile(FIXTURES / "cloudformation" / "insecure_stack.yml", tmp_path / "stack.yml")
    before = _fs_misconfig(tmp_path)
    _require(
        "stack.yml" in before.output,
        f"an analyzable template must be named as the source of its findings: {before.output}",
    )

    crashed: list[str] = []

    def crash(self: HybridEngine, graph: InfraGraph, input_file: str = "") -> None:
        crashed.append(input_file)
        raise RuntimeError("simulated analysis crash")

    monkeypatch.setattr(HybridEngine, "analyze", crash)
    after = _fs_misconfig(tmp_path)

    # Had the stub not run, the file would be named by its findings, as it was before
    _require(
        [Path(name).name for name in crashed] == ["stack.yml"],
        f"the analysis of stack.yml must have reached the crash stub: {crashed}",
    )
    # No finding can name the file now, so only a report of the failure can
    assert "stack.yml" in after.output


# -- Defect 5: Markdown escaping ---------------------------------------------------------


def _table_rows(markdown: str) -> list[str]:
    return [line for line in markdown.splitlines() if line.lstrip().startswith("|")]


def _cell_count(row: str) -> int:
    # Cells are separated by pipes that are not backslash-escaped
    return len(re.split(r"(?<!\\)\|", row.strip().strip("|")))


def _markdown_report(config: Path, out: Path) -> str:
    """Scan an MCP config and return the Markdown report; not scanning is a setup error."""
    result = _invoke("scan", str(config), "--no-llm", "--format", "markdown", "--output", str(out))
    _require(out.exists(), f"{config.name} did not scan: {result.output}")
    return out.read_text(encoding="utf-8")


@pytest.mark.parametrize(
    "fixture",
    [
        # No table in the current report holds a resource name, so a pipe alone could
        # never add a cell. It guards the day a table does.
        "markdown_pipe_name.mcp.json",
        "markdown_newline_name.mcp.json",
    ],
)
def test_markdown_report_keeps_hostile_resource_name_in_one_place(
    tmp_path: Path, fixture: str
) -> None:
    """Both fixtures name their MCP server ``alpha<hostile text>omega``."""
    markdown = _markdown_report(DEFECTS / fixture, tmp_path / "hostile.md")
    named = [line for line in markdown.splitlines() if "alpha" in line]
    _require(bool(named), f"the report must name the server: {markdown}")

    # The twin: the same config, with a server name that holds nothing but letters
    config = json.loads((DEFECTS / fixture).read_text(encoding="utf-8"))
    _require(len(config["mcpServers"]) == 1, f"{fixture} must configure one server")
    (server,) = config["mcpServers"].values()
    twin = tmp_path / "twin" / fixture
    twin.parent.mkdir()
    twin.write_text(json.dumps({"mcpServers": {"alphaomega": server}}), encoding="utf-8")
    benign_rows = _table_rows(_markdown_report(twin, tmp_path / "benign.md"))
    _require(bool(benign_rows), "the report of the twin must hold a table")

    # The name stays in one place: its last word is on the line that holds its first
    cut_short = [line for line in named if "omega" not in line]
    assert not cut_short, f"the name runs on past the end of its line: {cut_short}"
    # The name adds no table, no row and no cell: the tables are those of the twin
    rows = _table_rows(markdown)
    assert [_cell_count(row) for row in rows] == [_cell_count(row) for row in benign_rows]


def test_escape_md_neutralizes_pipes() -> None:
    escaped = escape_md("alpha|omega")

    assert re.search(r"(?<!\\)\|", escaped) is None


@pytest.mark.parametrize("line_break", ["\n", "\r\n", "\r"], ids=["lf", "crlf", "cr"])
def test_escape_md_neutralizes_line_breaks(line_break: str) -> None:
    escaped = escape_md(f"alpha{line_break}omega")

    assert "\n" not in escaped
    assert "\r" not in escaped


# -- Defect 6: Terraform plan reference extraction ---------------------------------------


def _plan_graph(name: str) -> InfraGraph:
    return InfraGraph.from_parsed(detect_and_parse(DEFECTS / name))


def _dependency_edges(graph: InfraGraph) -> set[tuple[str, str]]:
    return {(e.source, e.target) for e in graph.edges if e.edge_type is EdgeType.DEPENDENCY}


def _require_nodes(graph: InfraGraph, edges: set[tuple[str, str]]) -> None:
    missing = {address for edge in edges for address in edge} - set(graph.nodes)
    _require(not missing, f"the fixture must define these resources: {sorted(missing)}")


@pytest.mark.xfail(
    strict=True,
    raises=AssertionError,
    reason="defect 6: Terraform plan reference extraction ignores references inside nested "
    "blocks; fixed in plan step 4",
)
@pytest.mark.parametrize(
    "edge",
    [
        # default_action { target_group_arn = aws_lb_target_group.app.arn }
        ("aws_lb_listener.https", "aws_lb_target_group.app"),
        # rule { apply_server_side_encryption_by_default { kms_master_key_id = ... } }
        ("aws_s3_bucket_server_side_encryption_configuration.data", "aws_kms_key.data"),
    ],
    ids=["one_block_deep", "two_blocks_deep"],
)
def test_plan_reference_inside_nested_block_is_a_dependency(edge: tuple[str, str]) -> None:
    graph = _plan_graph("tf_refs_nested_blocks.plan.json")
    edges = _dependency_edges(graph)
    _require_nodes(graph, {edge})
    # Each resource's top-level reference already resolves, so the fixture is being read
    top_level = {
        ("aws_lb_listener.https", "aws_lb.app"),
        ("aws_s3_bucket_server_side_encryption_configuration.data", "aws_s3_bucket.data"),
    }
    _require(top_level <= edges, f"top-level references must resolve: {sorted(edges)}")

    assert edge in edges


@pytest.mark.xfail(
    strict=True,
    raises=AssertionError,
    reason="defect 6: Terraform plan reference extraction loses count and for_each instances "
    "because configuration addresses carry no index; fixed in plan step 4",
)
@pytest.mark.parametrize(
    "expected",
    [
        {
            ("aws_instance.web[0]", "aws_security_group.web"),
            ("aws_instance.web[1]", "aws_security_group.web"),
        },
        {
            ('aws_cloudwatch_log_group.service["api"]', "aws_kms_key.logs"),
            ('aws_cloudwatch_log_group.service["worker"]', "aws_kms_key.logs"),
        },
        {
            ("aws_elb.web", "aws_instance.web[0]"),
            ("aws_elb.web", "aws_instance.web[1]"),
        },
    ],
    ids=[
        "count_instances_keep_their_references",
        "for_each_instances_keep_their_references",
        "reference_to_counted_resource_reaches_its_instances",
    ],
)
def test_plan_count_and_for_each_instances_have_dependencies(
    expected: set[tuple[str, str]],
) -> None:
    graph = _plan_graph("tf_refs_count_for_each.plan.json")
    edges = _dependency_edges(graph)
    _require_nodes(graph, expected)
    # A reference between two resources without count or for_each already resolves
    _require(
        ("aws_elb.web", "aws_security_group.web") in edges,
        f"the reference between single resources must resolve: {sorted(edges)}",
    )

    assert expected <= edges, f"missing: {sorted(expected - edges)}"


@pytest.mark.xfail(
    strict=True,
    raises=AssertionError,
    reason="defect 6: Terraform plan reference extraction does not module-qualify implicit "
    "references inside modules; fixed in plan step 4",
)
def test_plan_implicit_reference_inside_module_is_module_qualified() -> None:
    graph = _plan_graph("tf_refs_module.plan.json")
    edges = _dependency_edges(graph)
    policy = "module.storage.aws_s3_bucket_policy.this"
    module_bucket = "module.storage.aws_s3_bucket.this"
    root_bucket = "aws_s3_bucket.this"
    _require_nodes(graph, {(policy, module_bucket), (policy, root_bucket)})
    # An explicit depends_on in the same module is already qualified
    _require(
        ("module.storage.aws_s3_bucket_versioning.this", module_bucket) in edges,
        f"the explicit depends_on must resolve: {sorted(edges)}",
    )

    assert (policy, module_bucket) in edges
    # The reference must not land on the root module's resource of the same name
    assert (policy, root_bucket) not in edges
