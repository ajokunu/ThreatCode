"""The AgentCore rules judge a Terraform block that a default leaves out, as it is written.

1.0.0 evaluates ``count`` and ``for_each`` with variable defaults and drops a block that
comes to nothing by them (``hcl.default_disabled``). A default is no proof of what is
deployed, so the parser records such a block in ``UnitResolution.left_out`` (amendment
A12 of the port to 1.0.0). The rules of ``bedrock_agentcore.yml`` (the resource rules,
and the role rules gated on ``_tc.is_agentcore_execution_role``) are evaluated on it,
from the facts its strict reading gives, with the rule's own id and severity and a text
that says that the block exists under a condition and what switches it off. Nothing is
added to 1.0.0's graph, its attack paths or its own rules' findings, and a block whose
``count`` or ``for_each`` the input itself shows to be 0 or empty stays absent.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest
from click.testing import CliRunner

import threatcode
from threatcode.agentcore import left_out_rules
from threatcode.agentcore.normalize import is_reserved
from threatcode.cli import cli
from threatcode.engine.hybrid import STRICT_RULES_ENV
from threatcode.engine.rules.loader import Rule
from threatcode.ir.nodes import InfraNode

GATEWAY = "aws_bedrockagentcore_gateway.tools"
RUNTIME = "aws_bedrockagentcore_agent_runtime.agent"
ROLE = "aws_iam_role.agent"
GATEWAY_RULES = {
    ("AGENTCORE_GATEWAY_NO_AUTH", GATEWAY, "high"),
    ("AGENTCORE_GATEWAY_NO_CMK", GATEWAY, "low"),
    ("AGENTCORE_GATEWAY_NO_POLICY_ENGINE", GATEWAY, "low"),
}
COUNT = "count = var.on ? 1 : 0"
FOR_EACH = "for_each = var.m"
UNSETTLED = "is created only when a count or for_each that the input does not settle creates it"
TRUST = (
    'jsonencode({Version = "2012-10-17", Statement = [{Effect = "Allow", '
    'Action = "sts:AssumeRole", Principal = {Service = "bedrock-agentcore.amazonaws.com"}}]})'
)
VARIABLES = (
    'variable "on" {\n  type    = bool\n  default = false\n}\n'
    'variable "m" {\n  type    = map(string)\n  default = {}\n}\n'
)


def _gateway(switch: str = COUNT, authorizer: str = "NONE", planted: str = "") -> str:
    return (
        f"{VARIABLES}"
        f'resource "aws_iam_role" "gateway" {{\n  name = "gateway"\n'
        f"  assume_role_policy = {TRUST}\n}}\n"
        f'resource "aws_bedrockagentcore_gateway" "tools" {{\n  {switch}\n  name = "tools"\n'
        "  role_arn = aws_iam_role.gateway.arn\n"
        f'  authorizer_type = "{authorizer}"\n  protocol_type = "MCP"\n  {planted}\n}}\n'
    )


def _runtime(switch: str) -> str:
    return (
        f"{VARIABLES}"
        f'resource "aws_iam_role" "r" {{\n  name = "r"\n  assume_role_policy = {TRUST}\n}}\n'
        f'resource "aws_bedrockagentcore_agent_runtime" "agent" {{\n  {switch}\n'
        '  agent_runtime_name = "agent"\n  role_arn = aws_iam_role.r.arn\n'
        '  network_configuration {\n    network_mode = "PUBLIC"\n  }\n}\n'
    )


def _role(switch: str) -> str:
    return (
        f"{VARIABLES}"
        f'resource "aws_iam_role" "agent" {{\n  {switch}\n  name = "agent"\n'
        f"  assume_role_policy = {TRUST}\n}}\n"
        'resource "aws_bedrockagentcore_agent_runtime" "kept" {\n'
        '  agent_runtime_name = "kept"\n'
        '  role_arn = "arn:aws:iam::123456789012:role/agent"\n'
        '  network_configuration {\n    network_mode = "VPC"\n  }\n}\n'
    )


def _write(directory: Path, text: str, name: str = "main.tf") -> Path:
    directory.mkdir(parents=True, exist_ok=True)
    (directory / name).write_text(text, encoding="utf-8")
    return directory


def _invoke(*args: str) -> tuple[int, str]:
    result = CliRunner().invoke(cli, ["scan", *args, "--no-llm", "--no-timestamp"])
    return result.exit_code, result.stdout


def _scan(directory: Path, *args: str) -> tuple[int, dict[str, Any]]:
    code, out = _invoke(str(directory), "-f", "json", *args)
    loaded: dict[str, Any] = json.loads(out)
    return code, loaded


def _rules(report: dict[str, Any], on: str = "") -> set[tuple[str, str, str]]:
    """The AgentCore rule findings, of the resources whose address ends in ``on``."""
    return {
        (t["rule_id"], t["resource_address"], t["severity"])
        for t in report["threats"]
        if t["source"] == "rule"
        and t["rule_id"].startswith("AGENTCORE_")
        and t["resource_address"].endswith(on)
    }


def _gap_codes(report: dict[str, Any]) -> set[str]:
    return {gap["code"] for gap in report["coverage"]["gaps"]}


def _threat(report: dict[str, Any], rule_id: str) -> dict[str, Any]:
    (found,) = [t for t in report["threats"] if t["rule_id"] == rule_id]
    return found


class TestTheRulesJudgeTheBlock:
    def test_a_gateway_left_out_by_a_count_gets_its_findings_and_fails_the_gate(
        self, tmp_path: Path
    ) -> None:
        code, report = _scan(_write(tmp_path, _gateway()))
        assert _rules(report, GATEWAY) == GATEWAY_RULES
        assert code == 1
        assert "hcl.default_disabled" in _gap_codes(report)

    def test_a_gateway_left_out_by_an_empty_for_each_default(self, tmp_path: Path) -> None:
        code, report = _scan(_write(tmp_path, _gateway(FOR_EACH)))
        assert _rules(report, GATEWAY) == GATEWAY_RULES
        assert code == 1

    def test_a_runtime_left_out_by_a_count_or_a_for_each(self, tmp_path: Path) -> None:
        for name, switch in (("count", COUNT), ("for_each", FOR_EACH)):
            _, report = _scan(_write(tmp_path / name, _runtime(switch)))
            found = {(rule, address) for rule, address, _ in _rules(report)}
            assert ("AGENTCORE_RUNTIME_PUBLIC_NETWORK", RUNTIME) in found, name

    def test_an_execution_role_left_out_gets_the_role_rules(self, tmp_path: Path) -> None:
        _, report = _scan(_write(tmp_path, _role(COUNT)))
        assert ("AGENTCORE_ROLE_TRUST_NO_SOURCE_CONDITION", ROLE, "medium") in _rules(report)

    def test_an_execution_role_left_out_of_an_input_without_an_agent(self, tmp_path: Path) -> None:
        # The role of an agent of another stack (amendment A14 a): the gate admits the
        # input by the role's trust policy, also when a default leaves the role out
        role = _role(COUNT).split('resource "aws_bedrockagentcore_agent_runtime"')[0]
        text = role + 'resource "aws_kms_key" "kept" {\n  description = "kept"\n}\n'
        _, report = _scan(_write(tmp_path, text))
        assert _rules(report) == {("AGENTCORE_ROLE_TRUST_NO_SOURCE_CONDITION", ROLE, "medium")}

    def test_a_block_in_a_module_call_a_default_leaves_out(self, tmp_path: Path) -> None:
        root = _write(
            tmp_path,
            f'{VARIABLES}module "agent" {{\n  source = "./modules/agent"\n  {COUNT}\n}}\n'
            'resource "aws_kms_key" "kept" {\n  description = "kept"\n}\n',
        )
        _write(tmp_path / "modules" / "agent", _runtime("").replace(VARIABLES, ""))
        _, report = _scan(root / "main.tf")
        found = _threat(report, "AGENTCORE_RUNTIME_PUBLIC_NETWORK")
        assert found["resource_address"] == f"module.agent.{RUNTIME}"
        assert "count of module.agent = var.on ? 1 : 0" in found["description"]

    def test_a_block_the_input_shows_to_create_nothing_has_no_finding(self, tmp_path: Path) -> None:
        for name, switch in (("zero", "count = 0"), ("empty", "for_each = {}")):
            code, report = _scan(_write(tmp_path / name, _gateway(switch)))
            assert _rules(report, GATEWAY) == set(), name
            assert code == 0, name
        # The same block under a count the input does not settle is judged
        _, report = _scan(_write(tmp_path / "open", _gateway()))
        assert _rules(report, GATEWAY) == GATEWAY_RULES


class TestTheText:
    def test_it_says_the_block_exists_under_a_condition_and_names_the_switch(
        self, tmp_path: Path
    ) -> None:
        _, report = _scan(_write(tmp_path, _gateway()))
        found = _threat(report, "AGENTCORE_GATEWAY_NO_AUTH")
        assert f"{GATEWAY} {UNSETTLED} (count = var.on ? 1 : 0)." in found["description"]
        assert found["metadata"]["existence"] == "conditional"
        assert found["location_file"] == "main.tf"
        assert found["location_start_line"] is not None

    def test_the_for_each_is_named_as_written(self, tmp_path: Path) -> None:
        _, report = _scan(_write(tmp_path, _gateway(FOR_EACH)))
        found = _threat(report, "AGENTCORE_GATEWAY_NO_AUTH")
        assert f"{GATEWAY} {UNSETTLED} (for_each = var.m)." in found["description"]

    def test_a_finding_on_a_block_that_is_there_says_nothing_of_it(self, tmp_path: Path) -> None:
        _, report = _scan(_write(tmp_path, _gateway("")))
        found = _threat(report, "AGENTCORE_GATEWAY_NO_AUTH")
        assert UNSETTLED not in found["description"]
        assert "existence" not in found["metadata"]


class TestNothingOfTheBaseChanges:
    def test_the_graph_paths_and_its_own_rules_are_those_without_the_block(
        self, tmp_path: Path
    ) -> None:
        bucket = (
            'resource "aws_s3_bucket" "logs" {\n  count  = var.on ? 1 : 0\n  bucket = "logs"\n}\n'
        )
        left = _write(tmp_path / "left", _gateway() + bucket)
        gone = _write(
            tmp_path / "gone",
            _gateway().split('resource "aws_bedrockagentcore_gateway"')[0],
        )
        _, with_block = _scan(left, "--include-graph")
        _, without = _scan(gone, "--include-graph")
        assert with_block["graph"] == without["graph"]
        assert with_block["attack_paths"] == without["attack_paths"]
        own = {
            (t["rule_id"], t["resource_address"])
            for t in with_block["threats"]
            if not t["rule_id"].startswith("AGENTCORE_")
        }
        assert own == {
            (t["rule_id"], t["resource_address"])
            for t in without["threats"]
            if not t["rule_id"].startswith("AGENTCORE_")
        }
        assert not any(address == "aws_s3_bucket.logs" for _, address in own)
        assert "hcl.default_disabled" in _gap_codes(with_block)
        assert not any(t["source"] == "boundary" for t in with_block["threats"])
        # What changes is the AgentCore rules' findings on the block, and only those
        assert _rules(with_block, GATEWAY) == GATEWAY_RULES


class TestIdsAndTheMachinery:
    def test_two_inputs_with_the_same_block_give_two_findings(self, tmp_path: Path) -> None:
        _write(tmp_path / "a", _gateway())
        _write(tmp_path / "b", _gateway())
        _, report = _scan(tmp_path)
        found = [t for t in report["threats"] if t["rule_id"] == "AGENTCORE_GATEWAY_NO_AUTH"]
        assert sorted(t["resource_address"] for t in found) == [f"a::{GATEWAY}", f"b::{GATEWAY}"]
        assert sorted(t["location_file"] for t in found) == ["a/main.tf", "b/main.tf"]
        ids = [t["id"] for t in report["threats"]]
        prints = [t["fingerprint"] for t in report["threats"]]
        assert len(set(ids)) == len(ids)
        assert len(set(prints)) == len(prints)

    def test_the_record_of_the_block_names_its_file_relative_to_the_root(
        self, tmp_path: Path
    ) -> None:
        _write(tmp_path / "a", _gateway())
        graph = threatcode.analyze(tmp_path, llm=False).graph
        (record,) = graph.unit_resolutions["a"].left_out
        assert record.source_location == "a/main.tf"
        assert record.switched_by == "count = var.on ? 1 : 0"

    def test_the_report_is_the_same_under_two_hash_seeds(self, tmp_path: Path) -> None:
        _write(tmp_path / "a", _gateway())
        _write(tmp_path / "b", _runtime(FOR_EACH))
        outputs = set()
        for seed in ("0", "1"):
            done = subprocess.run(
                [sys.executable, "-m", "threatcode", "scan", str(tmp_path), "--no-llm"]
                + ["-f", "json", "--no-timestamp"],
                capture_output=True,
                text=True,
                encoding="utf-8",
                env={**os.environ, "PYTHONHASHSEED": seed},
                cwd=tmp_path,
                check=False,
            )
            assert done.returncode == 1, done.stderr[-400:]
            outputs.add(done.stdout)
        assert len(outputs) == 1

    def test_one_suppression_hides_exactly_one_finding(self, tmp_path: Path) -> None:
        _write(tmp_path / "a", _gateway())
        _write(tmp_path / "b", _gateway())
        _, report = _scan(tmp_path)
        target = next(
            t
            for t in report["threats"]
            if t["rule_id"] == "AGENTCORE_GATEWAY_NO_AUTH" and t["location_file"] == "a/main.tf"
        )
        ignore = tmp_path / "ignore.txt"
        ignore.write_text(f'{target["fingerprint"]} reason="accepted"\n', encoding="utf-8")
        _, after = _scan(tmp_path, "--ignore-file", str(ignore))
        assert {t["fingerprint"] for t in report["threats"]} - {
            t["fingerprint"] for t in after["threats"]
        } == {target["fingerprint"]}
        assert after["coverage"]["suppressed"] == 1

    def test_a_baseline_and_diff_treat_it_like_any_finding(self, tmp_path: Path) -> None:
        source = _write(tmp_path / "in", _gateway())
        baseline = tmp_path / "baseline.json"
        code, _ = _invoke(str(source), "-f", "json", "--write-baseline", str(baseline))
        assert code == 0
        code, report = _scan(source, "--baseline", str(baseline))
        assert code == 0
        assert _rules(report, GATEWAY) == set()
        before = tmp_path / "before.json"
        after = tmp_path / "after.json"
        _invoke(
            str(_write(tmp_path / "none", _gateway("count = 0"))), "-f", "json", "-o", str(before)
        )
        _invoke(str(source), "-f", "json", "-o", str(after))
        result = CliRunner().invoke(cli, ["diff", str(before), str(after), "-f", "json"])
        added = {t["rule_id"] for t in json.loads(result.stdout)["added"]}
        assert {rule for rule, _, _ in GATEWAY_RULES} <= added

    def test_min_severity_filters_it(self, tmp_path: Path) -> None:
        code, report = _scan(_write(tmp_path, _gateway()), "--min-severity", "high")
        assert _rules(report, GATEWAY) == {("AGENTCORE_GATEWAY_NO_AUTH", GATEWAY, "high")}
        assert code == 1

    def test_sarif_and_markdown_carry_it(self, tmp_path: Path) -> None:
        directory = _write(tmp_path, _gateway())
        _, sarif = _invoke(str(directory), "-f", "sarif")
        results = json.loads(sarif)["runs"][0]["results"]
        (result,) = [r for r in results if r["ruleId"] == "AGENTCORE_GATEWAY_NO_AUTH"]
        location = result["locations"][0]["physicalLocation"]
        assert location["artifactLocation"]["uri"].endswith("main.tf")
        assert UNSETTLED in result["message"]["text"]
        (rule,) = [
            r
            for r in json.loads(sarif)["runs"][0]["tool"]["driver"]["rules"]
            if r["id"] == "AGENTCORE_GATEWAY_NO_AUTH"
        ]
        # The rule says what the rule says; the condition is of the instance
        assert UNSETTLED not in rule["fullDescription"]["text"]
        _, markdown = _invoke(str(directory), "-f", "markdown")
        assert "AgentCore gateway with no inbound authentication" in markdown
        assert UNSETTLED in markdown


class TestPlantedFacts:
    def test_a_planted_fact_in_hcl_does_not_make_a_finding(self, tmp_path: Path) -> None:
        for name, authorizer, planted, fires in (
            ("jwt", "CUSTOM_JWT", "none", False),
            ("none", "NONE", "custom_jwt", True),
        ):
            text = f'_tc = {{\n    inbound_auth = "{planted}"\n  }}'
            directory = _write(tmp_path / name, _gateway(authorizer=authorizer, planted=text))
            _, report = _scan(directory)
            found = "AGENTCORE_GATEWAY_NO_AUTH" in {rule for rule, _, _ in _rules(report)}
            assert found is fires, name

    def test_a_planted_dotted_fact_in_json_syntax_does_not_make_a_finding(
        self, tmp_path: Path
    ) -> None:
        # On a block left out and, as the same predicate drops it, on one that is there
        cases = [
            (f"{name}-{where}", authorizer, planted, fires, count)
            for name, authorizer, planted, fires in (
                ("jwt", "CUSTOM_JWT", "none", False),
                ("none", "NONE", "custom_jwt", True),
            )
            for where, count in (("left-out", {"count": "${var.on ? 1 : 0}"}), ("there", {}))
        ]
        for name, authorizer, planted, fires, count in cases:
            body = {
                "variable": {"on": {"type": "bool", "default": False}},
                "resource": {
                    "aws_bedrockagentcore_gateway": {
                        "tools": {
                            **count,
                            "name": "tools",
                            "role_arn": "arn:aws:iam::123456789012:role/gateway",
                            "authorizer_type": authorizer,
                            "protocol_type": "MCP",
                            "_tc.inbound_auth": planted,
                            "_tc": {"inbound_auth": planted},
                        }
                    }
                },
            }
            directory = _write(tmp_path / name, json.dumps(body), "main.tf.json")
            _, report = _scan(directory)
            found = "AGENTCORE_GATEWAY_NO_AUTH" in {rule for rule, _, _ in _rules(report)}
            assert found is fires, name

    def test_the_predicate_reserves_the_key_and_every_dotted_fact(self) -> None:
        assert is_reserved("_tc")
        assert is_reserved("_tc.inbound_auth")
        assert is_reserved("_tc.")
        assert not is_reserved("_tcx")
        assert not is_reserved("x_tc.inbound_auth")
        assert not is_reserved(5)


class TestARuleThatRaises:
    """A rule that raises on a block left out is recorded as 1.0.0 records it, never silent."""

    @staticmethod
    def _raise_on_no_auth(monkeypatch: pytest.MonkeyPatch) -> None:
        real = left_out_rules.matches_rule

        def matches(rule: Rule, node: InfraNode) -> bool:
            if rule.id == "AGENTCORE_GATEWAY_NO_AUTH":
                raise RuntimeError("the rule broke")
            return real(rule, node)

        monkeypatch.setattr(left_out_rules, "matches_rule", matches)

    def test_it_is_raised_under_strict_rules(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        self._raise_on_no_auth(monkeypatch)
        monkeypatch.setenv(STRICT_RULES_ENV, "1")
        with pytest.raises(RuntimeError, match="the rule broke"):
            threatcode.scan(_write(tmp_path, _gateway()), llm=False)

    def test_otherwise_it_is_a_rule_error_and_the_other_rules_still_judge_the_block(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        self._raise_on_no_auth(monkeypatch)
        monkeypatch.delenv(STRICT_RULES_ENV, raising=False)
        directory = _write(tmp_path, _gateway())
        result = CliRunner().invoke(cli, ["scan", str(directory), "--no-llm", "-f", "json"])
        report = json.loads(result.stdout)
        assert report["rule_errors"] == [
            {
                "rule_id": "AGENTCORE_GATEWAY_NO_AUTH",
                "node_id": GATEWAY,
                "error": "RuntimeError: the rule broke",
            }
        ]
        assert report["coverage"]["rule_errors"] == 1
        assert "1 rule evaluation failed and were skipped" in result.stderr
        assert _rules(report, GATEWAY) == GATEWAY_RULES - {
            ("AGENTCORE_GATEWAY_NO_AUTH", GATEWAY, "high")
        }
        # The high finding the rule would have made is missing, so the gate passes; --strict
        # turns the failed rule into exit 2
        assert result.exit_code == 0
        strict = CliRunner().invoke(cli, ["scan", str(directory), "--no-llm", "--strict"])
        assert strict.exit_code == 2


class TestNestedModuleCalls:
    def test_the_condition_names_the_outermost_switch_first(self, tmp_path: Path) -> None:
        root = _write(
            tmp_path,
            f'{VARIABLES}module "outer" {{\n  source = "./outer"\n  {COUNT}\n}}\n'
            'resource "aws_kms_key" "kept" {\n  description = "kept"\n}\n',
        )
        _write(
            tmp_path / "outer",
            f'{VARIABLES}module "inner" {{\n  source = "./inner"\n  {FOR_EACH}\n}}\n',
        )
        _write(tmp_path / "outer" / "inner", _runtime("").replace(VARIABLES, ""))
        _, report = _scan(root / "main.tf")
        found = _threat(report, "AGENTCORE_RUNTIME_PUBLIC_NETWORK")
        assert found["resource_address"] == f"module.outer.module.inner.{RUNTIME}"
        assert found["metadata"]["condition"].endswith(
            "(count of module.outer = var.on ? 1 : 0; "
            "for_each of module.outer.module.inner = var.m)."
        )
