"""Tests for ``corpus/agentcore/corpus_run.py``.

The scan tests run the real scanner on small local templates. Nothing is fetched and
no container is started.
"""

from __future__ import annotations

import json
import os
import shutil
import sys
from pathlib import Path
from typing import Any

import pytest

from tests.test_corpus.conftest import manifest_data, unit_entry
from tests.test_corpus.loading import load_corpus_script

common = load_corpus_script("corpus_common")
run = load_corpus_script("corpus_run")

REPO_ROOT = Path(__file__).resolve().parents[2]
INSECURE_STACK = REPO_ROOT / "tests" / "fixtures" / "cloudformation" / "insecure_stack.yml"
SCANNER = [sys.executable, "-m", "threatcode"]

SMALL_TEMPLATE = """\
AWSTemplateFormatVersion: "2010-09-09"
Resources:
  AgentRole:
    Type: AWS::IAM::Role
    Properties:
      AssumeRolePolicyDocument:
        Version: "2012-10-17"
        Statement:
          - Effect: Allow
            Principal:
              Service: bedrock-agentcore.amazonaws.com
            Action: sts:AssumeRole
      Policies:
        - PolicyName: everything
          PolicyDocument:
            Version: "2012-10-17"
            Statement:
              - Effect: Allow
                Action: "*"
                Resource: "*"
  Bucket:
    Type: AWS::S3::Bucket
"""

AS_IS = {"state": "as_is", "date": "2026-11-22"}


@pytest.fixture
def scanner_can_start(monkeypatch: pytest.MonkeyPatch) -> None:
    """The scanner subprocess imports this checkout's ``threatcode``."""
    monkeypatch.setenv("PYTHONPATH", str(REPO_ROOT / "src"))


@pytest.fixture
def corpus(cache: Any) -> Any:
    """Two templates used as they are, one unit that was skipped, one broken input."""
    units = [
        unit_entry(
            "cloudformation-template", "a/insecure.yml", {**AS_IS, "inputs": ["a/insecure.yml"]}
        ),
        unit_entry(
            "cloudformation-template", "b/small.yaml", {**AS_IS, "inputs": ["b/small.yaml"]}
        ),
        unit_entry(
            "terraform-root-module",
            "terraform",
            {
                "state": "skipped",
                "date": "2026-11-22",
                "inputs": [],
                "reason": "needs live account: data sources data.aws_caller_identity.current",
            },
        ),
        unit_entry(
            "cloudformation-template", "c/broken.yaml", {**AS_IS, "inputs": ["c/broken.yaml"]}
        ),
    ]
    manifest = common.parse_manifest(manifest_data(units))
    worktree = cache.worktree(manifest.repositories[0])
    (worktree / "a").mkdir(parents=True)
    (worktree / "b").mkdir()
    (worktree / "c").mkdir()
    shutil.copyfile(INSECURE_STACK, worktree / "a" / "insecure.yml")
    (worktree / "b" / "small.yaml").write_text(SMALL_TEMPLATE, encoding="utf-8")
    (worktree / "c" / "broken.yaml").write_text("Resources: [not, a, template\n", encoding="utf-8")
    return manifest


class TestRun:
    def test_it_writes_a_summary_from_two_small_local_templates(
        self, corpus: Any, cache: Any, scanner_can_start: None
    ) -> None:
        units = list(corpus.units())
        summary = run.run(corpus, cache, SCANNER, units)

        assert summary["totals"]["units"] == 4
        assert summary["totals"]["inputs_scanned"] == 2
        assert summary["units_by_kind_and_status"] == {
            "cloudformation-template": {"scanned": 2, "not_evaluated": 1},
            "terraform-root-module": {"not_evaluated": 1},
        }
        assert summary["not_evaluated_by_cause"] == {
            run.CAUSE_SKIPPED: 1,
            run.CAUSE_SCANNER: 1,
        }
        findings = summary["findings_by_rule_and_severity"]
        assert summary["totals"]["findings"] == sum(sum(row.values()) for row in findings.values())
        assert summary["totals"]["findings"] > 0
        assert all(isinstance(rule, str) and rule for rule in findings)
        assert all(severity in run.SEVERITIES for row in findings.values() for severity in row)
        # these inputs hold no AgentCore resource: every table is there and empty
        assert summary["access_findings_by_kind_class_and_certainty"] == {
            run.ATTACK_PATHS: {},
            run.ROLE_FINDINGS: {},
            run.ROLES_NOT_EVALUATED: {},
        }
        assert summary["scanner"].startswith("threatcode")

        for unit in units:
            stored = json.loads(cache.scan(unit).read_text(encoding="utf-8"))
            assert stored["unit"] == unit.id and stored["repository"] == unit.repository
        first = json.loads(cache.scan(units[0]).read_text(encoding="utf-8"))
        assert first["status"] == "scanned"
        assert first["inputs"][0]["input"] == "a/insecure.yml"
        assert first["inputs"][0]["report"]["threats"]
        assert json.loads(cache.summary.read_text(encoding="utf-8")) == summary
        text = cache.summary.with_suffix(".md").read_text(encoding="utf-8")
        for heading in (
            "## Units",
            "## Units that could not be evaluated, by cause",
            "## Findings by rule and severity",
            "## Attack paths by class and certainty",
            "## Role-level findings by class and certainty",
            "## Roles not evaluated, by class and certainty",
        ):
            assert heading in text

    def test_a_unit_that_was_not_synthesized_is_counted_with_its_reason(
        self, corpus: Any, cache: Any, scanner_can_start: None
    ) -> None:
        skipped = [unit for unit in corpus.units() if unit.kind == "terraform-root-module"]
        summary = run.run(corpus, cache, SCANNER, skipped)
        (entry,) = summary["not_evaluated_units"]
        assert entry["cause"] == run.CAUSE_SKIPPED
        assert entry["detail"].startswith("needs live account")

    def test_an_input_that_the_scanner_cannot_read_is_not_a_clean_scan(
        self, corpus: Any, cache: Any, scanner_can_start: None
    ) -> None:
        broken = [unit for unit in corpus.units() if unit.path == "c/broken.yaml"]
        summary = run.run(corpus, cache, SCANNER, broken)
        (entry,) = summary["not_evaluated_units"]
        assert entry["cause"] == run.CAUSE_SCANNER and entry["detail"]
        assert summary["totals"]["findings"] == 0

    def test_an_input_behind_a_link_is_not_handed_to_the_scanner(
        self, corpus: Any, cache: Any, tmp_path: Path, scanner_can_start: None
    ) -> None:
        worktree = cache.worktree(corpus.repositories[0])
        outside = tmp_path / "outside.yaml"
        outside.write_text(SMALL_TEMPLATE, encoding="utf-8")
        (worktree / "b" / "small.yaml").unlink()
        os.symlink(outside, worktree / "b" / "small.yaml")
        unit = [unit for unit in corpus.units() if unit.path == "b/small.yaml"]
        summary = run.run(corpus, cache, SCANNER, unit)
        assert summary["not_evaluated_by_cause"] == {run.CAUSE_MISSING: 1}

    def test_a_scanner_that_does_not_start_is_an_error(self, corpus: Any, cache: Any) -> None:
        with pytest.raises(common.CorpusError, match="cannot be started|does not run"):
            run.run(corpus, cache, ["/nonexistent/threatcode"], list(corpus.units()))

    def test_no_secret_of_the_caller_reaches_the_scanner(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        for name in ("ANTHROPIC_API_KEY", "AWS_SECRET_ACCESS_KEY", "GITHUB_TOKEN", "AWS_PROFILE"):
            monkeypatch.setenv(name, "value")
        monkeypatch.setenv("LANG", "C.UTF-8")
        environment = run.scanner_environment()
        assert "LANG" in environment
        assert not {"ANTHROPIC_API_KEY", "AWS_SECRET_ACCESS_KEY", "GITHUB_TOKEN", "AWS_PROFILE"} & (
            set(environment)
        )


def result(threats: list[dict[str, Any]], **report: Any) -> dict[str, Any]:
    return {
        "repository": "awslabs/example-samples",
        "commit": "0" * 40,
        "unit": "unit-1",
        "path": "infra",
        "kind": "cdk-app",
        "state": "synthesized",
        "status": "scanned",
        "inputs": [
            {
                "input": "synth/cdk.out/Stack.template.json",
                "status": "scanned",
                "exit_code": 1,
                "report": {"scanned_resources": 7, "threats": threats, **report},
            }
        ],
    }


class TestSummaryOfFutureReports:
    """The summary reads reports as data, so findings that today's scanner does not
    make yet are counted without a change to the script."""

    def test_path_findings_are_counted_by_class_and_certainty(self) -> None:
        threats = [
            {
                "rule_id": "AGENTCORE_PATH_MEMORY_READ",
                "source": "path",
                "severity": "high",
                "resource_type": "AWS::BedrockAgentCore::Runtime",
                "path": {"certainty": "definite", "hops": []},
            },
            {
                "rule_id": "AGENTCORE_PATH_MEMORY_READ",
                "source": "path",
                "severity": "medium",
                "resource_type": "AWS::BedrockAgentCore::Runtime",
                "path": {"certainty": "conditional", "hops": []},
            },
            {
                "rule_id": "AGENTCORE_UNSCOPED_RUNTIME_INVOKE",
                "source": "path",
                "severity": "high",
                "resource_type": "AWS::IAM::Role",
                "metadata": {"certainty": "definite"},
            },
            {
                "rule_id": "AGENTCORE_ROLE_NOT_EVALUABLE",
                "source": "path",
                "severity": "info",
                "resource_type": "AWS::IAM::Role",
            },
            {
                "rule_id": "AGENTCORE_GATEWAY_NO_AUTH",
                "source": "rule",
                "severity": "critical",
                "resource_type": "aws_bedrockagentcore_gateway",
            },
            {"rule_id": "", "source": "boundary", "severity": "low", "resource_type": "aws_vpc"},
        ]
        report = {
            "not_evaluable": [{"kind": "role", "reason": "policy_opaque", "address": "x"}],
            "agent_blast_radius": [{"entry": "a"}, {"entry": "b"}],
        }
        summary = run.summarize([result(threats, **report)], scanner="threatcode, version 9")
        # the three kinds of the access analysis, each counted and named on its own
        assert summary["access_findings_by_kind_class_and_certainty"] == {
            run.ATTACK_PATHS: {"AGENTCORE_PATH_MEMORY_READ": {"definite": 1, "conditional": 1}},
            run.ROLE_FINDINGS: {"AGENTCORE_UNSCOPED_RUNTIME_INVOKE": {"definite": 1}},
            run.ROLES_NOT_EVALUATED: {"AGENTCORE_ROLE_NOT_EVALUABLE": {run.NOT_STATED: 1}},
        }
        assert summary["findings_by_rule_and_severity"]["AGENTCORE_GATEWAY_NO_AUTH"] == {
            "critical": 1
        }
        assert summary["findings_by_rule_and_severity"]["(boundary)"] == {"low": 1}
        totals = summary["totals"]
        assert totals["findings"] == 6
        assert (
            totals[run.ATTACK_PATHS],
            totals[run.ROLE_FINDINGS],
            totals[run.ROLES_NOT_EVALUATED],
        ) == (2, 1, 1)
        assert "path_findings" not in totals
        assert totals["findings_on_agentcore_resources"] == 3
        assert totals["agents_with_blast_radius"] == 2
        assert summary["not_evaluable_by_kind_and_reason"] == {"role": {"policy_opaque": 1}}
        text = run.render_summary(summary)
        assert "| AGENTCORE_PATH_MEMORY_READ | 1 | 1 | 2 |" in text
        assert "| class | conditional | definite | all |" in text
        assert "| AGENTCORE_UNSCOPED_RUNTIME_INVOKE | 1 | 1 |" in text
        assert "| AGENTCORE_ROLE_NOT_EVALUABLE | 1 | 1 |" in text
        attack = text.index("## Attack paths by class and certainty")
        role = text.index("## Role-level findings by class and certainty")
        unevaluated = text.index("## Roles not evaluated, by class and certainty")
        assert attack < role < unevaluated
        assert text.index("| AGENTCORE_PATH_MEMORY_READ |", attack) < role
        assert role < text.index("| AGENTCORE_UNSCOPED_RUNTIME_INVOKE |", role) < unevaluated
        assert "| AGENTCORE_ROLE_NOT_EVALUABLE |" in text[unevaluated:]

    def test_the_kind_is_the_rule_family_that_corpus_label_reads(self) -> None:
        label = load_corpus_script("corpus_label")
        assert run.corpus_label is label
        for rule in (
            "AGENTCORE_PATH_RUNTIME_EXEC",
            "AGENTCORE_UNSCOPED_DATA_READ",
            "AGENTCORE_ROLE_NOT_EVALUABLE",
            "AGENTCORE_ROLE_TRUST_NO_SOURCE_CONDITION",
            "AGENTCORE_GATEWAY_NO_AUTH",
            "IAM_WILDCARD_ACTION",
            "",
        ):
            expected = run.ACCESS_KINDS.get(label.classify(rule))
            assert run.access_kind({"rule_id": rule}) == expected
        # a finding of another family is no finding of the access analysis
        assert run.access_kind({"rule_id": "AGENTCORE_ROLE_TRUST_NO_SOURCE_CONDITION"}) is None

    def test_a_partly_scanned_unit_is_its_own_status(self) -> None:
        partly = result([])
        partly["status"] = "partly_scanned"
        partly["inputs"].append({"input": "synth/x.json", "status": "error", "error": "boom"})
        summary = run.summarize([partly])
        assert summary["units_by_kind_and_status"] == {"cdk-app": {"partly_scanned": 1}}
        assert summary["totals"]["inputs_not_scanned"] == 1

    def test_the_script_names_no_rule(self) -> None:
        text = (REPO_ROOT / "corpus" / "agentcore" / "corpus_run.py").read_text(encoding="utf-8")
        assert "AGENTCORE_" not in text and "IAM_" not in text
