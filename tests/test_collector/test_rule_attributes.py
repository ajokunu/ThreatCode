"""What a builtin rule reads on a kind the converter writes, and what a scan then says.

Every attribute a builtin rule reads on a kind the converter writes is either collected
or marked as not collected, whether or not a schema lists it (``convert.ATTRIBUTES``,
``convert.OUTSIDE_THE_SCHEMA``): the attributes are derived here from the rules
themselves. A rule decides nothing on an attribute the collector never reads
(``convert.NOT_READ``), and a scan of a snapshot says so once per kind it holds, with the
kind in words (``NotEvaluableReason.SETTINGS_NOT_COLLECTED``), in the class of what lies
outside the input, so that a complete collection still scans as complete.

The derived facts of the normalizer (``_tc``) are not attributes the converter writes:
the drift tests of ``test_convert`` hold what ``tc_facts`` reads to the converter.
"""

from __future__ import annotations

import json
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
from click.testing import CliRunner

from tests.test_collector import snapshot_cases as cases
from threatcode.agentcore import access_phase
from threatcode.agentcore.access_phase import paths_read
from threatcode.agentcore.collector import convert as converter
from threatcode.agentcore.collector.convert import (
    ATTRIBUTES,
    NOT_READ,
    OUTSIDE_THE_SCHEMA,
    SETTINGS_WORDS,
    convert,
)
from threatcode.agentcore.normalize import TC_KEY
from threatcode.cli import cli
from threatcode.engine.hybrid import HybridEngine
from threatcode.engine.rules.loader import Rule, load_builtin_rules
from threatcode.formatters.markdown import format_markdown
from threatcode.ir.graph import InfraGraph
from threatcode.models.report import NotEvaluableClass, NotEvaluableReason, ThreatReport
from threatcode.parsers import detect_and_parse

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures"
REASON = NotEvaluableReason.SETTINGS_NOT_COLLECTED


def _applies(rule: Rule, type_name: str) -> bool:
    """As ``matches_rule`` compares a rule's resource type with a node's: by prefix."""
    return type_name.startswith(rule.resource_type)


def rule_reads() -> dict[str, dict[str, set[str]]]:
    """By type the converter writes, each attribute a builtin rule reads, with its rules."""
    found: dict[str, dict[str, set[str]]] = {}
    rules = load_builtin_rules()
    for type_name in ATTRIBUTES:
        for rule in rules:
            if not _applies(rule, type_name):
                continue
            for path in paths_read(rule.condition):
                attribute = path.split(".", 1)[0]
                if attribute != TC_KEY:
                    found.setdefault(type_name, {}).setdefault(attribute, set()).add(rule.id)
    return found


def _plans() -> Iterator[tuple[str, dict[str, Any]]]:
    for case in sorted(cases.CASES):
        yield case, convert(cases.build(case)).plan


# -- Every attribute a rule reads is written --------------------------------------------------


def test_every_attribute_a_builtin_rule_reads_is_collected_or_marked() -> None:
    missing = {
        (type_name, attribute)
        for type_name, attributes in rule_reads().items()
        for attribute in attributes
        if attribute not in ATTRIBUTES[type_name]
    }
    assert not missing, sorted(missing)


def test_an_attribute_outside_the_schema_is_one_a_rule_reads() -> None:
    """``OUTSIDE_THE_SCHEMA`` holds no attribute that no rule asks for."""
    reads = rule_reads()
    for type_name, attributes in OUTSIDE_THE_SCHEMA.items():
        assert attributes <= set(reads.get(type_name, {})), type_name


def test_the_rotation_of_a_secret_is_marked_though_the_schema_lacks_it() -> None:
    """The case that made the rule: SM_NO_ROTATION reads ``rotation_rules``."""
    assert "SM_NO_ROTATION" in rule_reads()["aws_secretsmanager_secret"]["rotation_rules"]
    plan = dict(_plans())["deployed_stack"]
    for change in plan["resource_changes"]:
        if change["type"] == "aws_secretsmanager_secret":
            assert "rotation_rules" not in change["change"]["after"]
            assert change["change"]["after_unknown"]["rotation_rules"] is True


# -- What the converter never reads -----------------------------------------------------------


def test_every_type_says_what_it_never_reads() -> None:
    assert set(NOT_READ) == set(ATTRIBUTES)
    for type_name, attributes in NOT_READ.items():
        assert attributes <= ATTRIBUTES[type_name], type_name


@pytest.mark.parametrize("case", sorted(cases.CASES))
def test_what_the_converter_never_reads_is_unknown_in_every_plan(case: str) -> None:
    for change in convert(cases.build(case)).plan["resource_changes"]:  # type: ignore[attr-defined]
        after, marks = change["change"]["after"], change["change"]["after_unknown"]
        for attribute in NOT_READ[change["type"]]:
            assert attribute not in after, (change["address"], attribute)
            assert marks[attribute] is True, (change["address"], attribute)


def test_a_rule_read_attribute_the_converter_reads_is_known_in_some_plan() -> None:
    """The other direction: an attribute a rule reads that ``NOT_READ`` leaves out is one the
    converter fills with a value AWS answered, in at least one case."""
    known: dict[str, set[str]] = {}
    for _, plan in _plans():
        for change in plan["resource_changes"]:
            after, marks = change["change"]["after"], change["change"]["after_unknown"]
            known.setdefault(change["type"], set()).update(
                name for name in after if marks.get(name) is not True
            )
    for type_name, attributes in rule_reads().items():
        for attribute in set(attributes) - NOT_READ[type_name]:
            assert attribute in known.get(type_name, set()), (type_name, attribute)


def test_a_plan_that_fills_what_the_collector_never_reads_is_refused(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    read = dict(NOT_READ)
    read["aws_secretsmanager_secret"] = NOT_READ["aws_secretsmanager_secret"] | {"name"}
    monkeypatch.setattr(converter, "NOT_READ", read)
    with pytest.raises(AssertionError, match="never reads"):
        convert(cases.build("deployed_stack"))


# -- The kinds a scan names -------------------------------------------------------------------


def _derived_kinds() -> dict[str, set[str]]:
    """The types whose settings a rule reads and the converter never fills, from the rules."""
    return {
        type_name: set(attributes) & NOT_READ[type_name]
        for type_name, attributes in rule_reads().items()
        if set(attributes) & NOT_READ[type_name]
    }


def test_the_kinds_are_derived_and_each_has_words() -> None:
    derived = _derived_kinds()
    assert set(derived) == set(SETTINGS_WORDS) == set(access_phase.settings_not_collected())
    for type_name, unread in access_phase.settings_not_collected().items():
        assert unread.kind == SETTINGS_WORDS[type_name]
        assert set(unread.attributes) == derived[type_name]
        reads = rule_reads()[type_name]
        assert set(unread.rules) == {
            rule for attribute in derived[type_name] for rule in reads[attribute]
        }


def test_the_kinds_of_today() -> None:
    assert dict(SETTINGS_WORDS) == {
        "aws_s3_bucket": "S3 buckets",
        "aws_dynamodb_table": "DynamoDB tables",
        "aws_lambda_function": "Lambda functions",
        "aws_secretsmanager_secret": "Secrets Manager secrets",
    }


def test_a_kind_added_to_the_converter_without_words_is_refused(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A type whose settings a builtin rule reads, written without them and without words."""
    rule = next(rule for rule in load_builtin_rules() if rule.resource_type == "aws_sqs_queue")
    attribute = sorted(paths_read(rule.condition))[0].split(".", 1)[0]
    monkeypatch.setattr(
        converter, "NOT_READ", {**NOT_READ, "aws_sqs_queue": frozenset({attribute})}
    )
    access_phase.settings_not_collected.cache_clear()
    try:
        with pytest.raises(AssertionError, match="no words"):
            access_phase.settings_not_collected()
    finally:
        access_phase.settings_not_collected.cache_clear()


# -- What a scan says --------------------------------------------------------------------------


def _report(path: Path) -> ThreatReport:
    return HybridEngine().analyze(InfraGraph.from_parsed(detect_and_parse(path)), input_file="s")


def _held(case: str) -> set[str]:
    return {
        change["type"]
        for change in convert(cases.build(case)).plan["resource_changes"]  # type: ignore[attr-defined]
    }


@pytest.mark.parametrize("case", sorted(cases.CASES))
def test_a_snapshot_scan_names_each_kind_it_holds_once(case: str) -> None:
    report = _report(cases.path_of(case))
    entries = [entry for entry in report.not_evaluable if entry.reason is REASON]
    expected = {SETTINGS_WORDS[name] for name in _held(case) & set(SETTINGS_WORDS)}
    assert sorted(entry.address for entry in entries) == sorted(expected)
    for entry in entries:
        assert entry.reason.reason_class is NotEvaluableClass.OUTSIDE_THE_INPUT
        assert not entry.leaves_scan_incomplete
        assert entry.detail.startswith(f"the settings of {entry.address} (")
        assert "are not in a snapshot" in entry.detail
        assert "the rules on them were not evaluated: " in entry.detail


@pytest.mark.parametrize("case", ["deployed_stack", "shared_wildcard_role", "resource_policy_deny"])
def test_a_complete_collection_still_scans_as_complete(case: str) -> None:
    report = _report(cases.path_of(case))
    assert any(entry.reason is REASON for entry in report.not_evaluable), case
    assert not report.incomplete
    result = CliRunner().invoke(cli, ["scan", "--no-llm", "-f", "json", str(cases.path_of(case))])
    assert result.exit_code == 1, result.output


def test_the_entry_in_json_and_in_markdown() -> None:
    report = _report(cases.path_of("resource_policy_deny"))
    listed = json.loads(json.dumps(report.to_dict()))["not_evaluable"]
    tables = [entry for entry in listed if entry["reason"] == REASON.value]
    assert {entry["address"] for entry in tables} >= {"S3 buckets", "DynamoDB tables"}
    for entry in tables:
        assert entry["kind"] == "resource"
        assert entry["reason_class"] == "outside_the_input"
    text = format_markdown(report)
    assert "| `DynamoDB tables` | resource | settings not collected | the settings of " in text


def _plan_and_template_inputs() -> Iterator[Path]:
    for path in sorted(FIXTURES.rglob("*")):
        if not path.is_file() or "golden" in path.parts or "agentcore_snapshot" in path.parts:
            continue
        if path.suffix in (".json", ".yml", ".yaml", ".template", ".tf"):
            yield path


def test_no_plan_or_template_names_a_kind() -> None:
    """The entry is written for a scan of a snapshot only."""
    scanned = 0
    for path in _plan_and_template_inputs():
        try:
            graph = InfraGraph.from_parsed(detect_and_parse(path))
        except Exception:  # noqa: BLE001 - not an input this test is about
            continue
        assert not access_phase._settings_not_collected(graph), path
        scanned += 1
    assert scanned > 50
