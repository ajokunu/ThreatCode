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
from dataclasses import replace
from pathlib import Path
from typing import Any
from xml.etree import ElementTree

import pytest
from click.testing import CliRunner

from tests.test_collector import snapshot_cases as cases
from threatcode.agentcore import tc_facts
from threatcode.agentcore import unread_settings as access_phase
from threatcode.agentcore.collector import convert as converter
from threatcode.agentcore.collector.allowlist import ALLOWLIST, LeafKind
from threatcode.agentcore.collector.convert import (
    ATTRIBUTES,
    NOT_READ,
    OUTSIDE_THE_SCHEMA,
    SETTINGS_WORDS,
    WITHHELD_BY_DESIGN,
    convert,
)
from threatcode.agentcore.collector.snapshot import Call, Ok, Snapshot, dump_snapshot
from threatcode.agentcore.normalize import TC_KEY
from threatcode.agentcore.unread_settings import paths_read
from threatcode.cli import cli
from threatcode.engine.hybrid import HybridEngine
from threatcode.engine.rules.loader import Rule, load_builtin_rules
from threatcode.ir.enrich import DERIVED, unknown_facts
from threatcode.ir.graph import InfraGraph
from threatcode.models.report import NotEvaluableClass, NotEvaluableReason, ThreatReport
from threatcode.parsers import detect_and_parse
from threatcode.parsers.agentcore_snapshot import AgentCoreSnapshotParser
from threatcode.values import Unknown as UnknownValue

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures"
REASON = NotEvaluableReason.SETTINGS_NOT_COLLECTED
SECRET_IN_ENV = "AGENTCORE_RUNTIME_SECRET_IN_ENV"


def _applies(rule: Rule, type_name: str) -> bool:
    """As 1.0.0's matcher compares a rule's resource types with a node's: exactly."""
    return rule.matches_type(type_name)


UNKNOWN_VALUE = UnknownValue()

# The settings that 1.0.0's enrichment reads into the facts its rules read, of the types the
# converter writes, where a snapshot does not hold them: written down here, independently of
# the probe ``unread_settings`` runs (``ir.enrich.unknown_facts``), so the two are held together
FACT_SETTINGS: dict[tuple[str, str], frozenset[str]] = {
    ("aws_s3_bucket", f"{DERIVED}.acl"): frozenset({"acl"}),
    ("aws_s3_bucket", f"{DERIVED}.logging_enabled"): frozenset({"logging"}),
    ("aws_s3_bucket", f"{DERIVED}.sse_algorithm"): frozenset(
        {"server_side_encryption_configuration"}
    ),
    ("aws_s3_bucket", f"{DERIVED}.versioning_enabled"): frozenset({"versioning"}),
    ("aws_secretsmanager_secret", f"{DERIVED}.rotation_enabled"): frozenset({"rotation_rules"}),
}
# The facts a snapshot never decides that rest on a resource of their own, which the collector
# does not read, and on no setting of the resource itself
FACTS_OF_THEIR_OWN: dict[str, frozenset[str]] = {
    "aws_s3_bucket": frozenset({f"{DERIVED}.public_access_block"}),
}


def _fact(path: str) -> str | None:
    parts = path.split(".")
    return f"{DERIVED}.{parts[1]}" if parts[0] == DERIVED and len(parts) > 1 else None


def rule_reads() -> dict[str, dict[str, set[str]]]:
    """By type the converter writes, each attribute a builtin rule reads, directly or through a
    fact of 1.0.0's enrichment that rests on it (``FACT_SETTINGS``), with its rules."""
    found: dict[str, dict[str, set[str]]] = {}
    rules = load_builtin_rules()
    for type_name in ATTRIBUTES:
        for rule in rules:
            if not _applies(rule, type_name):
                continue
            for path in paths_read(rule.condition):
                fact = _fact(path)
                if fact is not None:
                    attributes = set(FACT_SETTINGS.get((type_name, fact), ()))
                else:
                    attributes = {path.split(".", 1)[0]} - {TC_KEY}
                for attribute in attributes:
                    found.setdefault(type_name, {}).setdefault(attribute, set()).add(rule.id)
    return found


def _derived_fact_reads() -> dict[str, dict[str, set[str]]]:
    """By type the converter writes, each fact of ``FACTS_OF_THEIR_OWN`` a builtin rule
    reads, with its rules."""
    found: dict[str, dict[str, set[str]]] = {}
    for type_name in ATTRIBUTES:
        for rule in load_builtin_rules():
            if not _applies(rule, type_name):
                continue
            for path in paths_read(rule.condition):
                fact = _fact(path)
                if fact is not None and fact in FACTS_OF_THEIR_OWN.get(type_name, ()):
                    found.setdefault(type_name, {}).setdefault(fact, set()).add(rule.id)
    return found


def test_the_facts_no_snapshot_decides_are_written_down() -> None:
    """Every fact a builtin rule reads that 1.0.0's enrichment leaves unknown on a snapshot
    that states every setting the collector reads, and only those, is in ``FACT_SETTINGS`` or
    ``FACTS_OF_THEIR_OWN``; one of ``FACT_SETTINGS`` is unknown in a configuration where its
    setting alone is, and decided where that setting is null."""
    read: set[tuple[str, str]] = set()
    for type_name in ATTRIBUTES:
        for rule in load_builtin_rules():
            if _applies(rule, type_name):
                read |= {
                    (type_name, fact)
                    for fact in map(_fact, paths_read(rule.condition))
                    if fact is not None
                }
    undecided = set()
    for type_name in ATTRIBUTES:
        stated = {
            attribute: UNKNOWN_VALUE if attribute in NOT_READ[type_name] else None
            for attribute in ATTRIBUTES[type_name]
        }
        undecided |= {
            (type_name, fact) for fact in unknown_facts(type_name, stated, evidence="deployed")
        }
    own = {(type_name, fact) for type_name, facts in FACTS_OF_THEIR_OWN.items() for fact in facts}
    assert read & undecided == set(FACT_SETTINGS) | own
    for (type_name, fact), settings in FACT_SETTINGS.items():
        nothing = dict.fromkeys(ATTRIBUTES[type_name])
        assert fact not in unknown_facts(type_name, nothing, evidence="config")
        for setting in settings:
            one = {**nothing, setting: UNKNOWN_VALUE}
            assert fact in unknown_facts(type_name, one, evidence="config"), (fact, setting)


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


def _withheld_reads() -> dict[str, dict[str, set[str]]]:
    """By type, each attribute of ``WITHHELD_BY_DESIGN`` a builtin rule reads, directly or
    through a derived fact whose Terraform reading on the type reads it, with its rules."""
    facts: dict[tuple[str, str], set[str]] = {}
    for item, _, reading in tc_facts.terraform_readings():
        facts.setdefault((reading.type_name, item.key), set()).add(reading.path.split(".")[0])
    found: dict[str, dict[str, set[str]]] = {}
    for type_name, withheld in WITHHELD_BY_DESIGN.items():
        for rule in load_builtin_rules():
            if not _applies(rule, type_name):
                continue
            for path in paths_read(rule.condition):
                attributes = facts.get((type_name, path), {path.split(".", 1)[0]})
                for attribute in attributes & withheld:
                    found.setdefault(type_name, {}).setdefault(attribute, set()).add(rule.id)
    return found


def test_the_kinds_are_derived_and_each_has_words() -> None:
    derived = _derived_kinds()
    withheld = _withheld_reads()
    settings = access_phase.settings_not_collected()
    facts = _derived_fact_reads()
    assert set(derived) | set(withheld) | set(facts) == set(SETTINGS_WORDS) == set(settings)
    for type_name, unread in settings.items():
        assert unread.kind == SETTINGS_WORDS[type_name]
        assert set(unread.attributes) == derived.get(type_name, set())
        assert set(unread.facts) == set(facts.get(type_name, {}))
        assert set(unread.withheld) == set(withheld.get(type_name, {}))
        reads = rule_reads().get(type_name, {})
        assert set(unread.rules) == (
            {rule for attribute in derived.get(type_name, ()) for rule in reads[attribute]}
            | {rule for rules in facts.get(type_name, {}).values() for rule in rules}
            | {rule for rules in withheld.get(type_name, {}).values() for rule in rules}
        )
        assert set(unread.on_withheld) == {
            rule for rules in withheld.get(type_name, {}).values() for rule in rules
        }


def test_the_kinds_of_today() -> None:
    assert dict(SETTINGS_WORDS) == {
        "aws_s3_bucket": "S3 buckets",
        "aws_dynamodb_table": "DynamoDB tables",
        "aws_lambda_function": "Lambda functions",
        "aws_secretsmanager_secret": "Secrets Manager secrets",
        "aws_bedrockagentcore_agent_runtime": "AgentCore runtimes",
        "aws_bedrockagentcore_harness": "AgentCore harnesses",
        # 1.0.0 has rules on ECR repositories, two of which read settings the collector does
        # not read
        "aws_ecr_repository": "ECR repositories",
    }
    assert {name for name, unread in access_phase.settings_not_collected().items()} == set(
        SETTINGS_WORDS
    )


# -- What the collector withholds by design ---------------------------------------------------

_PROBE = "THREATCODE_PROBE_VARIABLE"


def _environment_leaves() -> list[tuple[str, str, str]]:
    """Every environment map the keep-lists keep: service, operation and path."""
    return sorted(
        (spec.service, spec.operation, keep.path)
        for spec in ALLOWLIST.values()
        for keep in spec.keep
        if keep.kind is LeafKind.ENVIRONMENT
    )


def _with_a_withheld_probe(snapshot: Snapshot, operation: str, path: str) -> Snapshot | None:
    """The snapshot with one more withheld variable in the environment map at ``path`` of
    every answered ``operation``; None when it answers none."""
    calls: list[Call] = []
    probed = False
    for call in snapshot.calls:
        result = call.result
        if call.operation == operation and isinstance(result, Ok):
            pages = tuple(
                page.model_copy(update={"withheld": (*page.withheld, f"{path}.{_PROBE}")})
                for page in result.pages
            )
            call = call.model_copy(update={"result": result.model_copy(update={"pages": pages})})
            probed = True
        calls.append(call)
    return snapshot.model_copy(update={"calls": tuple(calls)}) if probed else None


def _probed_attributes(plan: dict[str, Any]) -> set[tuple[str, str]]:
    """The type and the attribute at which a plan marks the probe variable unknown."""
    found: set[tuple[str, str]] = set()
    for change in plan["resource_changes"]:
        for attribute, marks in change["change"]["after_unknown"].items():
            if _PROBE in json.dumps(marks):
                found.add((change["type"], attribute))
    return found


def test_what_is_withheld_by_design_is_derived_from_the_keep_lists() -> None:
    """Each environment map of the keep-lists is written by the converter at an attribute of
    ``WITHHELD_BY_DESIGN``, and each attribute there is one of them: a variable withheld in
    the answer is unknown at that attribute of the plan, and nowhere else."""
    leaves = _environment_leaves()
    assert len(leaves) == 3
    reached: set[tuple[str, str]] = set()
    for _, operation, path in leaves:
        found: set[tuple[str, str]] = set()
        for case in sorted(cases.CASES):
            probed = _with_a_withheld_probe(cases.build(case), operation, path)
            if probed is not None:
                found |= _probed_attributes(convert(probed).plan)  # type: ignore[arg-type]
        assert len(found) == 1, (operation, found)
        reached |= found
    assert reached == {
        (type_name, attribute)
        for type_name, attributes in WITHHELD_BY_DESIGN.items()
        for attribute in attributes
    }


def test_a_rule_on_withheld_values_fires_on_a_value_the_snapshot_holds() -> None:
    """Why ``AGENTCORE_RUNTIME_SECRET_IN_ENV`` is said to be evaluated on the collected
    values only, and never not evaluated: a variable that holds the name of a secret the run
    collected is kept, and a name can have the shape of a credential (review V4a said the
    rule can never fire on a snapshot; it can)."""
    token = "ghp_" + "Ab3dE6gH9jK2mN5pQ8sT1vW4yZ7bC0dF3hJ6"
    recorder = cases.Recorder()
    agent = replace(cases.LEDGER, environment={"GITHUB_TOKEN": token})
    cases.record_iam(recorder, [cases.Role("ledger-agent-runtime")])
    cases.record_runtimes(recorder, [agent])
    cases.record_secrets(recorder, [(token, "Q2v8Lm")])
    snapshot = cases.complete(recorder).snapshot()
    (got,) = [call for call in snapshot.calls if call.operation == "GetAgentRuntime"]
    assert isinstance(got.result, Ok)
    assert got.result.pages[0].data["environmentVariables"] == {"GITHUB_TOKEN": token}
    report = HybridEngine().analyze(
        InfraGraph.from_parsed(AgentCoreSnapshotParser().parse(dump_snapshot(snapshot))),
        input_file="s",
    )
    fired = [threat for threat in report.threats if threat.rule_id == SECRET_IN_ENV]
    assert [threat.resource_address for threat in fired] == [
        "aws_bedrockagentcore_agent_runtime.ledger_agent"
    ]
    (entry,) = [entry for entry in report.not_evaluable if entry.address == "AgentCore runtimes"]
    assert entry.detail.endswith(f"evaluated on the collected values only: {SECRET_IN_ENV}")
    assert "not evaluated" not in entry.detail


@pytest.mark.parametrize("case", ["deployed_stack", "harness_engine_browser"])
def test_a_withheld_value_leaves_the_rule_silent_and_names_it(case: str) -> None:
    """The agents of these cases hold a variable whose value was withheld: the fact is
    unknown, the rule does not fire, and the entry of the kind names it."""
    report = _report(cases.path_of(case))
    assert not [threat for threat in report.threats if threat.rule_id == SECRET_IN_ENV]
    named = [
        entry
        for entry in report.not_evaluable
        if entry.address in {"AgentCore runtimes", "AgentCore harnesses"}
    ]
    assert named
    for entry in named:
        assert entry.kind.value == "resource_kind"
        assert entry.reason is REASON
        assert SECRET_IN_ENV in entry.detail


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
        assert entry.detail.startswith(
            (
                f"the settings of {entry.address} (",
                f"the values of the environment variables of {entry.address} (",
            )
        )
        assert "the rules on them were not evaluated: " in entry.detail or (
            "the rules on them were evaluated on the collected values only: " in entry.detail
        )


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
        assert entry["kind"] == "resource_kind"
        assert entry["reason_class"] == "outside_the_input"
    # Markdown names it through the coverage of the scan, as every format does (port step 11)
    text = (
        CliRunner()
        .invoke(
            cli,
            [
                "scan",
                "--no-llm",
                "-q",
                "-f",
                "markdown",
                str(cases.path_of("resource_policy_deny")),
            ],
        )
        .stdout
    )
    assert (
        "`: resource_kind DynamoDB tables was not evaluated (settings_not_collected): "
        "the settings of " in text
    )


_FORMATS = ("json", "sarif", "markdown", "bitbucket", "navigator", "mermaid", "diagram", "text")


@pytest.mark.parametrize("case", ["buckets_not_read", "lambda_target_modify"])
def test_no_format_calls_a_kind_a_resource(case: str) -> None:
    """Every format names a kind entry with the words of its JSON ``kind``, ``resource_kind``,
    and none calls it a resource (COLLECTOR-FIX-11, L-4)."""
    kinds = {SETTINGS_WORDS[name] for name in _held(case) & set(SETTINGS_WORDS)}
    assert kinds
    said: dict[str, str] = {}
    for fmt in _FORMATS:
        result = CliRunner().invoke(
            cli, ["scan", "--no-llm", "-f", fmt, str(cases.path_of(case))], catch_exceptions=False
        )
        said[fmt] = result.stdout
        for words in kinds:
            assert words in result.stdout, (fmt, words)
            for wrong in (
                f"{words} (resource)",
                f"{words} (resource,",
                f"`{words}` | resource |",
                f"resource {words}",
            ):
                assert wrong not in result.stdout, (fmt, wrong)
    entries = [
        entry for entry in json.loads(said["json"])["not_evaluable"] if entry["address"] in kinds
    ]
    assert {entry["kind"] for entry in entries} == {"resource_kind"}
    # SARIF, Markdown and text name each kind through the coverage of the scan, with the JSON
    # kind; the other formats with its words (port step 11)
    run = json.loads(said["sarif"])["runs"][0]
    notifications = [
        notification
        for notification in run["invocations"][0]["toolExecutionNotifications"]
        if notification["descriptor"]["id"] == "agentcore.settings_not_collected"
    ]
    assert len(notifications) == len(kinds)
    for words in kinds:
        assert any(
            n["message"]["text"].startswith(f"resource_kind {words} was not evaluated")
            for n in notifications
        ), words
        # The text format wraps its lines at the width of the terminal
        assert f"resource_kind {words} was not evaluated" in " ".join(said["text"].split()), words
        assert f"resource_kind {words} was not evaluated" in said["markdown"], words
    for fmt in ("bitbucket", "navigator", "mermaid"):
        for words in kinds:
            assert f"{words} (resource kind" in said[fmt], (fmt, words)
    root = ElementTree.fromstring(said["diagram"])
    rows = [
        [text.text for text in row.iter("{http://www.w3.org/2000/svg}text")]
        for row in root.iter("{http://www.w3.org/2000/svg}g")
        if row.get("class") == "not-evaluated-row"
    ]
    for words in kinds:
        assert [words, "resource kind"] in [row[:2] for row in rows], words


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
        formats: dict[str, set[str]] = {}
        for node_id, node in graph.nodes.items():
            fmt = graph.node_formats.get(node_id, "")
            formats.setdefault(fmt, set()).add(node.resource_type)
        for fmt, types in formats.items():
            assert not access_phase.settings_gaps(fmt, types), path
        scanned += 1
    assert scanned > 50
