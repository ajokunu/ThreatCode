"""Tests for ``scripts/iam_oracle_corpus.py`` and for ``record_iam_oracle.py generate``.

The corpus is what the IAM evaluator is compared with AWS on, so these tests
pin what it covers, that it is generated the same way everywhere, and that the
module behind it only builds values.
"""

from __future__ import annotations

import ast
import json
import os
import re
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from tests.test_scripts.conftest import FakeAws, needs_a_launcher
from tests.test_scripts.loading import SCRIPTS_DIR, load_script

corpus = load_script("iam_oracle_corpus")
oracle = load_script("record_iam_oracle")

SCRIPT = SCRIPTS_DIR / "record_iam_oracle.py"
MODULE = SCRIPTS_DIR / "iam_oracle_corpus.py"
COMMITTED_CASES = Path(__file__).resolve().parents[1] / "fixtures" / "iam_oracle" / "cases.json"
SPECS = corpus.build_corpus()
CASES = oracle.cases_from_items(SPECS, hashed=False)
BY_ID = {case.id: case for case in CASES}


class TestGenerate:
    def test_the_committed_cases_are_what_generate_writes(self) -> None:
        assert COMMITTED_CASES.read_text(encoding="utf-8") == oracle.render_cases(CASES)

    def test_generate_is_byte_identical_whatever_the_hash_seed(self, tmp_path: Path) -> None:
        written = []
        for seed in ("0", "4242"):
            target = tmp_path / seed / "cases.json"
            subprocess.run(
                [sys.executable, str(SCRIPT), "generate", "--cases", str(target)],
                check=True,
                capture_output=True,
                env={**os.environ, "PYTHONHASHSEED": seed},
            )
            written.append(target.read_bytes())
        assert written[0] == written[1] == COMMITTED_CASES.read_bytes()

    def test_building_the_corpus_twice_gives_the_same_plain_data(self) -> None:
        again = corpus.build_corpus()
        assert again == SPECS and again is not SPECS
        assert json.loads(json.dumps(SPECS)) == SPECS

    @needs_a_launcher
    def test_generate_starts_no_process_and_writes_one_file(
        self, aws: FakeAws, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        target = tmp_path / "out" / "cases.json"
        assert oracle.main(["generate", "--cases", str(target)]) == 0
        assert aws.calls() == []
        assert [path.name for path in target.parent.iterdir()] == ["cases.json"]
        assert target.read_bytes() == COMMITTED_CASES.read_bytes()
        shown = capsys.readouterr().out
        assert f"wrote {len(CASES)} cases" in shown
        assert re.search(r"^  generated +\d+$", shown, re.MULTILINE)

    def test_the_generator_draws_the_same_numbers_everywhere(self) -> None:
        # The stream is pinned, so a change to the generator cannot pass unnoticed
        first, second, other = corpus._Rng(7), corpus._Rng(7), corpus._Rng(8)
        drawn = [first.below(1000) for _ in range(50)]
        assert drawn == [second.below(1000) for _ in range(50)]
        assert drawn != [other.below(1000) for _ in range(50)]
        assert drawn[:5] == [487, 804, 346, 203, 674]

    @pytest.mark.parametrize(
        ("change", "refused"),
        [
            ({"actions": ["s3:GetObject", "iam:PassRole"]}, "one service"),
            ({"identity": ['{"Resource":"arn:aws:s3:::b-999999999999"}']}, "digits in a row"),
            ({"caller_arn": "arn:aws:sts::123456789012:assumed-role/x/y"}, "user or role"),
            ({"id": SPECS[1]["id"]}, "used twice"),
        ],
    )
    def test_generate_refuses_a_corpus_that_breaks_a_rule(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str],
        change: dict[str, Any],
        refused: str,
    ) -> None:
        broken = [{**SPECS[0], **change}, *SPECS[1:3]]
        monkeypatch.setattr(corpus, "build_corpus", lambda: broken)
        target = tmp_path / "cases.json"
        assert oracle.main(["generate", "--cases", str(target)]) == 1
        assert refused in capsys.readouterr().err
        assert not target.exists()

    def test_a_spec_in_another_shape_is_refused(self) -> None:
        extra = {**SPECS[0], "hash": "x"}
        lacking = {key: value for key, value in SPECS[0].items() if key != "note"}
        for items in ([extra], [lacking], ["not a case"]):
            with pytest.raises(oracle.FileFormatError):
                oracle.cases_from_items(items, hashed=False)

    def test_an_unknown_feature_is_refused_where_the_case_is_added(self) -> None:
        collector = corpus._Corpus()
        with pytest.raises(ValueError, match="not in FEATURES: unheard-of"):
            collector.add("x", ("allow", "unheard-of"), ["{}"], ["s3:GetObject"], ["*"])
        assert collector.cases == []


class TestModule:
    """The corpus module only builds values, checked on its syntax tree."""

    tree = ast.parse(MODULE.read_text(encoding="utf-8"))

    def test_it_imports_nothing_that_reads_writes_runs_or_draws(self) -> None:
        imported: set[str | None] = set()
        for node in ast.walk(self.tree):
            if isinstance(node, ast.Import):
                imported |= {alias.name for alias in node.names}
            elif isinstance(node, ast.ImportFrom):
                imported.add(node.module)
        assert imported == {"__future__", "json", "collections.abc", "dataclasses", "typing"}

    def test_it_calls_nothing_that_reaches_outside(self) -> None:
        names = {node.id for node in ast.walk(self.tree) if isinstance(node, ast.Name)}
        assert not names & {"__import__", "eval", "exec", "compile", "open", "print", "input"}
        json_uses = {
            node.attr
            for node in ast.walk(self.tree)
            if isinstance(node, ast.Attribute)
            and isinstance(node.value, ast.Name)
            and node.value.id == "json"
        }
        assert json_uses == {"dumps"}

    def test_it_does_not_know_the_recorder(self) -> None:
        assert "record_iam_oracle" not in {
            node.id for node in ast.walk(self.tree) if isinstance(node, ast.Name)
        }


class TestCorpus:
    def test_the_size_is_within_the_budget_for_simulator_calls(self) -> None:
        assert 400 <= len(CASES) <= 1200
        # One run of record starts at most MAX_AWS_CALLS processes. With the cases for
        # the permissions boundary the corpus is larger than that, so a recording from
        # nothing takes two runs, the second continuing where the first stopped: both
        # have room for the preflight and for retries under the hard cap
        assert len(CASES) + 2 * 100 <= 2 * oracle.MAX_AWS_CALLS
        # What is not recorded yet is asked in one run, with the same room
        recorded = COMMITTED_CASES.with_name("recorded.json")
        answered = {outcome.case_id for outcome in oracle.load_recorded(recorded)[0]}
        pending = [case for case in CASES if case.id not in answered]
        assert len(pending) + 100 <= oracle.MAX_AWS_CALLS

    def test_every_case_is_valid_and_ids_are_unique(self) -> None:
        assert len(BY_ID) == len(CASES) == len(SPECS)
        for case in CASES:
            assert oracle.case_problems(case) == [], case.id
            assert set(case.features) <= set(corpus.FEATURES), case.id

    def test_a_case_is_one_page_of_answers_in_either_response_shape(self) -> None:
        assert max(len(case.actions) for case in CASES) <= oracle.MAX_ACTIONS_PER_CASE
        assert max(len(case.probes()) for case in CASES) <= 100

    def test_only_documentation_account_ids_appear(self) -> None:
        text = COMMITTED_CASES.read_text(encoding="utf-8")
        assert set(re.findall(r"[0-9]{12,}", text)) == set(oracle.DOCUMENTATION_ACCOUNT_IDS)
        assert oracle.identifying_marks(text) == []
        assert {corpus.ACCOUNT, corpus.OTHER_ACCOUNT, corpus.THIRD_ACCOUNT} == set(
            oracle.DOCUMENTATION_ACCOUNT_IDS
        )

    def test_every_service_of_the_brief_is_asked_about(self) -> None:
        services = {"s3", "dynamodb", "lambda", "sqs", "secretsmanager", "ecr", "iam", "sts", "kms"}
        services.add("bedrock-agentcore")
        asked = {action.split(":")[0] for case in CASES for action in case.actions}
        assert asked >= services
        generated = {
            action.split(":")[0]
            for case in CASES
            if "generated" in case.features
            for action in case.actions
        }
        assert generated >= services

    @pytest.mark.parametrize(
        ("feature", "at_least"),
        [
            ("allow", 40),
            ("deny", 100),
            ("structure", 15),
            ("action-wildcard", 30),
            ("action-case", 8),
            ("not-action", 20),
            ("arn-wildcard", 120),
            ("short-arn", 25),
            ("not-resource", 20),
            ("boundary", 30),
            ("resource-policy", 80),
            ("not-principal", 15),
            ("user-caller", 50),
            ("condition", 150),
            ("context", 100),
            ("policy-variable", 30),
            ("version-2008", 15),
            ("spelling", 20),
            ("malformed", 25),
            ("agentcore", 15),
            ("caveat", 20),
            ("generated", 100),
        ],
    )
    def test_each_feature_has_cases(self, feature: str, at_least: int) -> None:
        assert feature in corpus.FEATURES
        assert sum(1 for case in CASES if feature in case.features) >= at_least

    def test_every_condition_is_asked_with_and_without_satisfying_context(self) -> None:
        operators = set()
        for condition in corpus._CONDITIONS:
            without = BY_ID[f"condition-{condition.slug}-allow-none"]
            assert not without.context
            other = "met" if condition.met else "unmet"
            supplied = BY_ID[f"condition-{condition.slug}-allow-{other}"]
            assert supplied.context and supplied.identity == without.identity
            assert not BY_ID[f"condition-{condition.slug}-deny-none"].context
            operators |= {operator.lower() for operator in condition.block}
        assert len(corpus._CONDITIONS) >= 35
        assert any(name.startswith("forallvalues:") for name in operators)
        assert any(name.startswith("foranyvalue:") for name in operators)
        assert sum(1 for name in operators if name.endswith("ifexists")) >= 8
        assert "null" in operators
        slugs = {condition.slug for condition in corpus._CONDITIONS}
        assert corpus._DENIED_WITH_CONTEXT <= slugs
        for slug in corpus._DENIED_WITH_CONTEXT:
            assert BY_ID[f"condition-{slug}-deny-met"].context

    def test_resource_policies_name_every_kind_of_principal_for_a_user_and_a_role(self) -> None:
        role, user = corpus.ROLE_CALLER, corpus.USER_CALLER
        assert ":role/" in role and ":user/" in user
        for caller in (role, user):
            asked = [
                case.resource_policy
                for case in CASES
                if case.resource_policy is not None and case.caller_arn == caller
            ]
            text = "\n".join(asked)
            for needle in (
                '"Principal":"*"',
                '"Principal":{"AWS":"*"}',
                '"Principal":{"AWS":"123456789012"}',
                '"Principal":{"AWS":"arn:aws:iam::123456789012:root"}',
                f'"Principal":{{"AWS":"{caller}"}}',
                ":role/oracle-bystander",
                ":user/oracle-bystander",
                '"Service":"lambda.amazonaws.com"',
                f'"NotPrincipal":{{"AWS":"{caller}"}}',
                '"Effect":"Deny","NotPrincipal"',
                '"Effect":"Allow","NotPrincipal"',
            ):
                assert needle in text, (caller, needle)
        callers = {case.caller_arn for case in CASES if case.resource_policy is not None}
        assert callers == {role, user}
        for case in CASES:
            if case.resource_policy is not None:
                assert case.resource_owner is not None, case.id
            assert ("user-caller" in case.features) == (case.caller_arn == user), case.id

    def test_a_user_caller_never_shares_a_case_with_the_role_of_its_name(self) -> None:
        # test_oracle.py gives the evaluator a role of the same name in the user's place
        twin = corpus.USER_CALLER.replace(":user/", ":role/")
        assert twin == corpus.ROLE_CALLER
        for case in CASES:
            if case.caller_arn == corpus.USER_CALLER:
                assert twin not in case.payload(), case.id

    def test_policy_variables_are_asked_under_both_versions(self) -> None:
        newer, older = BY_ID["variable-username-2012-met"], BY_ID["variable-username-2008-met"]
        assert "${aws:username}" in newer.identity[0]
        assert newer.identity[0].replace("2012-10-17", "2008-10-17") == older.identity[0]
        assert newer.resources == older.resources and newer.context == older.context
        assert not BY_ID["variable-username-2012-none"].context
        unversioned = BY_ID["variable-username-none-met"].identity[0]
        assert "${aws:username}" in unversioned and "Version" not in unversioned

    def test_statements_without_a_version_and_without_a_document_are_asked(self) -> None:
        assert json.loads(BY_ID["structure-no-version"].identity[0]).keys() == {"Statement"}
        bare = json.loads(BY_ID["malformed-bare-statement"].identity[0])
        assert bare.keys() == {"Effect", "Action", "Resource"}
        assert isinstance(json.loads(BY_ID["malformed-bare-statement-list"].identity[0]), list)

    def test_element_names_are_asked_in_another_letter_case(self) -> None:
        lowered = BY_ID["spelling-all-lower-case"].identity[0]
        assert json.loads(lowered).keys() == {"version", "statement"}
        for slug, needle in (
            ("effect", '"effect":"Allow"'),
            ("effect-upper", '"EFFECT":"Allow"'),
            ("allow-lower", '"Effect":"allow"'),
            ("not-action", '"notaction"'),
            ("operator-lower-met", '"stringequals"'),
            ("principal", '"principal":"*"'),
        ):
            case = BY_ID[f"spelling-{slug}"]
            assert needle in "".join((*case.identity, case.resource_policy or "")), slug

    def test_the_four_agentcore_statements_are_there(self) -> None:
        shared = BY_ID["agentcore-shared-role-on-runtime"].identity[0]
        for needle in (
            '"ecr:BatchGetImage"',
            ":repository/*",
            '"Action":"bedrock-agentcore:*","Resource":"arn:aws:bedrock-agentcore:us-east-1:'
            '123456789012:memory/*"',
            '"Action":"bedrock-agentcore:InvokeCodeInterpreter","Resource":"*"',
            '"Action":"bedrock-agentcore:InvokeAgentRuntime","Resource":"arn:aws:bedrock-'
            'agentcore:us-east-1:123456789012:runtime/*"',
        ):
            assert needle in shared, needle
        named = BY_ID["agentcore-memory-named"].identity[0]
        for action in ("GetMemory", "RetrieveMemoryRecords", "ListEvents", "CreateEvent"):
            assert f"bedrock-agentcore:{action}" in named

    def test_arn_patterns_put_a_wildcard_in_every_position(self) -> None:
        patterns = {
            json.loads(case.identity[0])["Statement"][0]["Resource"]
            for case in CASES
            if case.id.startswith("arn-")
        }
        for pattern in (
            "arn:aws:s3:*",  # a short ARN
            "arn:aws:s3:::oracle-data/*.csv",  # * across /
            "arn:aws:s3:::oracle-data/reports/q?.csv",  # ?
            "arn:aws:dynamodb:us-*:table/orders",  # * ending a segment, reaching past a colon
            "arn:aws:dynamodb:us-east-1?123456789012:table/orders",  # ? next to a colon
            "arn:aws:dynamodb:us-east-1*123456789012:table/orders",  # mid-segment * at a colon
            "arn:*:s3:::oracle-data/*",  # partition
            "arn:aws:*:::oracle-data/*",  # service
            "arn:aws:dynamodb:*:123456789012:table/orders",  # region
            "arn:aws:dynamodb:us-east-1:*:table/orders",  # account
            "arn:aws:lambda:us-east-1:123456789012:function?billing",  # ? for a resource colon
        ):
            assert pattern in patterns, pattern

    def test_caveats_say_why_and_where_it_is_written(self) -> None:
        caveats = {case.caveat for case in CASES if case.caveat is not None}
        assert {caveat.scope for caveat in caveats} == set(oracle.CAVEAT_SCOPES)
        for caveat in caveats:
            assert len(caveat.reason) > 40
            assert caveat.source.startswith("https://docs.aws.amazon.com/")
        assert BY_ID["basic-kms-allow-one"].caveat.scope == "exactness"
        assert BY_ID["basic-sts-role-allow-one"].caveat.scope == "exactness"
        assert BY_ID["beyond-kms-identity-and-delegating-key-policy"].caveat.scope == "all"
        assert BY_ID["beyond-trust-trusting-caller"].caveat.scope == "all"
        assert BY_ID["beyond-cross-account-both-sides-allow"].caveat.scope == "all"
        # Every KMS and role-assumption case carries one: the simulator sees no key or trust policy
        for case in CASES:
            if {action.split(":")[0] for action in case.actions} & {"kms", "sts"}:
                assert case.caveat is not None or case.resources == ("*",), case.id
