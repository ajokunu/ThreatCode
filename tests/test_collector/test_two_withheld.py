"""Two kept values withheld at once, through the real collector and a scan (review V3, C-4).

``test_follow_ups`` withholds every kept value one at a time. The reviewer did not probe
two at once: a source of a later read (``allowlist.FOLLOW_UPS``) withheld together with
another kept value of the same operation's answer, or two reads that share a follow-up.
The rule is the same as for one value, and so are the assertions:

(a) the collection is incomplete if and only if the scan of its snapshot is;
(b) no finding of the complete snapshot is gone unless the scan names, as not collected,
    what was withheld or the read that was not made because of it, and the collection is
    incomplete;
(c) no unknown value of the parsed snapshot carries a plan's reason;
(d) no finding is gained but those whose rules ``test_follow_ups.GAINS`` and ``DEFECTS``
    list for one of the two positions, and none of the complete snapshot's is surer or
    more severe (``test_follow_ups.hold_to_the_lists``, which holds (b) as well).

The pairs are every source of the table ``FOLLOW_UPS`` that a case holds, with every other
kept value of the same operation in the same case (an unordered pair is tried once),
and the case of two gateway targets that name the same function, the ARN of the function
withheld in one of them.
"""

from __future__ import annotations

import copy
import itertools
import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import pytest

from tests.test_collector import snapshot_cases as cases
from tests.test_collector import test_follow_ups as follow_ups
from tests.test_collector.test_aws import home  # noqa: F401 - fixture, used by name
from tests.test_collector.test_follow_ups import (
    SUBJECTS,
    Gain,
    Position,
    Run,
    Unfit,
    aws_redact,
    baseline,
    certain,
    collect,
    gaps,
    hold_to_the_lists,
    scan,
)
from tests.test_collector.test_withheld import _first_at, _positions, unknowns
from threatcode.agentcore.collector.allowlist import FOLLOW_UPS, LeafKind, leaf_paths
from threatcode.agentcore.collector.redact import RedactedAnswer
from threatcode.ir.values import UnknownReason

pytestmark = pytest.mark.usefixtures("home")
Json = dict[str, Any]


def _general(concrete: str) -> str:
    return re.sub(r"\[[0-9]+\]", "[]", concrete)


@dataclass
class WithholdAll:
    """Puts a value that fits no kind at the first place that holds one, for each of the
    positions, in the first raw answer of the position's operation that holds one, so that
    the collector's own redaction withholds it. Two positions in one answer both apply."""

    positions: tuple[Position, ...]
    done: dict[str, str] = field(default_factory=dict)

    def not_withheld(self) -> tuple[Position, ...]:
        return tuple(position for position in self.positions if position.path not in self.done)

    def __call__(self, spec: Any, answer: Any, **kwargs: Any) -> RedactedAnswer:
        for position in self.positions:
            if position.path in self.done or spec.key != (position.service, position.operation):
                continue
            concrete = _first_at(answer, position.path.split("."), "")
            if concrete is None:
                continue
            answer = copy.deepcopy(answer)
            *heads, last = re.findall(r"[^.\[\]]+|\[[0-9]+\]", concrete)
            current: Any = answer
            for part in heads:
                current = current[int(part[1:-1])] if part.startswith("[") else current[part]
            current[int(last[1:-1]) if last.startswith("[") else last] = Unfit()
            self.done[position.path] = concrete
        return aws_redact(spec, answer, **kwargs)


def pairs() -> list[tuple[Position, Position]]:
    """Each source of ``FOLLOW_UPS`` with each other kept value of its operation's answer,
    in each case that holds both."""
    found: list[tuple[Position, Position]] = []
    for case in SUBJECTS:
        held: dict[tuple[str, str], dict[str, Position]] = {}
        for call in cases.build(case).calls:
            kinds = dict(leaf_paths(call.spec.tree))
            for page in getattr(call.result, "pages", ()):
                for concrete in _positions(page.data, frozenset(kinds)):
                    general = _general(concrete)
                    leaf = kinds.get(general)
                    if leaf is not None and leaf.kind is LeafKind.PRESENCE:
                        continue
                    held.setdefault((call.service, call.operation), {}).setdefault(
                        general, Position(case, call.service, call.operation, general)
                    )
        seen: set[frozenset[str]] = set()
        for key, positions in held.items():
            for source in positions.values():
                if source.path not in FOLLOW_UPS.get(key, {}):
                    continue
                for other in positions.values():
                    pair = frozenset({source.path, other.path})
                    if other.path == source.path or pair in seen:
                        continue
                    seen.add(pair)
                    found.append((source, other))
    return found


PAIRS = pairs()

# The positions of a pair that ``test_follow_ups`` does not try one at a time, because it
# tries each keep path in the first case that holds it, and whose withholding alone adds
# a finding: each is held to its entry alone as well
# (``test_a_value_of_a_pair_withheld_alone_gains_what_its_list_says``), and a pair gains
# nothing that neither of its values gains alone.
ELSEWHERE_GAINS: dict[str, Gain] = {
    **{
        f"{case}:ListSecrets:{path}": follow_ups._SECRET_BY_ARN
        for case in ("shared_wildcard_role", "lambda_target_modify")
        for path in ("SecretList", "SecretList[]", "SecretList[].ARN", "SecretList[].Name")
    },
    "lambda_target_modify:GetGateway:authorizerType": Gain(
        "the inbound auth of the gateway is not collected: the gateway is taken to accept "
        "anyone, conditional on that, with a gap that names authorizerType",
        frozenset({"AGENTCORE_PATH_GATEWAY_INVOKE"}),
    ),
}
"""Reviewed, as ``test_follow_ups.GAINS``."""

ELSEWHERE_DEFECTS: dict[str, Gain] = {
    **{
        f"{case}:ListAgentRuntimes:agentRuntimes[].agentRuntimeArn": follow_ups._ZONE
        for case in ("shared_wildcard_role", "lambda_target_modify", "resource_policy_deny")
    },
    "lambda_target_modify:GetGateway:gatewayArn": follow_ups._ZONE,
}
"""The same defect as ``test_follow_ups.DEFECTS`` names for the zones, in other cases;
held exactly, so that the test fails once it is fixed and the entry is to be removed."""

ELSEWHERE: dict[str, Gain] = {**ELSEWHERE_GAINS, **ELSEWHERE_DEFECTS}


def name_of(pair: tuple[Position, Position]) -> str:
    first, second = pair
    return f"{first.case}:{first.operation}:{first.path}+{second.path}"


@pytest.fixture
def directories(tmp_path: Path) -> tuple[Path, Path]:
    out = tmp_path / "out"
    out.mkdir(mode=0o700)
    out.chmod(0o700)
    scans = tmp_path / "scans"
    scans.mkdir()
    return out, scans


def collect_two(
    monkeypatch: pytest.MonkeyPatch, out: Path, case: str, positions: tuple[Position, ...]
) -> Run:
    """``test_follow_ups.collect`` with every position withheld, not the first only."""
    return collect(monkeypatch, out, case, None, WithholdAll(positions))


def check(
    monkeypatch: pytest.MonkeyPatch,
    directories: tuple[Path, Path],
    case: str,
    positions: tuple[Position, ...],
) -> Run:
    out, scans = directories
    _, before_certain, before_gaps = baseline(monkeypatch, out, scans, case)
    run = collect_two(monkeypatch, out, case, positions)
    report, parsed = scan(run.raw, scans)
    # (a) the collection and the scan agree
    assert run.complete is not report.incomplete, (run.complete, report.incomplete)
    # (b) a finding gone is a finding the scan says it could not evaluate, and (d) none
    # is gained beyond what the lists name for one of the positions, and none is surer
    # or more severe
    hold_to_the_lists(run, report, case, positions, exact=False, also=ELSEWHERE)
    added = gaps(report) - before_gaps
    if not run.complete:
        assert added, "an incomplete collection whose scan names nothing new"
        assert any(line for line in run.said if "withheld" in line or "not made" in line)
        text = " ".join(detail for _, detail in added)
        assert any(
            leaf in text or "was not called" in text
            for leaf in (
                re.split(r"[.\[\]]+", position.path.rstrip("[]"))[-1] for position in positions
            )
        ), (sorted(added), [position.path for position in positions])
    else:
        assert certain(report) == before_certain
    # (c) no unknown value carries a plan's reason
    reasons = {
        part.reason
        for resource in parsed.resources
        for part in unknowns(resource.resolved)
        if part.reason is not UnknownReason.NOT_COLLECTED
    }
    assert not reasons, reasons
    return run


@pytest.mark.parametrize("pair", PAIRS, ids=[name_of(pair) for pair in PAIRS])
def test_two_values_withheld_at_once_leave_the_collection_and_its_scan_in_agreement(
    monkeypatch: pytest.MonkeyPatch, directories: tuple[Path, Path], pair: tuple[Position, Position]
) -> None:
    check(monkeypatch, directories, pair[0].case, pair)


def test_the_pairs_hold_every_source_a_case_holds_with_another_value_of_its_operation() -> None:
    sources = {(source.service, source.operation, source.path) for source, _ in PAIRS}
    table = {(s, o, path) for (s, o), paths in FOLLOW_UPS.items() for path in paths}
    assert len(PAIRS) > 100
    assert len(set(itertools.chain.from_iterable((a.path, b.path) for a, b in PAIRS))) > 50
    # A source with no other kept value in its case has no pair; no case holds such a source
    assert table - sources <= {
        (
            "bedrock-agentcore-control",
            "ListAgentRuntimeEndpoints",
            "runtimeEndpoints[].targetVersion",
        ),
        (
            "iam",
            "GetAccountAuthorizationDetails",
            "RoleDetailList[].PermissionsBoundary.PermissionsBoundaryArn",
        ),
        ("dynamodb", "ListTables", "TableNames[]"),
    }


def test_two_gateway_targets_that_name_one_function_withheld_in_one(
    monkeypatch: pytest.MonkeyPatch, directories: tuple[Path, Path]
) -> None:
    """The ARN of the function is withheld in one of two targets that name it: the function
    is still read through the other, the first target's read is a gap, and the collection
    and the scan agree."""
    original = cases.record_gateway

    def two(recorder: cases.Recorder, authorizer: str, targets: Any, **kwargs: Any) -> None:
        (target_id, configuration, credentials) = targets[0]
        again = ("SECND12345", copy.deepcopy(configuration), credentials)
        original(recorder, authorizer, [*targets, again], **kwargs)

    monkeypatch.setattr(cases, "record_gateway", two)
    monkeypatch.setitem(cases.CASES, "two_targets", cases.CASES["lambda_target_modify"])
    position = Position(
        "two_targets",
        "bedrock-agentcore-control",
        "GetGatewayTarget",
        "targetConfiguration.mcp.lambda.lambdaArn",
    )
    run = check(monkeypatch, directories, "two_targets", (position,))
    assert not run.complete
    written = json.loads(run.raw)["calls"]
    assert [call["operation"] for call in written].count("GetGatewayTarget") == 2
    reads = [call["result"] for call in written if call["operation"] == "GetFunctionConfiguration"]
    assert sorted(result["outcome"] for result in reads) == ["not_made", "ok"]
    assert {"outcome": "not_made", "reason": "value_withheld"} in reads


def _elsewhere() -> list[Position]:
    by_name = {position.name: position for pair in PAIRS for position in pair}
    return [by_name[name] for name in sorted(ELSEWHERE)]


@pytest.mark.parametrize("position", _elsewhere(), ids=lambda position: position.name)
def test_a_value_of_a_pair_withheld_alone_gains_what_its_list_says(
    monkeypatch: pytest.MonkeyPatch, directories: tuple[Path, Path], position: Position
) -> None:
    """Each position of ``ELSEWHERE``, withheld alone in its case, gains exactly the rules
    its entry names, with a gap."""
    out, scans = directories
    baseline(monkeypatch, out, scans, position.case)
    run = collect(monkeypatch, out, position.case, position)
    report, _ = scan(run.raw, scans)
    assert run.complete is not report.incomplete
    assert not run.complete
    hold_to_the_lists(run, report, position.case, (position,), exact=True, also=ELSEWHERE)


def test_every_position_listed_elsewhere_is_one_the_single_test_does_not_try() -> None:
    tried = {position.name for position in follow_ups.POSITIONS}
    assert len(_elsewhere()) == len(ELSEWHERE)
    assert not tried & set(ELSEWHERE)


def test_a_position_that_no_answer_holds_fails_the_collection(
    monkeypatch: pytest.MonkeyPatch, directories: tuple[Path, Path]
) -> None:
    """``collect`` holds that every position it was given was withheld."""
    out, _ = directories
    (first, _) = PAIRS[0]
    absent = Position(first.case, first.service, first.operation, "no.such.value")
    with pytest.raises(AssertionError, match="no.such.value"):
        collect(monkeypatch, out, first.case, None, WithholdAll((first, absent)))


def test_a_position_and_a_withholding_together_are_refused(
    monkeypatch: pytest.MonkeyPatch, directories: tuple[Path, Path]
) -> None:
    out, _ = directories
    (first, _) = PAIRS[0]
    with pytest.raises(ValueError, match="not both"):
        collect(monkeypatch, out, first.case, first, WithholdAll((first,)))
