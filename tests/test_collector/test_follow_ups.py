"""Every kept value withheld, one at a time, through the real collector and a scan.

Review V1 (W-2) found reads the collector derives from an earlier answer that it skipped
without a trace when the value they need was withheld: the resource policy of an
endpoint whose ARN was withheld, the Lambda function of a gateway target. The collection
then reported itself complete while a finding was gone.

The rule: wherever the collector derives a later read from an earlier answer, the result
is the call, or a record of a call that is not made with its reason; and the collection
ends as incomplete exactly when the scan of what it wrote does.

The test is total rather than a list of cases. For each complete case of
``snapshot_cases``, it runs the real collector over the case's raw answers through
botocore's Stubber (``test_end_to_end.Answers``), and for each value of each operation's
keep-list that the case's answers hold, it runs it again with that one value withheld,
as redaction withholds a value that does not fit its kind. Then:

(a) the collection is incomplete if and only if the scan of its snapshot is;
(b) no finding of the complete snapshot is gone unless the scan names, as not collected,
    what was withheld or the read that was not made because of it;
(c) no unknown value of the parsed snapshot carries a plan's reason;
(d) no finding is gained that the complete snapshot does not have, and none of those
    it has is surer or more severe: a value that was not collected can take a finding
    away, with a gap, and never adds one. A position that legitimately gains one is
    named in ``GAINS`` with the reason, and one whose gain is a defect not yet fixed in
    ``DEFECTS``, with where it lies.

A value whose withholding cannot change any finding is named in ``IRRELEVANT`` with the
reason, and the test holds that withholding it changes no finding.
"""

from __future__ import annotations

import ast
import copy
import datetime
import functools
import json
import re
from collections.abc import Iterator
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any, Final, Protocol, cast

import pytest

from tests.test_collector import snapshot_cases as cases
from tests.test_collector.botocore_support import require_botocore
from tests.test_collector.test_aws import (  # noqa: F401 - fixtures, used by name
    PROFILE,
    STUB_ERRORS,
    home,
    no_network,
    quiet_loggers_reset,
)
from tests.test_collector.test_end_to_end import Answers
from tests.test_collector.test_withheld import _first_at, _positions, unknowns
from threatcode.agentcore.collector import aws
from threatcode.agentcore.collector import snapshot as snapshot_module
from threatcode.agentcore.collector.allowlist import (
    ALLOWLIST,
    FOLLOW_UPS,
    NEEDED,
    NOT_NEEDED,
    LeafKind,
    leaf_paths,
)
from threatcode.agentcore.collector.convert import convert
from threatcode.agentcore.collector.redact import RedactedAnswer
from threatcode.agentcore.collector.snapshot import load_snapshot
from threatcode.engine.hybrid import HybridEngine
from threatcode.ir.graph import InfraGraph
from threatcode.ir.resolved import UnknownReason
from threatcode.models.report import ThreatReport
from threatcode.parsers import detect_and_parse

Json = dict[str, Any]

NOW = datetime.datetime(2026, 11, 24, 12, 0, 0, tzinfo=datetime.timezone.utc)
SUBJECTS = (
    "deployed_stack",
    "shared_wildcard_role",
    "anonymous_gateway",
    "lambda_target_modify",
    "resource_policy_deny",
    "harness_engine_browser",
)
"""The cases whose collection is complete and whose answers Stubber can give."""

pytestmark = pytest.mark.usefixtures("home")


@dataclass(frozen=True)
class Position:
    case: str
    service: str
    operation: str
    path: str
    """The keep path, indexes as ``[]``."""

    @property
    def name(self) -> str:
        return f"{self.case}:{self.operation}:{self.path}"


def _general(concrete: str) -> str:
    return re.sub(r"\[[0-9]+\]", "[]", concrete)


class Unfit:
    """A value of no kind the keep-list keeps: redaction withholds whatever stands here."""


class Withholding(Protocol):
    """What ``collect`` puts in place of the collector's redaction: it may withhold
    values of a raw answer before redaction sees it, and says which of the positions it
    was given it found no value at."""

    def __call__(self, spec: Any, answer: Any, **kwargs: Any) -> RedactedAnswer: ...

    def not_withheld(self) -> tuple[Position, ...]:
        """The positions it was given that no raw answer held a value at."""
        ...


@dataclass
class Withhold:
    """Puts a value that fits no kind at the first place that holds one at ``position``'s
    keep path, in the first raw answer of its operation that holds one, so that the
    collector's own redaction withholds it (and whatever its checks tie to it, such as a
    name that must end its ARN). With no position it withholds nothing."""

    position: Position | None
    done: str = ""

    def not_withheld(self) -> tuple[Position, ...]:
        return () if self.position is None or self.done else (self.position,)

    def __call__(self, spec: Any, answer: Any, **kwargs: Any) -> RedactedAnswer:
        position = self.position
        if (
            position is not None
            and not self.done
            and spec.key
            == (
                position.service,
                position.operation,
            )
        ):
            concrete = _first_at(answer, position.path.split("."), "")
            if concrete is not None:
                answer = copy.deepcopy(answer)
                *heads, last = re.findall(r"[^.\[\]]+|\[[0-9]+\]", concrete)
                current: Any = answer
                for part in heads:
                    current = current[int(part[1:-1])] if part.startswith("[") else current[part]
                current[int(last[1:-1]) if last.startswith("[") else last] = Unfit()
                self.done = concrete
        return aws_redact(spec, answer, **kwargs)


aws_redact = aws.redact_answer


@dataclass(frozen=True)
class Run:
    complete: bool
    raw: bytes
    said: tuple[str, ...]


@dataclass
class WithholdEvery(Withhold):
    """``Withhold`` at every raw answer of the operation that holds a value there, not
    only the first."""

    def __call__(self, spec: Any, answer: Any, **kwargs: Any) -> RedactedAnswer:
        done, self.done = self.done, ""
        try:
            return super().__call__(spec, answer, **kwargs)
        finally:
            self.done = self.done or done


def collect(
    monkeypatch: pytest.MonkeyPatch,
    out: Path,
    case: str,
    position: Position | None,
    withhold: Withholding | None = None,
) -> Run:
    """Run the collector over the case's raw answers, with ``position`` withheld
    (``Withhold``), or with the values ``withhold`` withholds, which is then given
    without a position; with neither, nothing is withheld. Every position given is
    withheld, or the run fails."""
    require_botocore()
    if withhold is None:
        withhold = Withhold(position)
    elif position is not None:
        raise ValueError("a position or a withholding, not both")
    raw = cases.CASES[case]().raw_answers()
    answers = Answers([answer for answer in raw if not answer.not_made])
    answers.install(monkeypatch)
    monkeypatch.setattr(aws, "redact_answer", withhold)
    said: list[str] = []
    target = out / f"{case}-{len(list(out.iterdir()))}.json"
    result = aws.take_snapshot(
        profile=PROFILE,
        region=cases.REGION,
        output=target,
        allow_inside_git=False,
        keep_account_ids=True,
        say=said.append,
        now=NOW,
    )
    written = result.path.read_bytes()
    failed = [
        call["operation"]
        for call in json.loads(written)["calls"]
        if call["result"].get("code") in (*STUB_ERRORS, "ParamValidationError")
    ]
    assert not failed, failed
    assert not withhold.not_withheld(), withhold.not_withheld()
    return Run(result.complete, written, tuple(said))


@functools.cache
def _engine() -> HybridEngine:
    return HybridEngine()


def scan(raw: bytes, directory: Path) -> tuple[ThreatReport, Any]:
    path = directory / f"scan-{len(list(directory.iterdir()))}.json"
    path.write_bytes(raw)
    parsed = detect_and_parse(path)
    return _engine().analyze(InfraGraph.from_parsed(parsed), input_file=str(path)), parsed


Finding = tuple[str, str, str, str, tuple[tuple[str, str, str, str], ...]]


def _key(threat: Any) -> Finding:
    path = threat.agent_path
    hops = (
        tuple(
            (hop.source, hop.destination, hop.kind.value, str(hop.capability)) for hop in path.hops
        )
        if path is not None
        else ()
    )
    return (
        threat.rule_id,
        threat.resource_address,
        path.entry if path is not None else "",
        path.target if path is not None else "",
        hops,
    )


def findings(report: ThreatReport) -> set[Finding]:
    """Each finding by rule, resource and path, without its certainty or wording."""
    return {_key(threat) for threat in report.threats}


def positions() -> Iterator[Position]:
    """Every keep path that a complete case's kept answers hold, in every case that holds
    it: once per case, operation and path. A value withheld in one case can gain a finding
    that the same value withheld in another does not (review of ACCESS-13), so no case is
    left out for another."""
    seen: set[tuple[str, str, str, str]] = set()
    for case in SUBJECTS:
        snapshot = cases.build(case)
        assert snapshot.complete, case
        for call in snapshot.calls:
            kinds = dict(leaf_paths(call.spec.tree))
            leaves = frozenset(kinds)
            for page in getattr(call.result, "pages", ()):
                for concrete in _positions(page.data, leaves):
                    key = (case, call.service, call.operation, _general(concrete))
                    leaf = kinds.get(key[3])
                    if leaf is not None and leaf.kind is LeafKind.PRESENCE:
                        # Any value there is kept as "set": redaction never withholds one
                        continue
                    if key in seen:
                        continue
                    seen.add(key)
                    yield Position(*key)


POSITIONS = list(positions())


_BASELINES: dict[str, tuple[set[Finding], set[FindingAt], frozenset[tuple[str, str]]]] = {}


@dataclass(frozen=True)
class Gain:
    """Why withholding a value adds findings: ``rules`` are exactly the rules of the
    findings it adds, ``definite`` whether a path it adds may be definite (only where
    the same path is reported under another address)."""

    reason: str
    rules: frozenset[str]
    definite: bool = False


_SECRET_BY_ARN = Gain(
    "the secret's identifiers are not collected, so the grant to it is reached as the "
    "external target its ARN names: the same path, conditional where it was definite",
    frozenset({"AGENTCORE_PATH_SECRETS_READ"}),
)
GAINS: dict[str, Gain] = {
    **{
        f"{case}:ListSecrets:{path}": _SECRET_BY_ARN
        for case in ("deployed_stack", "shared_wildcard_role", "lambda_target_modify")
        for path in ("SecretList", "SecretList[]", "SecretList[].ARN", "SecretList[].Name")
    },
    "lambda_target_modify:GetGateway:authorizerType": Gain(
        "the inbound auth of the gateway is not collected: the gateway is taken to accept "
        "anyone, conditional on that, with a gap that names authorizerType",
        frozenset({"AGENTCORE_PATH_GATEWAY_INVOKE"}),
    ),
    "lambda_target_modify:GetFunctionConfiguration:FunctionName": Gain(
        "the function's address is made from its name; withheld, the function is "
        "withheld-1, and the path through it to the secret its role reads is the same "
        "path under that address (the rules on the function's own settings, which the "
        "collector never reads, are not evaluated at either address)",
        frozenset({"AGENTCORE_PATH_SECRETS_READ"}),
        definite=True,
    ),
    "resource_policy_deny:GetResourcePolicy:ResourcePolicy": Gain(
        "the secret's resource policy, whose Deny took the reach away, is not collected: "
        "the reach is conditional on it, with a gap",
        frozenset({"AGENTCORE_PATH_SECRETS_READ"}),
    ),
    "resource_policy_deny:GetResourcePolicy:Policy": Gain(
        "the table's resource policy, whose Deny took the reach away, is not collected: "
        "the reach is conditional on it, with a gap",
        frozenset({"AGENTCORE_PATH_DATA_READ"}),
    ),
}
"""The positions whose withholding legitimately adds a finding, each with the reason;
reviewed. Review V3 found the gain that a denied or withheld memory name made
(``access.StatedNames.rivalled``), which (d) now holds. A finding of a role that is not
evaluable is the gap itself, no claim, and is never counted as gained (``NO_CLAIM``)."""

_NOT_KNOWN_AS_OWN = (
    "the {what} of the runtime, which tells the agent's own {target} from another, is not "
    "collected: whose each {target} its role reaches is cannot be told, so the path to the "
    "agent's own {target} is reported, conditional, under a not_own assumption that says "
    "what was not collected (``access.UnreadConfiguration``), with a gap"
)
GAINS.update(
    {
        "shared_wildcard_role:GetAgentRuntime:environmentVariables": Gain(
            _NOT_KNOWN_AS_OWN.format(what="environment", target="memory"),
            frozenset({"AGENTCORE_PATH_MEMORY_READ", "AGENTCORE_PATH_MEMORY_WRITE"}),
        ),
        **{
            f"shared_wildcard_role:GetAgentRuntime:{path}": Gain(
                _NOT_KNOWN_AS_OWN.format(what="container URI", target="image repository"),
                frozenset({"AGENTCORE_PATH_IMAGE_PULL"}),
            )
            for path in (
                "agentRuntimeArtifact",
                "agentRuntimeArtifact.containerConfiguration",
                "agentRuntimeArtifact.containerConfiguration.containerUri",
            )
        },
    }
)

DEFECTS: dict[str, Gain] = {}
"""Gains that are defects, not yet fixed, each with where it lies; the test holds them
exactly, so that it fails once one is fixed and the entry is to be removed. None is left:
the last four, the agent's own memory and image repository reached as not its own,
definite, where its environment or its container URI was not collected, are the
conditional gains of ``GAINS`` since ``access.UnreadConfiguration``. A new defect found
by this test is listed here, with where it lies, until it is fixed."""

NO_CLAIM: Final = frozenset({"AGENTCORE_ROLE_NOT_EVALUABLE"})

_CERTAINTY_RANK = {"": 0, "unknown": 1, "conditional": 2, "definite": 3}
_SEVERITY_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


def gained_findings(report: ThreatReport, before: set[Finding]) -> list[Any]:
    """The findings of ``report`` that ``before`` does not have, but for those that are a
    gap and no claim (``NO_CLAIM``)."""
    return sorted(
        (
            threat
            for threat in report.threats
            if _key(threat) not in before and threat.rule_id not in NO_CLAIM
        ),
        key=_key,
    )


def _ranks(said: str) -> tuple[int, int]:
    """The certainty and the severity of ``certain``'s text, as ranks."""
    certainty, severity = said.split(" ")
    return _CERTAINTY_RANK[certainty], _SEVERITY_RANK[severity.rsplit(".", 1)[-1].lower()]


def risen(before: set[FindingAt], after: set[FindingAt]) -> list[tuple[Finding, str, str]]:
    """The findings of both that are surer or more severe after than before."""
    was = dict(before)
    found = []
    for key, said in sorted(after):
        if key not in was:
            continue
        old_certainty, old_severity = _ranks(was[key])
        certainty, severity = _ranks(said)
        if certainty > old_certainty or severity > old_severity:
            found.append((key, was[key], said))
    return found


FindingAt = tuple[Finding, str]


def certain(report: ThreatReport) -> set[FindingAt]:
    """Each finding with its certainty and severity."""
    return {
        (
            _key(threat),
            f"{threat.agent_path.certainty.value if threat.agent_path else ''} {threat.severity}",
        )
        for threat in report.threats
    }


def gaps(report: ThreatReport) -> frozenset[tuple[str, str]]:
    return frozenset(
        (item.address, item.detail)
        for item in report.not_evaluable
        if item.reason.value == "not_collected"
    )


def baseline(
    monkeypatch: pytest.MonkeyPatch, out: Path, scans: Path, case: str
) -> tuple[set[Finding], set[FindingAt], frozenset[tuple[str, str]]]:
    if case not in _BASELINES:
        with monkeypatch.context() as patch:
            run = collect(patch, out, case, None)
        report, _ = scan(run.raw, scans)
        assert run.complete and not report.incomplete, case
        _BASELINES[case] = (findings(report), certain(report), gaps(report))
    return _BASELINES[case]


def hold_to_the_lists(
    run: Run,
    report: ThreatReport,
    case: str,
    withheld: tuple[Position, ...],
    *,
    exact: bool,
) -> None:
    """(b) and (d) for a run of ``case`` with the values of ``withheld`` withheld, against
    the complete snapshot's scan (``baseline``, made before): no finding is gone unless
    the collection is incomplete and the scan names something new as not collected; no
    finding is surer or more severe; and the rules of the findings gained are those
    ``GAINS`` and ``DEFECTS`` list for the positions, all of them (``exact``, for one
    position) or some (for several, where one value withheld may take away the finding
    that withholding another adds). A path gained may be definite only where a listed
    gain says so. A finding of a role that is not evaluable is no claim: it is never
    counted as gained, and the report lists its gap."""
    before, before_certain, before_gaps = _BASELINES[case]
    lost = before - findings(report)
    if lost:
        assert not run.complete, sorted(lost)
        assert gaps(report) - before_gaps, sorted(lost)
    gained = gained_findings(report, before)
    assert not risen(before_certain, certain(report))
    listed = [
        gain
        for position in withheld
        for gain in (GAINS.get(position.name), DEFECTS.get(position.name))
        if gain is not None
    ]
    rules = {threat.rule_id for threat in gained}
    allowed = {rule for gain in listed for rule in gain.rules}
    if exact:
        assert rules == allowed, gained
    else:
        assert rules <= allowed, gained
    assert any(gain.definite for gain in listed) or not [
        threat
        for threat in gained
        if threat.agent_path is not None and threat.agent_path.certainty.value == "definite"
    ], gained
    listed_gaps = {item.address for item in report.not_evaluable}
    for threat in report.threats:
        if threat.rule_id in NO_CLAIM:
            assert threat.resource_address in listed_gaps, threat.resource_address


@pytest.fixture
def directories(tmp_path: Path) -> tuple[Path, Path]:
    out = tmp_path / "out"
    out.mkdir(mode=0o700)
    out.chmod(0o700)
    scans = tmp_path / "scans"
    scans.mkdir()
    return out, scans


@pytest.mark.parametrize("position", POSITIONS, ids=[position.name for position in POSITIONS])
def test_a_withheld_value_leaves_the_collection_and_its_scan_in_agreement(
    monkeypatch: pytest.MonkeyPatch, directories: tuple[Path, Path], position: Position
) -> None:
    out, scans = directories
    before, before_certain, before_gaps = baseline(monkeypatch, out, scans, position.case)
    run = collect(monkeypatch, out, position.case, position)
    report, parsed = scan(run.raw, scans)
    # (a) the collection and the scan agree
    assert run.complete is not report.incomplete, (run.complete, report.incomplete)
    # (b) and (d)
    hold_to_the_lists(run, report, position.case, (position,), exact=True)
    # (c) no unknown value carries a plan's reason
    reasons = {
        part.reason
        for resource in parsed.resources
        for part in unknowns(resource.resolution.resolved)
        if part.reason is not UnknownReason.NOT_COLLECTED
    }
    assert not reasons, reasons
    # A value whose withholding leaves the collection complete is one a review exempted,
    # and withholding it changes no finding at all
    if run.complete:
        exempt = NOT_NEEDED.get((position.service, position.operation), {})
        under = [
            path
            for path, _ in leaf_paths(ALLOWLIST[(position.service, position.operation)].tree)
            if path == position.path or path.startswith((f"{position.path}.", f"{position.path}["))
        ]
        assert under and all(path in exempt for path in under), under
        assert certain(report) == before_certain
    else:
        added = gaps(report) - before_gaps
        assert added, "an incomplete collection whose scan names nothing new"
        assert any(line for line in run.said if "withheld" in line or "not made" in line)


def test_every_entry_of_the_lists_is_a_position_that_is_tried() -> None:
    """An entry of ``GAINS`` or ``DEFECTS`` names a position the test above withholds, so
    that none is stale and each is held exactly."""
    names = {position.name for position in POSITIONS}
    assert set(GAINS) <= names, sorted(set(GAINS) - names)
    assert set(DEFECTS) <= names, sorted(set(DEFECTS) - names)


def test_a_keep_path_is_tried_in_every_case_that_holds_it() -> None:
    """Not only in the first: the positions ACCESS-13 found untried are tried, and a keep
    path that several cases hold is a position in each."""
    names = {position.name for position in POSITIONS}
    for name in (
        "lambda_target_modify:GetGateway:authorizerType",
        "lambda_target_modify:GetGateway:gatewayArn",
        *(
            f"{case}:ListAgentRuntimes:agentRuntimes[].agentRuntimeArn"
            for case in ("shared_wildcard_role", "lambda_target_modify", "resource_policy_deny")
        ),
        *(f"{case}:ListSecrets:SecretList[].ARN" for case in ("shared_wildcard_role",)),
    ):
        assert name in names, name
    cases_of: dict[tuple[str, str, str], set[str]] = {}
    for position in POSITIONS:
        cases_of.setdefault((position.service, position.operation, position.path), set()).add(
            position.case
        )
    assert max(len(held) for held in cases_of.values()) == len(SUBJECTS)
    assert len(POSITIONS) == sum(len(held) for held in cases_of.values())


def test_every_value_a_review_exempted_is_on_the_keep_list_and_named_by_no_part() -> None:
    """An exempt value is a kept leaf that the converter never reads by name, so that
    withholding it cannot change the plan (the test above shows it for those the cases
    hold)."""
    source = (Path(aws.__file__).parent / "convert.py").read_text(encoding="utf-8")
    for key, exempt in NOT_NEEDED.items():
        leaves = {path for path, _ in leaf_paths(ALLOWLIST[key].tree)}
        for path, reason in exempt.items():
            assert path in leaves and reason, (key, path)
            member = re.split(r"[.\[\]]+", path.rstrip("[]"))[-1]
            assert f'"{member}"' not in source or member in ("agentRuntimeVersion",), (key, path)


def test_the_collector_derives_a_read_from_no_value_but_those_of_follow_ups() -> None:
    """Every ``follow`` of the collector names a source of ``FOLLOW_UPS``, and every source
    is followed: the table and the code say the same."""
    tree = ast.parse(Path(aws.__file__).read_text(encoding="utf-8"))
    followed: set[str] = set()
    for node in ast.walk(tree):
        if (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and node.func.attr == "follow"
        ):
            path = node.args[1]
            assert isinstance(path, ast.Constant) and isinstance(path.value, str)
            followed.add(path.value)
    sources = {path for paths in FOLLOW_UPS.values() for path in paths}
    assert followed == sources
    for key, paths in FOLLOW_UPS.items():
        assert set(paths) <= NEEDED[key], key


def test_a_source_that_is_not_in_the_table_is_refused() -> None:
    spec = ALLOWLIST[("bedrock-agentcore-control", "GetGateway")]
    made = aws._Made(spec, {})
    with pytest.raises(AssertionError):
        aws._Run.follow(cast(Any, None), made, "roleArn")


def _public(arn: str) -> Json:
    return {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": "*",
                "Action": "bedrock-agentcore:InvokeAgentRuntime",
                "Resource": arn,
            }
        ],
    }


def test_an_endpoint_whose_arn_is_withheld_is_a_read_not_made_and_a_gap(
    monkeypatch: pytest.MonkeyPatch, directories: tuple[Path, Path]
) -> None:
    """The reviewer's case: an endpoint with a public resource policy whose ARN AWS
    answers in a form the collector withholds. The policy is not read, the collection
    and the scan are incomplete, and the scan says what was not read."""
    out, scans = directories
    endpoint = f"{cases.LEDGER.arn}/runtime-endpoint/DEFAULT"
    original = cases.CASES["deployed_stack"]

    def public() -> cases.Recorder:
        recorder = original()
        recorder.calls = [
            call
            for call in recorder.calls
            if not (
                call.operation == "GetResourcePolicy"
                and call.parameters.get("resourceArn") == endpoint
            )
        ]
        recorder.ok(
            cases.AC,
            "GetResourcePolicy",
            {"policy": json.dumps(_public(endpoint))},
            resourceArn=endpoint,
        )
        return recorder

    monkeypatch.setitem(cases.CASES, "public_endpoint", public)
    with monkeypatch.context() as patch:
        whole = collect(patch, out, "public_endpoint", None)
    report, _ = scan(whole.raw, scans)
    rule = "AGENTCORE_RESOURCE_POLICY_ANY_PRINCIPAL"
    assert whole.complete, whole.said
    assert any(
        threat.rule_id == rule and "DEFAULT" in threat.resource_address for threat in report.threats
    ), [(threat.rule_id, threat.resource_address) for threat in report.threats]
    position = Position(
        "public_endpoint",
        "bedrock-agentcore-control",
        "ListAgentRuntimeEndpoints",
        "runtimeEndpoints[].agentRuntimeEndpointArn",
    )
    run = collect(monkeypatch, out, "public_endpoint", position)
    assert not run.complete
    assert "  bedrock-agentcore-control GetResourcePolicy: not made (value_withheld)" in run.said
    written = json.loads(run.raw)
    assert {
        "service": "bedrock-agentcore-control",
        "operation": "GetResourcePolicy",
        "parameters": {},
        "result": {"outcome": "not_made", "reason": "value_withheld"},
    } in written["calls"]
    withheld, _ = scan(run.raw, scans)
    assert withheld.incomplete
    details = [item.detail for item in withheld.not_evaluable]
    assert any("agentRuntimeEndpointArn" in detail for detail in details), details
    assert any("GetResourcePolicy was not called" in detail for detail in details), details


def test_a_value_missing_from_an_item_is_a_read_not_made_and_a_gap() -> None:
    """A gateway target whose Lambda block holds no ARN: the collector records the read
    of the function as not made (``value_missing``), and the converter states its gap."""
    snapshot = json.loads(cases.path_of("lambda_target_modify").read_text(encoding="utf-8"))
    calls = []
    for call in snapshot["calls"]:
        if call["operation"] == "GetFunctionConfiguration":
            continue
        if call["operation"] == "GetGatewayTarget":
            for page in call["result"]["pages"]:
                lambda_block = page["data"]["targetConfiguration"]["mcp"].get("lambda")
                if lambda_block is not None:
                    lambda_block.pop("lambdaArn", None)
        calls.append(call)
    calls.append(
        {
            "service": "lambda",
            "operation": "GetFunctionConfiguration",
            "parameters": {},
            "result": {"outcome": "not_made", "reason": "value_missing"},
        }
    )
    snapshot["calls"] = calls
    loaded = load_snapshot(json.dumps(snapshot).encode())
    assert not loaded.complete
    sentences = [gap.sentence for gap in convert(loaded).gaps]
    assert any(
        "lambda:GetFunctionConfiguration was not called: an earlier answer does not hold"
        in sentence
        for sentence in sentences
    ), sentences


@pytest.mark.parametrize(
    ("reason", "parameters"),
    [
        ("value_withheld", {"agentRuntimeId": "a", "agentRuntimeVersion": "1"}),
        ("value_missing", {"x": "y"}),
    ],
)
def test_a_call_not_made_for_a_value_not_known_lacks_that_value(
    reason: str, parameters: dict[str, str]
) -> None:
    from threatcode.agentcore.collector.snapshot import Call

    with pytest.raises(ValueError):
        Call.model_validate(
            {
                "service": "bedrock-agentcore-control",
                "operation": "GetAgentRuntime",
                "parameters": parameters,
                "result": {"outcome": "not_made", "reason": reason},
            }
        )


def test_a_collection_larger_than_a_scan_ends_as_incomplete_as_its_scan_does(
    monkeypatch: pytest.MonkeyPatch, directories: tuple[Path, Path]
) -> None:
    """Every call answered, and more resources than one scan takes: the scan of the file
    is incomplete, so the collection is too, and it names why."""
    from threatcode.agentcore.collector import convert as converter

    out, scans = directories
    monkeypatch.setattr(converter, "NODE_BUDGET", 3)
    run = collect(monkeypatch, out, "deployed_stack", None)
    report, _ = scan(run.raw, scans)
    assert report.incomplete
    assert not run.complete
    assert load_snapshot(run.raw).complete  # every call was answered


def test_a_snapshot_larger_than_a_scan_reads_is_not_written(
    monkeypatch: pytest.MonkeyPatch, directories: tuple[Path, Path]
) -> None:
    """The loader refuses a file larger than ``MAX_SNAPSHOT_BYTES``; a legal account can
    fill one (10,000 secrets and tables with policies of 20 KB each), so the collector
    says so and writes nothing, rather than a file no scan reads."""
    out, _ = directories
    monkeypatch.setattr(snapshot_module, "MAX_SNAPSHOT_BYTES", 1000)
    with pytest.raises(
        aws.CollectorError, match="more than the limit of a snapshot, 1000 bytes"
    ) as raised:
        collect(monkeypatch, out, "deployed_stack", None)
    assert raised.value.exit_code == aws.EXIT_FAILED
    assert list(out.iterdir()) == []


def test_the_help_of_the_snapshot_command_names_every_way_a_collection_is_incomplete() -> None:
    from click.testing import CliRunner

    from threatcode.cli import cli

    done = CliRunner().invoke(cli, ["agentcore", "snapshot", "--help"])
    text = " ".join(done.output.split())
    for case in (
        "denied, throttled, failed or cut short at a cap",
        "a bucket of an unknown Region or of another partition",
        "an ARN of another account, Region or partition",
        "a redirect",
        "no endpoint names the runtime's version",
        "a value of an earlier answer was withheld or missing",
        "a value the analysis needs in a form the collector withholds",
        "more resources than one scan takes",
        "exactly when a scan of it lists something as not collected",
    ):
        assert case in text, case


@pytest.mark.parametrize(
    ("data", "withheld", "path", "optional", "expected"),
    [
        (
            {"items": [{"gatewayId": "g1"}, {"name": "n"}]},
            (),
            "items[].gatewayId",
            False,
            ["g1", "value_missing"],
        ),
        (
            {"runtimeEndpoints": [{"liveVersion": "1"}]},
            (),
            "runtimeEndpoints[].targetVersion",
            True,
            [],
        ),
        ({}, ("items",), "items[].gatewayId", False, ["value_withheld"]),
        (
            {"items": [None, {"gatewayId": "g2"}]},
            ("items[0]",),
            "items[].gatewayId",
            False,
            ["value_withheld", "g2"],
        ),
        ({}, ("gatewayArn",), "gatewayArn", False, ["value_withheld"]),
        ({}, (), "gatewayArn", False, ["value_missing"]),
        ({}, (), "targetConfiguration.mcp.lambda.lambdaArn", False, []),
        (
            {"targetConfiguration": {"mcp": {"lambda": {}}}},
            (),
            "targetConfiguration.mcp.lambda.lambdaArn",
            False,
            ["value_missing"],
        ),
    ],
    ids=[
        "missing",
        "optional",
        "list-withheld",
        "null-item",
        "withheld",
        "missing-top",
        "no-block",
        "missing-in-block",
    ],
)
def test_each_value_a_read_is_derived_from_is_a_value_or_why_it_is_not_known(
    data: Json, withheld: tuple[str, ...], path: str, optional: bool, expected: list[str]
) -> None:
    found = [
        value if isinstance(value, str) else value.reason
        for value in aws._values_at(data, frozenset(withheld), path, optional)
    ]
    assert found == expected


# -- A value that was not collected never adds a finding about another resource ----------------

BILLING = "aws_bedrockagentcore_agent_runtime.billing_agent"
SUPPORT = "aws_bedrockagentcore_agent_runtime.support_agent"
BILLING_MEMORY_ID = "billing_memory-AbCdEf1234"
MEMORY_NAME = Position("shared_wildcard_role", cases.AC, "GetMemory", "memory.name")


def paths_of(found: set[FindingAt]) -> set[FindingAt]:
    """The path findings, each with its certainty and severity."""
    return {finding for finding in found if finding[0][2]}


BILLING_MEMORY = "aws_bedrockagentcore_memory.billing_memory_AbCdEf1234"
SUPPORT_MEMORY = "aws_bedrockagentcore_memory.support_memory_GhIjKl5678"


def paths_held_but_doubted(
    report: ThreatReport, before: set[FindingAt], doubted: set[tuple[str, str]]
) -> None:
    """The path findings of ``before`` and no other, none surer or more severe, and those
    from an agent to a target of ``doubted`` (agent, target) and only those changed: each
    conditional under a ``not_own`` assumption that says that a value of the agent and
    the name of the target were not collected (``access.UnreadConfiguration``). A value
    of an agent's environment that the collector withheld could be a name it did not
    collect."""
    after = paths_of(certain(report))
    expected = paths_of(before)
    assert {key for key, _ in after} == {key for key, _ in expected}
    assert not risen(expected, after)
    assert {(key[2], key[3]) for key, _ in after - expected} == doubted
    for threat in report.threats:
        if (
            threat.agent_path is None
            or (threat.agent_path.entry, threat.agent_path.target) not in doubted
        ):
            continue
        assert threat.agent_path.certainty.value == "conditional"
        (assumption,) = (
            a for a in threat.agent_path.hops[-1].assumptions if a.kind.value == "not_own"
        )
        assert "was not collected" in assumption.text, assumption.text
        assert f"neither was the name of {threat.agent_path.target}" in assumption.text


def own(report: ThreatReport, agent: str, target: str) -> bool:
    (radius,) = (r for r in report.agent_blast_radius if r.agent == agent)
    rows = {row.own for row in radius.reach if row.target == target}
    assert len(rows) == 1, rows
    return rows.pop()


def test_a_denied_read_of_one_agent_s_memory_changes_nothing_about_the_other_s(
    monkeypatch: pytest.MonkeyPatch, directories: tuple[Path, Path]
) -> None:
    """Review V3, blocker: with ``GetMemory`` of the billing memory denied, the scan
    reported the support agent reaching its own memory, which its environment names by
    its id, as a definite path. Now every finding is the complete snapshot's, the
    support memory is the support agent's own, and the gap names the billing memory. The
    support agent's path to the billing memory is conditional: a value of its environment
    that was withheld could be the billing memory's name, which was not collected."""
    out, scans = directories
    _, before_certain, _ = baseline(monkeypatch, out, scans, "shared_wildcard_role")

    def denied() -> cases.Recorder:
        recorder = cases.shared_wildcard_role()
        recorder.calls = [
            call
            for call in recorder.calls
            if not (
                call.operation == "GetMemory"
                and call.parameters.get("memoryId") == BILLING_MEMORY_ID
            )
        ]
        recorder.failed(
            "denied", "AccessDeniedException", cases.AC, "GetMemory", memoryId=BILLING_MEMORY_ID
        )
        return recorder

    monkeypatch.setitem(cases.CASES, "memory_denied", denied)
    run = collect(monkeypatch, out, "memory_denied", None)
    report, _ = scan(run.raw, scans)
    assert not run.complete and report.incomplete
    # Every path is the complete snapshot's, the support agent's path to the billing
    # memory, whose name was not collected, conditional; and only the rules on the
    # billing memory's configuration, which was not read, are gone
    paths_held_but_doubted(report, before_certain, {(SUPPORT, BILLING_MEMORY)})
    assert certain(report) - paths_of(certain(report)) <= before_certain
    support_memory = "aws_bedrockagentcore_memory.support_memory_GhIjKl5678"
    billing_memory = "aws_bedrockagentcore_memory.billing_memory_AbCdEf1234"
    assert own(report, SUPPORT, support_memory) is True
    assert own(report, BILLING, billing_memory) is True
    assert own(report, SUPPORT, billing_memory) is False
    assert {address for address, _ in gaps(report)} == {billing_memory}


def test_two_memories_whose_names_are_not_collected_are_each_their_agent_s_own(
    monkeypatch: pytest.MonkeyPatch, directories: tuple[Path, Path]
) -> None:
    out, scans = directories
    _, before_certain, _ = baseline(monkeypatch, out, scans, "shared_wildcard_role")
    run = collect(monkeypatch, out, "shared_wildcard_role", None, WithholdEvery(MEMORY_NAME))
    report, parsed = scan(run.raw, scans)
    names = [
        resource.resolution.resolved.get("name")
        for resource in parsed.resources
        if resource.resource_type == "aws_bedrockagentcore_memory"
    ]
    assert len(names) == 2 and not any(isinstance(name, str) for name in names), names
    assert not run.complete and report.incomplete
    paths_held_but_doubted(
        report, before_certain, {(SUPPORT, BILLING_MEMORY), (BILLING, SUPPORT_MEMORY)}
    )
    assert certain(report) - paths_of(certain(report)) == before_certain - paths_of(before_certain)
    assert own(report, SUPPORT, SUPPORT_MEMORY)
    assert own(report, BILLING, BILLING_MEMORY)


def test_a_memory_whose_name_is_not_collected_beside_a_secret_a_value_names(
    monkeypatch: pytest.MonkeyPatch, directories: tuple[Path, Path]
) -> None:
    """The billing agent's environment holds the secret's ARN, and the memories' names
    are not collected: the secret is still the billing agent's own, and nothing about
    either agent's findings changes but that each path to a memory that is not the agent's
    own is conditional, as a withheld value of its environment could be that memory's
    name."""
    out, scans = directories
    secret = cases.secret_arn(*cases.WAREHOUSE)
    monkeypatch.setitem(
        cases.CASES,
        "secret_named",
        functools.partial(cases.shared_wildcard_role, billing_memory=secret),
    )
    with monkeypatch.context() as patch:
        whole = collect(patch, out, "secret_named", None)
    complete, _ = scan(whole.raw, scans)
    address = "aws_secretsmanager_secret.analytics_warehouse_credentials"
    assert own(complete, BILLING, address) is True
    assert own(complete, SUPPORT, address) is False
    run = collect(
        monkeypatch,
        out,
        "secret_named",
        None,
        WithholdEvery(replace(MEMORY_NAME, case="secret_named")),
    )
    report, _ = scan(run.raw, scans)
    assert not run.complete and report.incomplete
    before = certain(complete)
    # The billing agent's environment names no memory here, so its own is not its own
    paths_held_but_doubted(
        report,
        before,
        {(SUPPORT, BILLING_MEMORY), (BILLING, SUPPORT_MEMORY), (BILLING, BILLING_MEMORY)},
    )
    assert certain(report) - paths_of(certain(report)) == before - paths_of(before)
    assert own(report, BILLING, address) is True


def test_a_finding_that_is_surer_or_more_severe_is_risen() -> None:
    key: Finding = ("RULE", "a", "e", "t", ())
    other: Finding = ("RULE", "b", "e", "t", ())
    before = {(key, "conditional Severity.MEDIUM"), (other, "definite Severity.HIGH")}
    assert risen(before, before) == []
    assert risen(before, {(key, "definite Severity.MEDIUM")}) == [
        (key, "conditional Severity.MEDIUM", "definite Severity.MEDIUM")
    ]
    assert risen(before, {(key, "conditional Severity.HIGH")})
    assert risen(before, {(other, "conditional Severity.MEDIUM")}) == []
    # A finding that is new is gained, not risen
    assert risen(before, {(("NEW", "c", "", "", ()), "definite Severity.CRITICAL")}) == []
