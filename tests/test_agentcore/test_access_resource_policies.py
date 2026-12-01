"""The resource policy of a bucket, a secret, a repository or a table can take reach away.

The fixture ``resource_policy_deny`` holds the four kinds in all three forms, and
``test_fixture_paths.py`` holds its scans to its intent. The tests here change it in
the ways the intent does not cover, each through the whole engine:

- a policy that cannot be read: the paths through it are conditional and name it, the
  roles that take them are listed as not evaluated, and ``scan`` ends with code 3, in
  the JSON template, the YAML template and the plan;
- a Deny that is about something else (another action, the bucket and not its objects,
  another role) leaves a path definite, and one that may apply makes it conditional and
  names the statement;
- a policy whose attachment the input does not settle, or that exists only under a
  condition, makes a path conditional when it would deny, and changes nothing when it
  would not;
- a policy written on the target itself in a plan is read when the configuration
  assigns it, and a value the provider computes is no policy of the input;
- a policy the input does not show is a policy that may deny: a value the
  configuration assigns and the plan leaves unknown, a parameter of a template, and the
  computed policy of a resource that exists already make the path conditional and
  name the policy; only a position the input shows to be empty is no policy.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from tests.test_agentcore.scope_support import only_scope
from tests.test_agentcore.test_access_unread import (
    PLAN,
    TEMPLATE,
    changed,
    load,
    planned,
    prop,
    scan,
)
from tests.test_agentcore.test_normalize_support import FIXTURES
from threatcode.agentcore import access_adapters, capabilities
from threatcode.cli import cli
from threatcode.engine.hybrid import HybridEngine
from threatcode.ir.graph import InfraGraph
from threatcode.models.report import NotEvaluableKind, NotEvaluableReason, ThreatReport
from threatcode.models.threat import AgentPath, AssumptionKind, ReachCertainty
from threatcode.parsers import detect_and_parse
from threatcode.pipeline import EXIT_USAGE

# 1.0.0 exits 2 for an input error; step 10 makes a scan the analysis left incomplete
# exit with it
EXIT_INCOMPLETE_SCAN = EXIT_USAGE

FIXTURE = "resource_policy_deny"
YAML = "template.yml"

ANALYST = "AnalystAgentRuntime2A7C5E91"
REPORTER = "ReporterAgentRuntime6E3B0D48"
ANALYST_ROLE = "AnalystAgentRole4C2E9A17"
REPORTER_ROLE = "ReporterAgentRole8B1D3F60"
IMAGES = "SharedImagesRepository4D7E1A93"
ARCHIVE = "ArchiveBucket5C9D1E27"
ARCHIVE_POLICY = "ArchiveBucketPolicy0A4F7B62"
REPORTS = "ReportsBucketE2B8C4D6"
PAYROLL = "PayrollCredentials7B2F4D19"
PAYROLL_POLICY = "PayrollCredentialsPolicy1E6A8C33"
SEALED = "SealedCredentials9D4A2B71"
SEALED_POLICY = "SealedCredentialsPolicy3F8E6C05"
SECRET = "aws_secretsmanager_secret.payroll"
PLAN_REPORTER = "aws_bedrockagentcore_agent_runtime.reporter"

# A document AWS refuses: an Effect it does not know
REFUSED = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Effect": "Sometimes",
            "Principal": "*",
            "Action": ["ecr:BatchGetImage", "ecr:GetDownloadUrlForLayer"],
        }
    ],
}
UNREADABLE = NotEvaluableReason.POLICY_UNREADABLE
DEFINITE = ReachCertainty.DEFINITE.value
CONDITIONAL = ReachCertainty.CONDITIONAL.value


@pytest.fixture(scope="module")
def engine() -> HybridEngine:
    return HybridEngine()


@pytest.fixture(scope="module")
def as_it_stands(engine: HybridEngine) -> ThreatReport:
    return scan(engine, load(FIXTURE, TEMPLATE), TEMPLATE)


def paths(report: ThreatReport) -> dict[tuple[str, str], AgentPath]:
    return {
        (threat.agent_path.entry, threat.agent_path.target): threat.agent_path
        for threat in report.threats
        if threat.agent_path is not None
    }


def rests_on(path: AgentPath) -> set[tuple[AssumptionKind, str]]:
    return {(entry.kind, entry.subject) for hop in path.hops for entry in hop.assumptions}


def run(capsys: pytest.CaptureFixture[str], path: Path) -> tuple[int, dict[str, Any]]:
    code = 0
    try:
        # Without standalone mode click returns the code ctx.exit was given
        returned = cli.main(
            args=["scan", str(path), "--no-llm", "-f", "json"],
            prog_name="threatcode",
            standalone_mode=False,
        )
        code = returned if isinstance(returned, int) else 0
    except SystemExit as exit_:
        code = exit_.code if isinstance(exit_.code, int) else 1
    out = capsys.readouterr().out
    report: dict[str, Any] = json.loads(out)
    return code, report


# -- A policy that cannot be read --------------------------------------------------------------


def _yaml_refused(text: str) -> str:
    """The YAML twin with the repository's policy replaced by one AWS refuses."""
    start = text.index("      RepositoryPolicyText:\n")
    end = text.index("\n\n", start)
    return (
        text[:start] + f"      RepositoryPolicyText: {json.dumps(json.dumps(REFUSED))}" + text[end:]
    )


FORMS = {
    "json": (TEMPLATE, "SharedImagesRepository4D7E1A93#RepositoryPolicyText"),
    "yaml": (YAML, "ImagesRepository#RepositoryPolicyText"),
    "terraform": (PLAN, "aws_ecr_repository_policy.images#policy"),
}


def _refused_file(form: str, tmp_path: Path) -> Path:
    file, _ = FORMS[form]
    path = tmp_path / file
    if form == "yaml":
        text = (FIXTURES / FIXTURE / YAML).read_text(encoding="utf-8")
        path.write_text(_yaml_refused(text), encoding="utf-8")
        return path
    if form == "json":
        edit = prop(IMAGES, "RepositoryPolicyText", value=REFUSED)
    else:
        edit = planned("aws_ecr_repository_policy.images", "policy", value=json.dumps(REFUSED))
    path.write_text(json.dumps(changed(FIXTURE, file, edit)), encoding="utf-8")
    return path


@pytest.mark.parametrize("form", sorted(FORMS))
class TestARepositoryPolicyThatCannotBeRead:
    def test_the_scan_is_incomplete_and_names_both_roles_and_the_policy(
        self, form: str, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        code, report = run(capsys, _refused_file(form, tmp_path))

        assert code == EXIT_INCOMPLETE_SCAN
        listed = report["not_evaluable"]
        assert len(listed) == 2
        _, label = FORMS[form]
        for entry in listed:
            assert entry["reason"] == UNREADABLE.value
            assert entry["kind"] == NotEvaluableKind.ROLE.value
            assert (
                f"the resource policy {label} is in the input and cannot be read"
                in (entry["detail"])
            )
            assert "image.pull" in entry["detail"]

    def test_the_paths_to_the_repository_are_conditional_and_name_the_policy(
        self, form: str, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        _, report = run(capsys, _refused_file(form, tmp_path))
        _, label = FORMS[form]

        pulls = [
            threat["agent_path"]
            for threat in report["threats"]
            if threat.get("agent_path") and threat["agent_path"]["capability"] == "image.pull"
        ]
        assert len(pulls) == 2
        for path in pulls:
            assert path["certainty"] == CONDITIONAL
            subjects = {entry["subject"] for hop in path["hops"] for entry in hop["assumptions"]}
            assert label in subjects


@pytest.mark.parametrize(
    "value",
    ["this is not json", 5, [1, 2], {"Version": "2012-10-17", "Statement": "everything"}],
    ids=["text", "number", "list", "no statements"],
)
def test_a_secret_policy_that_cannot_be_read_leaves_the_path_and_lists_the_role(
    engine: HybridEngine, value: object
) -> None:
    edit = prop(PAYROLL_POLICY, "ResourcePolicy", value=value)
    report = scan(engine, changed(FIXTURE, TEMPLATE, edit), TEMPLATE)

    found = paths(report)
    for entry in (ANALYST, REPORTER):
        assert found[(entry, PAYROLL)].certainty is ReachCertainty.CONDITIONAL
        assert rests_on(found[(entry, PAYROLL)]) == {
            (AssumptionKind.LIMITED_BY, f"{PAYROLL_POLICY}#ResourcePolicy")
        }
    assert {(gap.address, gap.reason) for gap in report.not_evaluable} == {
        (ANALYST_ROLE, UNREADABLE),
        (REPORTER_ROLE, UNREADABLE),
    }
    assert report.incomplete


# -- What a Deny is about ----------------------------------------------------------------------


def _policy_reasons(path: AgentPath) -> set[tuple[AssumptionKind, str]]:
    """What a path rests on beyond the further actions, which a Deny of them reaches too.

    A Deny that may apply to every action of the bucket may take the further actions
    away as well, and each is then named as an open point of its own; that is checked
    by the tests of the further actions, and these are about the policy.
    """
    return {reason for reason in rests_on(path) if not reason[1].startswith("call-without-")}


def _with_further(data: dict[str, Any]) -> None:
    """Both roles hold what the service reference lists beside the reads, as well.

    ``capabilities.FURTHER_ACTIONS``: without them a read of the fixture is conditional
    whatever the resource policy says, and these tests are about the resource policy.
    """
    further = [
        item.further
        for action in ("s3:GetObject", "dynamodb:GetItem")
        for item in capabilities.second_permissions(action)
    ]
    for address in (ANALYST_ROLE, REPORTER_ROLE):
        for policy in data["Resources"][address]["Properties"]["Policies"]:
            for statement in policy["PolicyDocument"]["Statement"]:
                if statement.get("Sid") == "ReadAnyData":
                    statement["Action"] = [*statement["Action"], *further]


def _deny(**statement: Any) -> dict[str, Any]:
    return {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Deny", "Principal": "*", **statement}],
    }


def _archive(engine: HybridEngine, document: dict[str, Any]) -> dict[tuple[str, str], AgentPath]:
    edit = prop(ARCHIVE_POLICY, "PolicyDocument", value=document)
    return paths(scan(engine, changed(FIXTURE, TEMPLATE, _with_further, edit), TEMPLATE))


BUCKET_ARN = {"Fn::GetAtt": [ARCHIVE, "Arn"]}
OBJECTS = {"Fn::Join": ["", [BUCKET_ARN, "/*"]]}


class TestWhatADenyIsAbout:
    def test_a_deny_for_everyone_on_the_objects_closes_the_path(self, engine: HybridEngine) -> None:
        found = _archive(engine, _deny(Action="s3:GetObject", Resource=OBJECTS))

        assert (ANALYST, ARCHIVE) not in found
        assert (REPORTER, ARCHIVE) not in found

    def test_a_deny_on_the_bucket_and_not_its_objects_leaves_the_read(
        self, engine: HybridEngine
    ) -> None:
        found = _archive(engine, _deny(Action="s3:*", Resource=BUCKET_ARN))

        for entry in (ANALYST, REPORTER):
            assert found[(entry, ARCHIVE)].certainty is ReachCertainty.DEFINITE

    def test_a_deny_of_another_action_leaves_the_read(self, engine: HybridEngine) -> None:
        found = _archive(engine, _deny(Action="s3:DeleteObject", Resource=OBJECTS))

        for entry in (ANALYST, REPORTER):
            assert found[(entry, ARCHIVE)].certainty is ReachCertainty.DEFINITE

    def test_a_deny_under_a_condition_names_its_statement(self, as_it_stands: ThreatReport) -> None:
        for entry in (ANALYST, REPORTER):
            path = paths(as_it_stands)[(entry, ARCHIVE)]
            assert path.certainty is ReachCertainty.CONDITIONAL
            assert _policy_reasons(path) == {
                (AssumptionKind.LIMITED_BY, f"{ARCHIVE_POLICY}#PolicyDocument.Statement.0")
            }

    def test_a_deny_for_one_role_is_no_doubt_about_another_with_another_name(
        self, as_it_stands: ThreatReport
    ) -> None:
        found = paths(as_it_stands)
        assert (ANALYST, PAYROLL) not in found
        assert found[(REPORTER, PAYROLL)].certainty is ReachCertainty.DEFINITE

    def test_without_names_the_two_roles_cannot_be_told_apart(self, engine: HybridEngine) -> None:
        """Two ARNs AWS makes are not known to differ: the other role's path is not definite."""
        data = changed(FIXTURE, TEMPLATE, _with_further)
        for role in (ANALYST_ROLE, REPORTER_ROLE):
            del data["Resources"][role]["Properties"]["RoleName"]

        found = paths(scan(engine, data, TEMPLATE))

        assert (ANALYST, PAYROLL) not in found
        assert found[(REPORTER, PAYROLL)].certainty is ReachCertainty.CONDITIONAL
        assert _policy_reasons(found[(REPORTER, PAYROLL)]) == {
            (AssumptionKind.LIMITED_BY, f"{PAYROLL_POLICY}#ResourcePolicy.Statement.0")
        }

    def test_a_pin_that_lets_one_role_in_keeps_the_other_out(self, engine: HybridEngine) -> None:
        pin = {"ArnNotEquals": {"aws:PrincipalArn": {"Fn::GetAtt": [REPORTER_ROLE, "Arn"]}}}
        document = _deny(Action="secretsmanager:*", Resource="*", Condition=pin)
        edit = prop(SEALED_POLICY, "ResourcePolicy", value=document)

        found = paths(scan(engine, changed(FIXTURE, TEMPLATE, _with_further, edit), TEMPLATE))

        assert (ANALYST, SEALED) not in found
        assert found[(REPORTER, SEALED)].certainty is ReachCertainty.DEFINITE


# -- A Deny that applies only to requests not sent over TLS -----------------------------------


def _tls(operator: str = "Bool", value: object = "false", **more: Any) -> dict[str, Any]:
    """The statement CDK's ``enforceSSL`` writes, with the condition as given."""
    return {
        "Sid": "AllowSSLRequestsOnly",
        "Action": "s3:*",
        "Condition": {operator: {"aws:SecureTransport": value}, **more},
        "Effect": "Deny",
        "Principal": {"AWS": "*"},
        "Resource": [BUCKET_ARN, OBJECTS],
    }


def _policy(*statements: dict[str, Any]) -> dict[str, Any]:
    return {"Version": "2012-10-17", "Statement": list(statements)}


WITHOUT_TLS = "applies only to requests that are not sent over TLS, which the caller avoids"


def _set_aside(path: AgentPath) -> list[tuple[str, int, str]]:
    return [
        (entry.policy, entry.statement_index, entry.text)
        for hop in path.hops
        for entry in hop.set_aside
    ]


class TestADenyThatAppliesOnlyWithoutTls:
    """The caller sends its requests over TLS: such a Deny takes nothing away.

    AWS's recorded answers (tests/fixtures/iam_oracle, stream IAM-4) allow a request
    sent over TLS under this Deny: secure-transport-bucket-bool-true,
    secure-transport-bucket-bool-if-exists-true and
    secure-transport-bucket-bool-json-false-true; the same Deny denies a request sent
    without TLS (the -false cases). The inverted Deny denies one sent over TLS
    (secure-transport-bucket-bool-inverted-true), which is why it may apply here. In an
    identity policy the same Deny is left to the evaluator
    (secure-transport-identity-bool-true, -false, -none).
    """

    @pytest.mark.parametrize(
        ("operator", "value"),
        [
            ("Bool", "false"),  # exactly as CDK's enforceSSL writes it
            ("Bool", False),
            ("Bool", "False"),
            ("BoolIfExists", "false"),
        ],
        ids=["enforce-ssl", "boolean", "capitalized", "if-exists"],
    )
    def test_it_is_set_aside_and_named(
        self, engine: HybridEngine, operator: str, value: object
    ) -> None:
        found = _archive(engine, _policy(_tls(operator, value)))

        for entry in (ANALYST, REPORTER):
            path = found[(entry, ARCHIVE)]
            assert path.certainty is ReachCertainty.DEFINITE
            assert _policy_reasons(path) == set()
            ((policy, index, text),) = _set_aside(path)
            assert (policy, index) == (f"{ARCHIVE_POLICY}#PolicyDocument", 0)
            assert WITHOUT_TLS in text

    @pytest.mark.parametrize(
        "statement",
        [
            # Not every service accepts a request without TLS: this one may apply
            _tls(value="true"),
            _tls(value=["false", "true"]),
            _tls(**{"StringNotEquals": {"aws:SourceVpce": "vpce-0a1b2c3d4e5f60718"}}),
            {
                **_tls(),
                "Condition": {
                    "Bool": {"aws:SecureTransport": "false", "aws:ViaAWSService": "false"}
                },
            },
            {**_tls(), "Condition": {"ForAnyValue:Bool": {"aws:SecureTransport": "false"}}},
            {**_tls(), "Condition": {"Null": {"aws:SecureTransport": "false"}}},
        ],
        ids=["true", "two-values", "second-operator", "second-key", "qualifier", "null"],
    )
    def test_any_other_shape_may_apply(
        self, engine: HybridEngine, statement: dict[str, Any]
    ) -> None:
        found = _archive(engine, _policy(statement))

        for entry in (ANALYST, REPORTER):
            path = found[(entry, ARCHIVE)]
            assert path.certainty is ReachCertainty.CONDITIONAL
            assert _policy_reasons(path) == {
                (AssumptionKind.LIMITED_BY, f"{ARCHIVE_POLICY}#PolicyDocument.Statement.0")
            }
            assert _set_aside(path) == []

    def test_a_plain_deny_beside_it_still_denies(self, engine: HybridEngine) -> None:
        plain = {
            "Effect": "Deny",
            "Principal": {"AWS": {"Fn::GetAtt": [ANALYST_ROLE, "Arn"]}},
            "Action": "s3:GetObject",
            "Resource": OBJECTS,
        }
        found = _archive(engine, _policy(_tls(), plain))

        assert (ANALYST, ARCHIVE) not in found
        path = found[(REPORTER, ARCHIVE)]
        assert path.certainty is ReachCertainty.DEFINITE
        assert [index for _, index, _ in _set_aside(path)] == [0]

    def test_on_a_secret(self, engine: HybridEngine) -> None:
        statement = {
            "Effect": "Deny",
            "Principal": "*",
            "Action": "secretsmanager:*",
            "Resource": "*",
            "Condition": {"Bool": {"aws:SecureTransport": "false"}},
        }
        edit = prop(SEALED_POLICY, "ResourcePolicy", value=_policy(statement))

        found = paths(scan(engine, changed(FIXTURE, TEMPLATE, _with_further, edit), TEMPLATE))

        for entry in (ANALYST, REPORTER):
            path = found[(entry, SEALED)]
            assert path.certainty is ReachCertainty.DEFINITE
            assert [(policy, index) for policy, index, _ in _set_aside(path)] == [
                (f"{SEALED_POLICY}#ResourcePolicy", 0)
            ]

    def test_on_a_repository_beside_an_allow(self, engine: HybridEngine) -> None:
        data = changed(FIXTURE, TEMPLATE, _with_further)
        document = data["Resources"][IMAGES]["Properties"]["RepositoryPolicyText"]
        document["Statement"].append(
            {
                "Effect": "Deny",
                "Principal": "*",
                "Action": "ecr:*",
                "Condition": {"Bool": {"aws:SecureTransport": "false"}},
            }
        )

        found = paths(scan(engine, data, TEMPLATE))

        for entry in (ANALYST, REPORTER):
            path = found[(entry, IMAGES)]
            assert path.certainty is ReachCertainty.DEFINITE
            assert [index for _, index, _ in _set_aside(path)] == [1]

    def test_in_an_identity_policy_it_is_not_set_aside(self, engine: HybridEngine) -> None:
        """Only a resource policy is read this way; the role's own Deny may apply."""
        data = changed(FIXTURE, TEMPLATE, _with_further)
        statements = data["Resources"][ANALYST_ROLE]["Properties"]["Policies"][0]
        statements["PolicyDocument"]["Statement"].append(
            {
                "Effect": "Deny",
                "Action": "s3:GetObject",
                "Resource": "*",
                "Condition": {"Bool": {"aws:SecureTransport": "false"}},
            }
        )

        found = paths(scan(engine, data, TEMPLATE))

        assert found[(ANALYST, REPORTS)].certainty is ReachCertainty.CONDITIONAL
        assert found[(REPORTER, REPORTS)].certainty is ReachCertainty.DEFINITE

    def test_the_json_output_names_it(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        edit = prop(ARCHIVE_POLICY, "PolicyDocument", value=_policy(_tls()))
        path = tmp_path / TEMPLATE
        path.write_text(
            json.dumps(changed(FIXTURE, TEMPLATE, _with_further, edit)), encoding="utf-8"
        )

        _, report = run(capsys, path)

        hops = [
            hop
            for threat in report["threats"]
            if threat.get("agent_path") and threat["agent_path"]["target"] == ARCHIVE
            for hop in threat["agent_path"]["hops"]
        ]
        assert len(hops) == 2
        for hop in hops:
            assert hop["certainty"] == DEFINITE
            assert hop["assumptions"] == []
            (entry,) = hop["set_aside"]
            assert entry["statement_index"] == 0 and entry["sid"] == "AllowSSLRequestsOnly"
            assert WITHOUT_TLS in entry["text"]


# -- What a policy is attached to --------------------------------------------------------------


class TestWhatAPolicyIsAttachedTo:
    def test_a_policy_the_input_attaches_to_no_settled_bucket_may_be_on_each(
        self, engine: HybridEngine
    ) -> None:
        data = changed(
            FIXTURE, TEMPLATE, _with_further, prop(ARCHIVE_POLICY, "Bucket", value={"Ref": "Name"})
        )
        data["Parameters"]["Name"] = {"Type": "String"}
        document = _deny(Action="s3:*", Resource="*")
        data["Resources"][ARCHIVE_POLICY]["Properties"]["PolicyDocument"] = document

        found = paths(scan(engine, data, TEMPLATE))

        for entry in (ANALYST, REPORTER):
            for bucket in (ARCHIVE, REPORTS):
                path = found[(entry, bucket)]
                assert path.certainty is ReachCertainty.CONDITIONAL
                assert _policy_reasons(path) == {
                    (AssumptionKind.LIMITED_BY, f"{ARCHIVE_POLICY}#PolicyDocument")
                }
            # A bucket policy is no policy of a secret
            assert found[(REPORTER, PAYROLL)].certainty is ReachCertainty.DEFINITE

    def test_a_policy_on_a_bucket_named_by_another_name_is_about_that_bucket(
        self, engine: HybridEngine
    ) -> None:
        data = changed(
            FIXTURE, TEMPLATE, _with_further, prop(ARCHIVE_POLICY, "Bucket", value="someone-else")
        )
        document = _deny(Action="s3:*", Resource="*")
        data["Resources"][ARCHIVE_POLICY]["Properties"]["PolicyDocument"] = document

        found = paths(scan(engine, data, TEMPLATE))

        for entry in (ANALYST, REPORTER):
            assert found[(entry, ARCHIVE)].certainty is ReachCertainty.DEFINITE
            assert found[(entry, REPORTS)].certainty is ReachCertainty.DEFINITE

    def test_a_policy_named_by_the_text_of_the_bucket_name_is_attached(
        self, engine: HybridEngine
    ) -> None:
        edit = prop(ARCHIVE_POLICY, "Bucket", value="agentcore-fixture-reports")
        data = changed(FIXTURE, TEMPLATE, _with_further, edit)
        document = _deny(Action="s3:*", Resource="*")
        data["Resources"][ARCHIVE_POLICY]["Properties"]["PolicyDocument"] = document

        found = paths(scan(engine, data, TEMPLATE))

        for entry in (ANALYST, REPORTER):
            assert (entry, REPORTS) not in found
            assert found[(entry, ARCHIVE)].certainty is ReachCertainty.DEFINITE

    def test_a_policy_that_exists_under_a_condition_may_deny(self, engine: HybridEngine) -> None:
        data = changed(FIXTURE, TEMPLATE, _with_further)
        data["Conditions"] = {"Sealed": {"Fn::Equals": [{"Ref": "AWS::Region"}, "us-east-1"]}}
        data["Resources"][SEALED_POLICY]["Condition"] = "Sealed"

        found = paths(scan(engine, data, TEMPLATE))

        for entry in (ANALYST, REPORTER):
            path = found[(entry, SEALED)]
            assert path.certainty is ReachCertainty.CONDITIONAL
            assert (AssumptionKind.LIMITED_BY, f"{SEALED_POLICY}#ResourcePolicy") in rests_on(path)
            texts = [entry.text for hop in path.hops for entry in hop.assumptions]
            assert any("is created only when the condition Sealed" in text for text in texts)

    def test_a_policy_that_only_allows_changes_nothing(self, as_it_stands: ThreatReport) -> None:
        for entry in (ANALYST, REPORTER):
            path = paths(as_it_stands)[(entry, IMAGES)]
            assert path.certainty is ReachCertainty.DEFINITE


# -- A policy written on the target itself, in a plan ------------------------------------------


class TestAPolicyOnTheTargetInAPlan:
    def test_one_the_configuration_assigns_is_read(self, engine: HybridEngine) -> None:
        """The plan states the document as text, as for a literal argument."""
        document = json.dumps(_deny(Action="secretsmanager:*", Resource="*"))
        data = changed(FIXTURE, PLAN, planned(SECRET, "policy", value=document))
        for change in data["resource_changes"]:
            if change["address"] == SECRET:
                del change["change"]["after_unknown"]["policy"]

        found = paths(scan(engine, data, PLAN))

        assert (PLAN_REPORTER, SECRET) not in found
        assert (PLAN_REPORTER, "aws_s3_bucket.reports") in found

    def test_one_the_provider_computes_is_no_policy_of_the_input(self) -> None:
        graph = InfraGraph.from_parsed(detect_and_parse(FIXTURES / FIXTURE / PLAN))
        secret = only_scope(graph).nodes[SECRET]
        assert secret.attribute(("policy",)) is not None  # unknown until apply

        attached = access_adapters.resource_policies(only_scope(graph))

        labels = {policy.label for policy in attached.of(secret.id)}
        assert labels == {"aws_secretsmanager_secret_policy.payroll#policy"}
        assert attached.maybe_on(secret.id) == ()


# -- A policy the input does not show ----------------------------------------------------------

DEPLOYED = "deployed_stack"
LEDGER = "aws_secretsmanager_secret.ledger"
OPS = "aws_bedrockagentcore_agent_runtime.ops"
PLAN_REPORTS = "aws_s3_bucket.reports"


def computed(address: str, attribute: str) -> Any:
    """A plan attribute the provider computes, with no expression of the configuration."""

    def edit(data: dict[str, Any]) -> None:
        for resource in data["planned_values"]["root_module"]["resources"]:
            if resource["address"] == address:
                resource["values"].pop(attribute, None)
        for change in data["resource_changes"]:
            if change["address"] == address:
                for side in ("before", "after"):
                    if isinstance(change["change"].get(side), dict):
                        change["change"][side].pop(attribute, None)
                change["change"]["after_unknown"][attribute] = True

    return edit


def assigned(address: str, attribute: str, *references: str) -> Any:
    """A plan attribute the configuration assigns by an expression the plan does not hold."""

    def edit(data: dict[str, Any]) -> None:
        for resource in data["configuration"]["root_module"]["resources"]:
            if resource["address"] == address:
                resource["expressions"][attribute] = {"references": list(references)}

    return edit


class TestAPolicyTheInputDoesNotShow:
    """Unknown is never absent: a policy that is not known may deny (X-1)."""

    def test_a_position_the_input_shows_empty_is_no_policy(self, engine: HybridEngine) -> None:
        """A plan over deployed infrastructure states the secret's policy as empty text."""
        path = paths(scan(engine, load(DEPLOYED, PLAN), PLAN))[(OPS, LEDGER)]

        assert path.certainty is ReachCertainty.DEFINITE
        assert not rests_on(path)

    def test_the_computed_policy_of_a_resource_that_exists_may_deny(
        self, engine: HybridEngine
    ) -> None:
        """Its ARN is known, so the value the provider computes is the policy it has."""
        data = changed(DEPLOYED, PLAN, computed(LEDGER, "policy"))

        path = paths(scan(engine, data, PLAN))[(OPS, LEDGER)]

        assert path.certainty is ReachCertainty.CONDITIONAL
        assert (AssumptionKind.LIMITED_BY, f"{LEDGER}#policy") in rests_on(path)

    def test_a_policy_assigned_and_unknown_at_plan_time_may_deny(
        self, engine: HybridEngine
    ) -> None:
        reporter = (PLAN_REPORTER, PLAN_REPORTS)
        as_planned = paths(scan(engine, load(FIXTURE, PLAN), PLAN))[reporter]
        data = changed(
            FIXTURE,
            PLAN,
            assigned(PLAN_REPORTS, "policy", "aws_s3_bucket.archive.arn", "aws_s3_bucket.archive"),
        )

        path = paths(scan(engine, data, PLAN))[reporter]

        label = (AssumptionKind.LIMITED_BY, f"{PLAN_REPORTS}#policy")
        assert label not in rests_on(as_planned)  # created, and no expression sets it
        assert path.certainty is ReachCertainty.CONDITIONAL
        assert label in rests_on(path)

    def test_a_parameter_of_a_template_may_deny(self, engine: HybridEngine) -> None:
        data = changed(FIXTURE, TEMPLATE, prop(IMAGES, "RepositoryPolicyText", value={"Ref": "P"}))
        data.setdefault("Parameters", {})["P"] = {"Type": "String"}

        pulls = [
            path for path in paths(scan(engine, data, TEMPLATE)).values() if path.target == IMAGES
        ]

        assert len(pulls) == 2
        for path in pulls:
            assert path.certainty is ReachCertainty.CONDITIONAL
            assert f"{IMAGES}#RepositoryPolicyText" in {subject for _, subject in rests_on(path)}


def test_every_kind_of_target_in_the_fixture_carries_the_policy_the_input_attaches() -> None:
    """The reading of the graph, in each form: what each policy is attached to."""
    for file in (TEMPLATE, YAML, PLAN):
        graph = InfraGraph.from_parsed(detect_and_parse(FIXTURES / FIXTURE / file))
        attached = access_adapters.resource_policies(only_scope(graph))
        held = {
            address: sorted(policy.label.split("#")[0] for policy in found)
            for address, found in attached.by_target.items()
        }
        assert len(held) == 5, file
        assert all(len(labels) == 1 for labels in held.values())
        assert not attached.maybe
        assert not attached.unreadable
