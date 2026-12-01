"""What the entry for the settings a snapshot never holds says of each rule (ACCESS-14, K-2).

An entry names a rule as not evaluated only when every way the rule can fire needs a
setting the collector does not read; a rule that can also fire on what was collected,
as ``S3_PUBLIC_ACCESS`` can on a bucket's policy, is named as evaluated on the collected
values only. Both lists are derived from the conditions of the rules
(``engine.rules.matcher.can_hold_without``), and the sentence says nothing of a list
that is empty.

The values of an environment map that the collector withholds by design, but where one
equals the name, the id or the ARN of a resource of a kind an agent can own that it
collected, are said of the same
entry, with the rules that read them, directly or through a derived fact, as evaluated
on the collected values only: a value the snapshot holds can make such a rule fire
(COLLECTOR-FIX-11, L-2).
"""

from __future__ import annotations

import json
from pathlib import Path

from threatcode.agentcore import unread_settings as access_phase
from threatcode.agentcore.unread_settings import UnreadSettings
from threatcode.engine.hybrid import HybridEngine
from threatcode.formatters.markdown import format_markdown
from threatcode.ir.graph import InfraGraph
from threatcode.models.report import NotEvaluableReason
from threatcode.parsers import detect_and_parse

SNAPSHOTS = Path(__file__).resolve().parents[1] / "fixtures" / "agentcore_snapshot"
# 1.0.0's S3 rules read facts its enrichment derives from a configuration only
# (derived.<fact>), which it never derives for a snapshot: on the branch before the port they
# read the bucket's attributes, and S3_PUBLIC_ACCESS fired on a collected policy
S3 = (
    "the facts of S3 buckets that ThreatCode derives from a configuration (derived.acl, "
    "derived.allows_any_principal, derived.logging_enabled, derived.public_access_block, "
    "derived.sse_algorithm, derived.versioning_enabled) are not derived for a snapshot, which "
    "holds what AWS answered, so the rules on them were not evaluated: S3_NO_ENCRYPTION, "
    "S3_NO_LOGGING, S3_NO_VERSIONING, S3_PUBLIC_ACCESS"
)
LAMBDA = (
    "the settings of Lambda functions (vpc_config) are not in a snapshot, because the "
    "collector does not read them and the facts of Lambda functions that ThreatCode derives "
    "from a configuration (derived.role_attached_policy_arns, derived.role_policy_statements) "
    "are not derived for a snapshot, which holds what AWS answered, so the rules on them were "
    "not evaluated: LAMBDA_NO_VPC, LAMBDA_OVERPERMISSIVE_ROLE"
)
RUNTIMES = (
    "the values of the environment variables of AgentCore runtimes (environment_variables) "
    "are in a snapshot only where one equals the name, the id or the ARN of a resource of a "
    "kind an agent can own, collected in the same run, because the collector withholds every "
    "other value by design, so the rules on them were evaluated on the collected values only: "
    "AGENTCORE_RUNTIME_SECRET_IN_ENV"
)


def test_the_lists_are_derived_from_the_rules() -> None:
    # 1.0.0's rule set, which differs from the branch's: its DynamoDB, Lambda, S3, Secrets
    # Manager, ECR and IAM rules, several of which read facts of its enrichment
    derived = {
        type_name: (unread.not_evaluated, unread.on_collected)
        for type_name, unread in access_phase.settings_not_collected().items()
        if unread.attributes or unread.facts
    }
    assert derived == {
        "aws_dynamodb_table": (("DYNAMODB_NO_ENCRYPTION", "DYNAMODB_NO_PITR"), ()),
        "aws_ecr_repository": (
            ("ECR_MUTABLE_TAGS", "ECR_NO_SCAN_ON_PUSH", "ECR_PUBLIC_POLICY"),
            (),
        ),
        "aws_iam_policy": (
            ("IAM_PASSROLE_WILDCARD", "IAM_SERVICE_WILDCARD", "IAM_WILDCARD_ACTION"),
            (),
        ),
        "aws_iam_role": (
            (
                "IAM_ADMIN_POLICY_ATTACHED",
                "IAM_OVERPERMISSIVE_ROLE",
                "IAM_PASSROLE_WILDCARD",
                "IAM_SERVICE_WILDCARD",
                "IAM_WILDCARD_ACTION",
            ),
            (),
        ),
        "aws_lambda_function": (("LAMBDA_NO_VPC", "LAMBDA_OVERPERMISSIVE_ROLE"), ()),
        "aws_s3_bucket": (
            ("S3_NO_ENCRYPTION", "S3_NO_LOGGING", "S3_NO_VERSIONING", "S3_PUBLIC_ACCESS"),
            (),
        ),
        "aws_secretsmanager_secret": (("SM_NO_ROTATION",), ()),
    }
    withheld = {
        type_name: (unread.withheld, unread.on_withheld)
        for type_name, unread in access_phase.settings_not_collected().items()
        if unread.withheld
    }
    assert withheld == {
        "aws_bedrockagentcore_agent_runtime": (
            ("environment_variables",),
            ("AGENTCORE_RUNTIME_SECRET_IN_ENV",),
        ),
        "aws_bedrockagentcore_harness": (
            ("environment_variables",),
            ("AGENTCORE_RUNTIME_SECRET_IN_ENV",),
        ),
    }
    for unread in access_phase.settings_not_collected().values():
        assert unread.rules == tuple(
            sorted({*unread.not_evaluated, *unread.on_collected, *unread.on_withheld})
        )


def test_no_rule_on_a_withheld_value_is_said_not_to_be_evaluated() -> None:
    """A rule that reads a withheld environment value, directly or through a fact, can fire
    on a value the snapshot holds, so it is in neither list of the settings never read."""
    for unread in access_phase.settings_not_collected().values():
        assert not set(unread.on_withheld) & set(unread.not_evaluated)


def test_the_sentence_says_both_lists_and_nothing_of_an_empty_one() -> None:
    settings = access_phase.settings_not_collected()
    assert settings["aws_s3_bucket"].detail == S3
    assert settings["aws_lambda_function"].detail == LAMBDA
    assert settings["aws_bedrockagentcore_agent_runtime"].detail == RUNTIMES
    both = UnreadSettings("Things", ("a",), ("RULE_A",), (), ("b",), ("RULE_B",))
    assert both.detail == (
        "the settings of Things (a) are not in a snapshot, because the collector does not read "
        "them, so the rules on them were not evaluated: RULE_A; and the values of the "
        "environment variables of Things (b) are in a snapshot only where one equals the name, "
        "the id or the ARN of a resource of a kind an agent can own, collected in the same "
        "run, because the collector withholds every other value by design, so the rules on "
        "them were evaluated on the collected values only: RULE_B"
    )
    assert both.rules == ("RULE_A", "RULE_B")
    alone = UnreadSettings("Things", ("a",), (), ("RULE_A", "RULE_B"))
    assert alone.detail == (
        "the settings of Things (a) are not in a snapshot, because the collector does not read "
        "them, so the rules on them that can also fire on collected settings were evaluated on "
        "the collected values only: RULE_A, RULE_B"
    )
    assert "were not evaluated:" not in alone.detail


def test_the_entry_in_json_and_markdown_and_the_rule_that_no_longer_fires(
    tmp_path: Path,
) -> None:
    """The archive bucket's policy, which the snapshot holds, also lets anyone in. 1.0.0's
    S3_PUBLIC_ACCESS reads the fact its enrichment derives from a configuration, never
    derived for a snapshot, so it does not fire, and the entry says it was not evaluated
    (on the branch before the port it fired on the collected policy)."""
    data = json.loads((SNAPSHOTS / "resource_policy_deny" / "snapshot.json").read_text())
    (call,) = [
        call
        for call in data["calls"]
        if call["operation"] == "GetBucketPolicy"
        and call["parameters"] == {"Bucket": "agentcore-fixture-archive"}
    ]
    (page,) = call["result"]["pages"]
    page["data"]["Policy"]["Statement"].append(
        {"Effect": "Allow", "Principal": "*", "Action": "s3:GetObject", "Resource": "*"}
    )
    path = tmp_path / "snapshot.json"
    path.write_text(json.dumps(data))
    graph = InfraGraph.from_parsed(detect_and_parse(str(path)))
    report = HybridEngine().analyze(graph, input_file="snapshot.json")
    assert not [threat for threat in report.threats if threat.rule_id == "S3_PUBLIC_ACCESS"]
    (entry,) = [
        entry
        for entry in report.to_dict()["not_evaluable"]
        if entry["reason"] == NotEvaluableReason.SETTINGS_NOT_COLLECTED.value
        and entry["address"] == "S3 buckets"
    ]
    assert entry["detail"] == S3
    escaped = S3.replace("(", "\\(").replace(")", "\\)")
    (row,) = [line for line in format_markdown(report).splitlines() if "| `S3 buckets` |" in line]
    assert row.endswith(f"| settings not collected | {escaped} |")
