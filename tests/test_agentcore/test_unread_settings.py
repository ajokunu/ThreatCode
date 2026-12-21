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

from click.testing import CliRunner

from threatcode.agentcore import unread_settings as access_phase
from threatcode.agentcore.unread_settings import UnreadSettings
from threatcode.cli import cli
from threatcode.engine.hybrid import HybridEngine
from threatcode.formatters._utils import md_inline
from threatcode.ir.graph import InfraGraph
from threatcode.models.report import NotEvaluableReason
from threatcode.parsers import detect_and_parse
from threatcode.values import is_unknown

SNAPSHOTS = Path(__file__).resolve().parents[1] / "fixtures" / "agentcore_snapshot"
# 1.0.0's S3 rules read facts of its enrichment (derived.<fact>) that rest on the settings the
# collector does not read, and its S3_PUBLIC_ACCESS also reads the public access block, a
# resource of its own that the collector does not read either: so it is not evaluated, where on
# the branch before the port it did not read the block and fired on a collected policy
S3 = (
    "the settings of S3 buckets (acl, logging, server_side_encryption_configuration, "
    "versioning) are not in a snapshot, because the collector does not read them and the facts "
    "of S3 buckets that ThreatCode derives from resources of their own "
    "(derived.public_access_block) are unknown in a snapshot, because the collector does not "
    "read those resources, so the rules on them were not evaluated: S3_NO_ENCRYPTION, "
    "S3_NO_LOGGING, S3_NO_VERSIONING, S3_PUBLIC_ACCESS"
)
# 1.0.0 has no LAMBDA_NO_DLQ; its LAMBDA_OVERPERMISSIVE_ROLE reads the policies of the role a
# function runs as, which a snapshot holds
LAMBDA = (
    "the settings of Lambda functions (vpc_config) are not in a snapshot, because the "
    "collector does not read them, so the rules on them were not evaluated: LAMBDA_NO_VPC"
)
RUNTIMES = (
    "the values of the environment variables of AgentCore runtimes (environment_variables) "
    "are in a snapshot only where one equals the name, the id or the ARN of a resource of a "
    "kind an agent can own, collected in the same run, because the collector withholds every "
    "other value by design, so the rules on them were evaluated on the collected values only: "
    "AGENTCORE_RUNTIME_SECRET_IN_ENV"
)


def test_the_lists_are_derived_from_the_rules() -> None:
    # 1.0.0's rule set, which differs from the branch's: it has no DYNAMODB_NO_AUTOSCALING,
    # LAMBDA_NO_DLQ or SM_LONG_ROTATION, it has ECR rules, and its S3 and Secrets Manager rules
    # read facts of its enrichment that rest on settings a snapshot does not hold; its IAM and
    # ECR policy rules read policies a snapshot holds, so they are in no entry
    derived = {
        type_name: (unread.not_evaluated, unread.on_collected)
        for type_name, unread in access_phase.settings_not_collected().items()
        if unread.attributes
    }
    assert derived == {
        "aws_dynamodb_table": (("DYNAMODB_NO_ENCRYPTION", "DYNAMODB_NO_PITR"), ()),
        "aws_ecr_repository": (("ECR_MUTABLE_TAGS", "ECR_NO_SCAN_ON_PUSH"), ()),
        "aws_lambda_function": (("LAMBDA_NO_VPC",), ()),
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
    """The archive bucket's policy, which the snapshot holds, also lets anyone in, and the
    analysis knows it (``derived.allows_any_principal``). 1.0.0's S3_PUBLIC_ACCESS fires only
    where the public access block does not stop a public policy either, and the collector does
    not read the public access block, so the rule cannot decide, does not fire, and the entry
    says it was not evaluated (on the branch before the port the rule did not read the block
    and fired on the collected policy)."""
    data = json.loads(
        (SNAPSHOTS / "resource_policy_deny" / "snapshot.json").read_text(encoding="utf-8")
    )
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
    path.write_text(json.dumps(data), encoding="utf-8")
    graph = InfraGraph.from_parsed(detect_and_parse(str(path)))
    derived = graph.nodes["aws_s3_bucket.agentcore_fixture_archive"].properties["derived"]
    assert derived["allows_any_principal"] is True
    assert is_unknown(derived["public_access_block"])
    report = HybridEngine().analyze(graph, input_file="snapshot.json")
    assert not [threat for threat in report.threats if threat.rule_id == "S3_PUBLIC_ACCESS"]
    (entry,) = [
        entry
        for entry in report.to_dict()["not_evaluable"]
        if entry["reason"] == NotEvaluableReason.SETTINGS_NOT_COLLECTED.value
        and entry["address"] == "S3 buckets"
    ]
    assert entry["detail"] == S3
    # Markdown names it through the coverage of the scan, as every format does (port step 11)
    result = CliRunner().invoke(cli, ["scan", "--no-llm", "-q", "-f", "markdown", str(path)])
    message = f"resource_kind S3 buckets was not evaluated (settings_not_collected): {S3}"
    (row,) = [line for line in result.stdout.splitlines() if "S3 buckets was not" in line]
    assert row.startswith("  - `agentcore.settings_not_collected` ")
    assert md_inline(message, limit=300) in row
