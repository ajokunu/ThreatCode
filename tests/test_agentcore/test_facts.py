"""The fact registry: every rule and capability must rest on a checked fact."""

from __future__ import annotations

import json
from datetime import date
from typing import Any

import pytest

from threatcode.agentcore import _data, facts, snapshots, validators
from threatcode.agentcore.facts import FactCheck, FactRegistryError, FactStatus

# Every item of the plan's "Verified facts" list and of its "Not yet verified"
# paragraph, with the facts that settle it. An item may not lose its facts.
PLAN_VERIFIED = {
    "27 AgentCore resource types": ["cfn.agentcore.type-count", "cfn.agentcore.security-types"],
    "enums": [
        "cfn.runtime.network-mode",
        "cfn.gateway.authorizer-type",
        "cfn.gateway.policy-engine-mode",
        "cfn.gateway-target.credential-provider-type",
        "cfn.code-interpreter.network-mode",
        "cfn.policy.enforcement-mode",
        "cfn.policy.validation-mode",
    ],
    "MCP target kinds": [
        "cfn.gateway-target.mcp-kinds",
        "cfn.gateway-target.http-and-inference-kinds",
        "tf.gateway-target.target-kinds",
    ],
    "Terraform resource names": [
        "tf.agentcore.resources",
        "tf.runtime.arguments",
        "tf.gateway.arguments",
        "tf.interpreter-and-browser.arguments",
    ],
    "the four role statements": [
        "research.mitigant.four-statements",
        "research.unit42.wildcard-role",
        "research.toolkit.original-statements",
    ],
    "AWS's documented execution role": [
        "aws.execution-role.documented",
        "aws.execution-role.user-id-token",
    ],
    "trust policy conditions": ["aws.execution-role.trust-policy"],
    "InvokeAgentRuntimeCommand": [
        "iam.agentcore.runtime-exec",
        "aws.runtime.command-exec",
        "aws.runtime.command-launch-date",
    ],
    "ARN wildcard rules": ["iam.arn.wildcards-in-segments", "iam.arn.star-matches-slash"],
    "service prefix": ["iam.agentcore.service-prefix"],
}
PLAN_UNVERIFIED = {
    "AUTHENTICATE_ONLY and identity-based Cedar rules": [
        "aws.gateway.authenticate-only-no-identity-rules"
    ],
    "Policy on AWS_IAM and NONE gateways": [
        "aws.policy.aws-iam-principal",
        "aws.policy.offloaded-gateways-engine",
        "aws.policy.none-no-caller-identity",
        "aws.policy.none-principal-type",
    ],
    "BrowserCustom schema": ["cfn.browser.schema"],
    "XM Cyber mapping": ["research.xm.vector-permissions", "research.xm.agentcore-mapping"],
    "Zenity findings": [
        "research.zenity.default-role-hardened",
        "research.zenity.metadata-imdsv2",
        "research.toolkit.scoped-down",
    ],
}

# The hosts that sources live on. A new host is a new kind of source: add it here on
# purpose, after reading what it is.
SOURCE_HOSTS = {
    # AWS: documentation, security bulletins, and the two data endpoints the snapshots come from
    "docs.aws.amazon.com",
    "aws.amazon.com",
    "schema.cloudformation.us-east-1.amazonaws.com",
    "servicereference.us-east-1.amazonaws.com",
    # Source code and provider documentation at a pinned commit or tag
    "github.com",
    # The research write-ups, and the archive that holds two of BeyondTrust's
    "unit42.paloaltonetworks.com",
    "mitigant.io",
    "labs.zenity.io",
    "thehackernews.com",
    "www.beyondtrust.com",
    "web.archive.org",
}

# The write-up that could only be read in a browser, and the facts taken from it
THIRD_WRITE_UP = "https://www.beyondtrust.com/blog/entry/aws-agentcore-privilege-escalation"
THIRD_WRITE_UP_FACTS = {
    "research.beyondtrust.microvm-credentials",
    "research.beyondtrust.existing-resource-permissions",
    "research.beyondtrust.new-resource-permissions",
    "research.beyondtrust.runtime-command-root",
    "research.beyondtrust.jwt-runtime-not-reachable",
    "research.beyondtrust.role-optional",
    "research.beyondtrust.detection",
}
# Every permission its table names, as the plan's log records them
THIRD_WRITE_UP_ACTIONS = {
    "iam:PassRole",
    "bedrock-agentcore:InvokeAgentRuntimeCommand",
    "bedrock-agentcore:StartCodeInterpreterSession",
    "bedrock-agentcore:InvokeCodeInterpreter",
    "bedrock-agentcore:StartBrowserSession",
    "bedrock-agentcore:ConnectBrowserAutomationStream",
    "bedrock-agentcore:CreateAgentRuntime",
    "bedrock-agentcore:CreateAgentRuntimeEndpoint",
    "bedrock-agentcore:CreateWorkloadIdentity",
    "bedrock-agentcore:CreateHarness",
    "bedrock-agentcore:GetAgentRuntime",
    "bedrock-agentcore:CreateCodeInterpreter",
    "bedrock-agentcore:CreateBrowser",
}
ARCHIVE_PREFIX = "https://web.archive.org/web/"
VENDORED_DATA_HOSTS = {
    "schema.cloudformation.us-east-1.amazonaws.com",
    "servicereference.us-east-1.amazonaws.com",
}


def _raw_facts() -> list[dict[str, Any]]:
    data = json.loads(_data.read_bytes(facts.FACTS_PATH))
    entries: list[dict[str, Any]] = data["facts"]
    return entries


def _registry_bytes(*entries: dict[str, Any]) -> bytes:
    return json.dumps({"format": facts.FACTS_FORMAT, "facts": list(entries)}).encode()


def _fact(**overrides: Any) -> dict[str, Any]:
    entry: dict[str, Any] = {
        "id": "test.fact",
        "claim": "A claim.",
        "status": "verified",
        "source": "https://docs.aws.amazon.com/page.html",
        "evidence": "field Name",
        "checked": "2026-11-20",
        "used_by": ["a rule"],
    }
    entry.update(overrides)
    return {key: value for key, value in entry.items() if value is not None}


def _reference(**overrides: Any) -> dict[str, Any]:
    entry: dict[str, Any] = {
        "source": "https://docs.aws.amazon.com/other.html",
        "evidence": "section Name",
        "checked": "2026-11-20",
    }
    entry.update(overrides)
    return {key: value for key, value in entry.items() if value is not None}


def _unsourced(**overrides: Any) -> dict[str, Any]:
    entry: dict[str, Any] = {"source": None, "evidence": None, "checked": None}
    entry.update(overrides)
    return _fact(**entry)


def _unresolved(**overrides: Any) -> dict[str, Any]:
    entry: dict[str, Any] = {
        "status": "unresolved",
        "reason": "needs a deployed stack",
        "alternatives": [
            {"answer": "the id", "references": [_reference()]},
            {"answer": "the ARN", "references": [_reference(evidence="Return values, Ref")]},
        ],
    }
    entry.update(overrides)
    return _unsourced(**entry)


def _superseded(**overrides: Any) -> dict[str, Any]:
    entry: dict[str, Any] = {
        "status": "superseded",
        "superseded_on": "2026-04-15",
        "reason": "the vendor fixed it",
        "references": [_reference()],
    }
    entry.update(overrides)
    return _fact(**entry)


class TestShippedRegistry:
    def test_loads(self) -> None:
        registry = facts.load_facts()
        assert len(registry) >= 90
        by_status = [
            registry.verified,
            registry.unresolved,
            registry.superseded,
            registry.dropped,
        ]
        assert sum(len(group) for group in by_status) == len(registry)
        assert all(by_status), "the registry records what is open, outdated or unconfirmed too"

    def test_the_numbers_are_computed_from_the_file(self) -> None:
        """No count of facts or checks is written down anywhere; this is how to get them."""
        raw = _raw_facts()
        summary = facts.load_facts().summary()
        assert summary.facts == len(raw)
        assert summary.checks == sum(len(entry.get("checks", [])) for entry in raw)
        assert summary.checks == facts.load_facts().check_count > 200
        assert summary.facts_with_checks == sum(1 for entry in raw if entry.get("checks"))
        for status in FactStatus:
            counted = sum(1 for entry in raw if entry["status"] == status.value)
            assert getattr(summary, status.value) == counted
        assert summary.hosts == facts.load_facts().source_hosts()
        described = summary.describe()
        assert f"{summary.facts} facts" in described
        assert f"{summary.checks} machine checks on {summary.facts_with_checks} facts" in described
        print(described)

    def test_ids_are_unique(self) -> None:
        ids = [entry["id"] for entry in _raw_facts()]
        assert len(ids) == len(set(ids))

    def test_no_fact_is_left_without_a_status(self) -> None:
        for entry in _raw_facts():
            assert entry.get("status") in {status.value for status in FactStatus}, entry["id"]

    def test_every_verified_fact_has_a_source_evidence_and_a_date(self) -> None:
        for item in facts.load_facts().verified:
            assert item.source and item.source.startswith("https://"), item.id
            assert item.evidence, item.id
            assert item.checked, item.id
            assert date.fromisoformat(item.checked) >= date(2026, 11, 20), item.id

    def test_sources_are_on_the_hosts_that_were_reviewed(self) -> None:
        registry = facts.load_facts()
        in_use = set(registry.source_hosts())
        print("source hosts in use:", ", ".join(sorted(in_use)))
        assert in_use == SOURCE_HOSTS, (
            f"new: {sorted(in_use - SOURCE_HOSTS)}, gone: {sorted(SOURCE_HOSTS - in_use)}"
        )
        for item in registry:
            for reference in item.all_references:
                assert reference.host == facts.source_host(reference.source)
                assert reference.source.startswith("https://"), item.id
                if reference.host == "web.archive.org":
                    # a capture of a given day, never "the latest"
                    stamp = reference.source[len(ARCHIVE_PREFIX) :].split("/", 1)[0]
                    assert reference.source.startswith(ARCHIVE_PREFIX), item.id
                    assert len(stamp) == 14 and stamp.isdigit(), item.id
                    assert reference.access, f"{item.id}: say why the archive was read"

    def test_no_date_is_in_the_future(self) -> None:
        assert validators.check_fact_dates() == []

    def test_evidence_stays_short(self) -> None:
        for item in facts.load_facts():
            for reference in item.all_references:
                assert len(reference.evidence.split()) <= facts.MAX_EVIDENCE_WORDS, item.id

    def test_every_fact_that_is_not_verified_says_why(self) -> None:
        registry = facts.load_facts()
        for item in registry:
            if item.verified:
                assert item.reason is None, item.id
            else:
                assert item.reason and len(item.reason) > 40, item.id
        for item in (*registry.dropped, *registry.superseded):
            assert not item.checks, item.id

    def test_every_fact_names_what_depends_on_it(self) -> None:
        for item in facts.load_facts():
            assert item.used_by, item.id

    @pytest.mark.parametrize("topic", sorted(PLAN_VERIFIED))
    def test_the_plans_verified_facts_are_rechecked(self, topic: str) -> None:
        registry = facts.load_facts()
        for fact_id in PLAN_VERIFIED[topic]:
            assert registry.is_verified(fact_id), f"{topic}: {fact_id}"

    @pytest.mark.parametrize("topic", sorted(PLAN_UNVERIFIED))
    def test_the_plans_open_items_are_closed_or_dropped(self, topic: str) -> None:
        registry = facts.load_facts()
        for fact_id in PLAN_UNVERIFIED[topic]:
            found = registry.get(fact_id)
            assert found is not None, f"{topic}: {fact_id}"
            if found.status is FactStatus.VERIFIED:
                assert found.source
            else:
                assert found.reason

    def test_the_machine_checks_hold_against_the_snapshots(self) -> None:
        assert validators.check_fact_evidence() == []

    def test_every_check_is_well_formed_and_of_a_known_kind(self) -> None:
        kinds = {check.kind for item in facts.load_facts() for check in item.checks}
        assert kinds <= set(facts.CHECK_KINDS) == validators.FACT_CHECK_KINDS
        assert len(kinds) >= 10, "the registry exercises most kinds of check"
        for item in facts.load_facts():
            for check in item.checks:
                assert check.shape_problem() is None, item.id

    def test_a_fact_about_vendored_data_carries_a_machine_check(self) -> None:
        """A fact read from a schema or the IAM reference can be re-tested, so it is.

        Taking the checks off one such fact would otherwise go unnoticed.
        """
        for item in facts.load_facts().verified:
            assert item.source is not None
            if facts.source_host(item.source) in VENDORED_DATA_HOSTS:
                assert item.checks, f"{item.id} states what a snapshot holds and has no check"

    def test_the_file_is_plain_ascii(self) -> None:
        assert _data.read_bytes(facts.FACTS_PATH).isascii()

    def test_is_verified(self) -> None:
        assert facts.is_verified("cfn.gateway.authorizer-type")
        assert not facts.is_verified("research.runtime-command.no-published-chain")  # dropped
        assert not facts.is_verified("cfn.ref.runtime-value")  # unresolved
        assert not facts.is_verified("research.unit42.sandbox-dns")  # superseded
        assert not facts.is_verified("no.such.fact")
        assert facts.fact("cfn.ref.runtime-value").status is FactStatus.UNRESOLVED
        with pytest.raises(facts.UnknownFactError, match="no.such.fact"):
            facts.fact("no.such.fact")


class TestBeyondTrust:
    """What the three BeyondTrust write-ups establish, and how each was read."""

    def test_nothing_says_the_write_ups_could_not_be_read(self) -> None:
        text = _data.read_bytes(facts.FACTS_PATH).decode("ascii")
        assert "holds no copy of the three" not in text
        assert "the Wayback Machine holds no copy." not in text
        assert facts.load_facts().get("research.beyondtrust.findings") is None

    def test_the_two_archived_write_ups_are_cited_from_their_captures(self) -> None:
        registry = facts.load_facts()
        archived = [
            item
            for item in registry
            if item.source is not None and item.source.startswith(ARCHIVE_PREFIX)
        ]
        captures = {item.source for item in archived}
        assert captures == {
            ARCHIVE_PREFIX + "20260520005142/https://www.beyondtrust.com/blog/entry/"
            "pwning-aws-agentcore-code-interpreter",
            ARCHIVE_PREFIX + "20261012234629/https://www.beyondtrust.com/blog/entry/"
            "amazon-bedrock-agentcore-python-sdk-rce-cves",
        }
        assert {item.id for item in archived} == {
            "research.beyondtrust.sandbox-dns",
            "research.beyondtrust.sandbox-dns-remediated",
            "research.beyondtrust.agentcore-service-principal",
            "research.beyondtrust.sdk-install-packages",
        }
        for item in archived:
            assert item.published in {"2026-03-16", "2026-09-28"}, item.id
            assert item.access and "Wayback Machine" in item.access, item.id

    def test_the_sandbox_dns_channel_cannot_be_cited_as_a_current_exposure(self) -> None:
        registry = facts.load_facts()
        for fact_id in ("research.unit42.sandbox-dns", "research.beyondtrust.sandbox-dns"):
            stale = registry.get(fact_id)
            assert stale is not None and stale.status is FactStatus.SUPERSEDED
            assert stale.superseded_on == "2026-04-15"
            assert stale.reason and "2026-04-15" in stale.reason
            assert any("beyondtrust.com" in ref.source for ref in stale.references)
            problems = validators.check_citations(
                [validators.Citation("AGENTCORE_SANDBOX_WITH_ROLE", (fact_id,))]
            )
            assert len(problems) == 1 and "superseded on 2026-04-15" in problems[0]
        remediated = registry.get("research.beyondtrust.sandbox-dns-remediated")
        assert remediated is not None and remediated.verified
        assert "2026-04-15" in remediated.claim

    def test_the_published_chain_keeps_the_negative_dropped_for_a_true_reason(self) -> None:
        dropped = facts.fact("research.runtime-command.no-published-chain")
        assert dropped.status is FactStatus.DROPPED
        assert dropped.reason and "2026-06-15" in dropped.reason
        assert "Wayback" not in dropped.reason and "403" not in dropped.reason

    def test_the_third_write_up_is_registered_as_it_was_read(self) -> None:
        registry = facts.load_facts()
        from_it = {item.id for item in registry if item.source == THIRD_WRITE_UP}
        assert from_it == THIRD_WRITE_UP_FACTS
        for fact_id in THIRD_WRITE_UP_FACTS:
            item = facts.fact(fact_id)
            assert item.verified, fact_id
            assert item.published == "2026-06-15" and item.checked == "2026-11-20", fact_id
            assert item.access is not None, fact_id
            assert "interactively" in item.access and "refuses automated fetching" in item.access
            assert item.evidence is not None
            # the table or the passage, never a quotation
            assert '"' not in item.evidence and "'" not in item.evidence, fact_id
            assert any(word in item.evidence for word in ("table", "passage", "section")), fact_id
            assert item.checks, f"{fact_id} is tied to the snapshots"
            assert item.references, f"{fact_id} has a second source"
        table_rows = [
            facts.fact("research.beyondtrust.existing-resource-permissions"),
            facts.fact("research.beyondtrust.new-resource-permissions"),
        ]
        assert all("permissions table" in str(item.evidence) for item in table_rows)

    def test_every_action_the_write_up_names_is_in_the_vendored_reference(self) -> None:
        checked: set[str] = set()
        for fact_id in THIRD_WRITE_UP_FACTS:
            for check in facts.fact(fact_id).checks:
                if check.kind == "iam-action":
                    checked.add(str(check.get("action")))
        assert checked == THIRD_WRITE_UP_ACTIONS
        assert validators.check_iam_actions(sorted(THIRD_WRITE_UP_ACTIONS)) == []
        # the claims name them too: nothing is checked that the write-up does not say
        claims = " ".join(facts.fact(fact_id).claim for fact_id in THIRD_WRITE_UP_FACTS)
        for name in THIRD_WRITE_UP_ACTIONS:
            assert name.split(":", 1)[1] in claims, name

    def test_the_harness_caveat_is_recorded_and_still_true(self) -> None:
        item = facts.fact("research.beyondtrust.existing-resource-permissions")
        assert item.note and "Caveat on the harness" in item.note
        scope = snapshots.action_scope("bedrock-agentcore:InvokeAgentRuntimeCommand")
        assert [resource.name for resource in scope.resource_types] == [
            "runtime",
            "runtime-endpoint",
        ], "AWS now scopes the command to more: read the note again"

    def test_aws_is_the_second_source_where_it_says_the_same(self) -> None:
        aws_backed = {
            "research.beyondtrust.microvm-credentials",
            "research.beyondtrust.existing-resource-permissions",
            "research.beyondtrust.new-resource-permissions",
            "research.beyondtrust.runtime-command-root",
            "research.beyondtrust.jwt-runtime-not-reachable",
            "research.beyondtrust.role-optional",
            "research.beyondtrust.detection",
            "research.beyondtrust.agentcore-service-principal",
            "research.beyondtrust.sdk-install-packages",
        }
        for fact_id in aws_backed:
            hosts = {reference.host for reference in facts.fact(fact_id).references}
            assert any(
                host.endswith("amazon.com") or host.endswith("amazonaws.com") for host in hosts
            ), fact_id


# Facts the review of step 6 found missing, with the actions each must test against the
# vendored IAM service reference
REVIEW_ADDITIONS = {
    "iam.agentcore.browser-sessions": {
        "bedrock-agentcore:StartBrowserSession",
        "bedrock-agentcore:ConnectBrowserAutomationStream",
    },
    "iam.agentcore.memory-ingestion": {
        "bedrock-agentcore:IngestData",
        "bedrock-agentcore:StartMemoryExtractionJob",
        "bedrock-agentcore:UpdateMemory",
        "bedrock-agentcore:DeleteMemory",
    },
    "iam.agentcore.operation-actions": {"iam:PassRole"},
}


class TestReviewAdditions:
    @pytest.mark.parametrize("fact_id", sorted(REVIEW_ADDITIONS))
    def test_the_fact_is_verified_from_the_service_reference(self, fact_id: str) -> None:
        item = facts.fact(fact_id)
        assert item.verified and item.source is not None
        assert facts.source_host(item.source) == "servicereference.us-east-1.amazonaws.com"
        tested = {str(check.get("action")) for check in item.checks if check.kind == "iam-action"}
        assert REVIEW_ADDITIONS[fact_id] <= tested
        # every action it tests says which resource types the action applies to
        for check in item.checks:
            if check.kind == "iam-action":
                assert check.has("resources"), f"{fact_id}: {check.get('action')}"

    def test_what_resource_a_browser_session_action_applies_to(self) -> None:
        item = facts.fact("iam.agentcore.browser-sessions")
        resources = {
            str(check.get("action")).split(":")[1]: check.get("resources")
            for check in item.checks
            if check.kind == "iam-action"
        }
        assert resources["StartBrowserSession"] == ("browser", "browser-custom", "browser-profile")
        assert resources["ConnectBrowserAutomationStream"] == ()
        # what the reference lists is the fact; what a statement on an ARN then grants is
        # a second question, which AWS's own policies answer the other way
        assert item.claim.endswith("list no resource type.")
        assert "only * scopes" not in item.claim
        assert "iam.agentcore.unlisted-action-scoped-grant" in (item.note or "")

    def test_the_other_way_to_drive_a_browser_session_is_recorded_as_unpublished(self) -> None:
        """InvokeBrowser is an API without a published permission; the fact says so and
        carries a check that fails the day AWS publishes one."""
        item = facts.fact("iam.agentcore.browser-sessions")
        absent = [str(c.get("action")) for c in item.checks if c.kind == "iam-no-action"]
        assert absent == ["bedrock-agentcore:InvokeBrowser"]
        assert item.note and "InvokeBrowser" in item.note and "not published" in item.note
        operation = snapshots.iam_operation("bedrock-agentcore", "InvokeBrowser")
        assert operation is not None and not operation.actions_published
        assert any(ref.source.endswith("/browser-invoke.html") for ref in item.references)

    def test_which_actions_authorize_the_operations_the_design_combines(self) -> None:
        item = facts.fact("iam.agentcore.operation-actions")
        operations = {
            str(check.get("operation")): check
            for check in item.checks
            if check.kind == "iam-operation"
        }
        for name in (
            "CreateAgentRuntime",
            "CreateHarness",
            "CreateCodeInterpreter",
            "CreateBrowser",
        ):
            assert "iam:PassRole" in operations[name].get("actions"), name
            assert operations[name].get("passed_to_service") == "bedrock-agentcore.amazonaws.com"
        assert set(operations["InvokeCodeInterpreter"].get("actions")) == {
            "bedrock-agentcore:InvokeCodeInterpreter",
            "bedrock-agentcore:StartCodeInterpreterSession",
        }
        assert "bedrock-agentcore:InvokeAgentRuntime" in operations["InvokeHarness"].get("actions")


class TestUnresolvedRef:
    """What Ref returns on three types is open, and recorded as open in one fact."""

    def test_one_fact_holds_the_evidence_of_both_sides(self) -> None:
        registry = facts.load_facts()
        assert [item.id for item in registry.unresolved] == [
            "cfn.ref.runtime-value",
            "iam.agentcore.unlisted-action-scoped-grant",
        ]
        assert registry.get("cfn.ref.runtime-sources-disagree") is None
        item = facts.fact("cfn.ref.runtime-value")
        for name in ("Runtime", "CodeInterpreterCustom", "BrowserCustom"):
            assert name in item.claim
        by_answer = {alternative.answer: alternative for alternative in item.alternatives}
        (for_id,) = (
            alt for answer, alt in by_answer.items() if answer.startswith("the resource id")
        )
        for_arn = by_answer["the ARN"]
        id_sources = " ".join(reference.source for reference in for_id.references)
        assert "CloudformationSchema.zip" in id_sources
        assert "cfn-lint" in id_sources and "aws-cdk" in id_sources
        assert {reference.host for reference in for_arn.references} == {"docs.aws.amazon.com"}
        assert len(for_arn.references) == 3
        for reference in for_id.references:
            if reference.host == "github.com":
                commit = reference.source.split("/blob/", 1)[1].split("/", 1)[0]
                assert len(commit) == 40, "code is cited at a commit, not at a branch"

    def test_the_snapshots_still_show_the_conflict(self) -> None:
        item = facts.fact("cfn.ref.runtime-value")
        conflicts = [check for check in item.checks if check.kind == "cfn-ref"]
        assert len(conflicts) == 4
        assert all(check.get("sources_agree") is False for check in conflicts)
        assert validators.check_fact_evidence([item]) == []

    def test_it_can_only_be_cited_as_either(self) -> None:
        cite = validators.Citation
        settled = validators.check_citations([cite("R", ("cfn.ref.runtime-value",))])
        assert len(settled) == 1 and "which is unresolved" in settled[0]
        assert "the ARN" in settled[0] and "facts_either" in settled[0]
        either = cite("R", ("cfn.getatt.agentcore",), either=("cfn.ref.runtime-value",))
        assert validators.check_citations([either]) == []


class TestRegistryValidation:
    def test_a_sound_registry_parses(self) -> None:
        dropped = _unsourced(
            id="test.dropped", status="dropped", reason="nobody could read the page"
        )
        full = _fact(
            id="test.full",
            published="2026-06-15",
            access="Read in a browser.",
            note="A note.",
            references=[_reference(published="2026-01-01", access="From an archive.")],
        )
        registry = facts.parse_facts(
            _registry_bytes(
                _fact(),
                dropped,
                full,
                _unresolved(id="test.open"),
                _superseded(id="test.old"),
            )
        )
        assert [item.id for item in registry] == [
            "test.fact",
            "test.dropped",
            "test.full",
            "test.open",
            "test.old",
        ]
        assert registry.is_verified("test.fact") and not registry.is_verified("test.dropped")
        assert not registry.is_verified("test.open") and not registry.is_verified("test.old")
        parsed = registry.get("test.full")
        assert parsed is not None and parsed.published == "2026-06-15"
        assert parsed.access == "Read in a browser."
        assert [ref.host for ref in parsed.all_references] == ["docs.aws.amazon.com"] * 2
        assert parsed.references[0].access == "From an archive."
        open_fact = registry.get("test.open")
        assert open_fact is not None and open_fact.primary is None
        assert [alt.answer for alt in open_fact.alternatives] == ["the id", "the ARN"]
        assert len(open_fact.all_references) == 2
        summary = registry.summary()
        assert (summary.verified, summary.unresolved, summary.superseded, summary.dropped) == (
            2,
            1,
            1,
            1,
        )
        assert summary.checks == 0 and summary.hosts == ("docs.aws.amazon.com",)

    def test_a_repeated_id_is_refused(self) -> None:
        with pytest.raises(FactRegistryError, match="used twice"):
            facts.parse_facts(_registry_bytes(_fact(), _fact()))

    @pytest.mark.parametrize(
        ("overrides", "message"),
        [
            ({"status": None}, "status must be one of"),
            ({"status": "probably"}, "status must be one of 'verified', 'unresolved'"),
            ({"source": None}, "source must be"),
            ({"evidence": None}, "evidence must be"),
            ({"evidence": " "}, "evidence must be"),
            ({"evidence": "word " * 26}, "longer than 25 words"),
            ({"checked": None}, "checked must be"),
            ({"checked": "last week"}, "a date like"),
            ({"checked": "2026-13-45"}, "not a day of the calendar"),
            ({"checked": "2026-02-30"}, "not a day of the calendar"),
            ({"published": "2026-11-21"}, "published on 2026-11-21, after it was checked"),
            ({"published": "June 2026"}, "published must be a date like"),
            ({"access": ""}, "access must be"),
            ({"used_by": []}, "used_by"),
            ({"claim": ""}, "claim must be"),
            ({"id": "Not An Id"}, "not a fact id"),
            ({"severity": "high"}, "unexpected fields severity"),
            ({"reason": "because"}, "a verified fact needs no reason"),
            ({"superseded_on": "2026-04-15"}, "the fact is verified, so it has no superseded_on"),
            ({"alternatives": []}, "only an unresolved fact lists answers"),
            ({"references": {}}, "references must be a list"),
            ({"references": ["https://docs.aws.amazon.com/x"]}, "a reference must be an object"),
            ({"references": [_reference(source="http://docs.aws.amazon.com/x")]}, "https URL"),
            ({"references": [_reference(evidence=None)]}, "reference 0: evidence must be"),
            ({"references": [_reference(checked="soon")]}, "reference 0: checked must be a date"),
            ({"references": [_reference(note="x")]}, "reference 0: unexpected fields note"),
            ({"status": "dropped"}, "reason must be"),
            (
                {"status": "dropped", "reason": "unreadable", "checks": [{"kind": "cfn-types"}]},
                "a dropped fact cannot carry checks",
            ),
        ],
    )
    def test_a_malformed_fact_is_refused(self, overrides: dict[str, Any], message: str) -> None:
        with pytest.raises(FactRegistryError, match=message):
            facts.parse_facts(_registry_bytes(_fact(**overrides)))

    @pytest.mark.parametrize(
        "source",
        [
            "http://docs.aws.amazon.com/x",
            "ftp://docs.aws.amazon.com/x",
            "https://",
            "https:///path",
            "https://localhost/x",
            "https://docs/x",
            "https://user:secret@docs.aws.amazon.com/x",
            "https://docs.aws.amazon.com@evil.example/x",
            "https://docs.aws.amazon.com:8443/x",
            "https://[2001:db8::1]/x",
            "https://DOCS.aws.amazon.com/x",
            "https://docs.aws.amazon.com/a b",
            "https://docs.aws.amazon.com\\@evil.example/",
            "https://-docs.aws.amazon.com/",
            "https://docs..amazon.com/",
            "docs.aws.amazon.com/x",
        ],
    )
    def test_a_source_must_be_https_with_a_host(self, source: str) -> None:
        with pytest.raises(FactRegistryError, match="the source must be an https URL"):
            facts.parse_facts(_registry_bytes(_fact(source=source)))
        with pytest.raises(ValueError):
            facts.source_host(source)

    def test_the_host_of_a_sound_source(self) -> None:
        assert facts.source_host("https://docs.aws.amazon.com/a/b.html#c") == "docs.aws.amazon.com"
        assert facts.source_host("https://mitigant.io") == "mitigant.io"
        assert (
            facts.source_host("https://web.archive.org/web/2026/https://www.beyondtrust.com/x")
            == "web.archive.org"
        )

    @pytest.mark.parametrize(
        ("entry", "message"),
        [
            (_unresolved(alternatives=None), "at least two alternatives"),
            (
                _unresolved(alternatives=[{"answer": "the id", "references": [_reference()]}]),
                "at least two alternatives",
            ),
            (
                _unresolved(
                    alternatives=[
                        {"answer": "the id", "references": [_reference()]},
                        {"answer": "the id", "references": [_reference()]},
                    ]
                ),
                "two alternatives give the same answer",
            ),
            (
                _unresolved(
                    alternatives=[
                        {"answer": "the id", "references": [_reference()]},
                        {"answer": "the ARN", "references": []},
                    ]
                ),
                "alternative 1: an alternative needs at least one reference",
            ),
            (
                _unresolved(
                    alternatives=[
                        {"answer": "the id", "references": [_reference()]},
                        {"answer": "", "references": [_reference()]},
                    ]
                ),
                "alternative 1: answer must be",
            ),
            (
                _unresolved(
                    alternatives=[
                        {"answer": "the id", "references": [_reference()]},
                        {"answer": "the ARN", "references": [_reference()], "weight": 2},
                    ]
                ),
                "alternative 1: unexpected fields weight",
            ),
            (_unresolved(reason=None), "reason must be"),
            (
                _unresolved(source="https://docs.aws.amazon.com/x"),
                "keeps its sources under alternatives, so it has no source",
            ),
            (_superseded(superseded_on=None), "superseded_on must be"),
            (_superseded(reason=None), "reason must be"),
            (_superseded(references=[]), "names, under references, the source of the change"),
            (_superseded(source=None, evidence=None, checked=None), "source must be"),
            (
                _superseded(checks=[{"kind": "cfn-types", "types": ["AWS::IAM::Role"]}]),
                "a superseded fact cannot carry checks",
            ),
            (
                _unsourced(status="dropped", reason="unread", evidence="field X"),
                "evidence and checked need a source",
            ),
            (
                _unsourced(
                    status="dropped", reason="unread", source="https://docs.aws.amazon.com/x"
                ),
                "a source needs its evidence",
            ),
            (
                _unsourced(status="dropped", reason="unread", access="in a browser"),
                "published and access describe a source",
            ),
        ],
    )
    def test_what_each_status_needs(self, entry: dict[str, Any], message: str) -> None:
        with pytest.raises(FactRegistryError, match=message):
            facts.parse_facts(_registry_bytes(entry))

    @pytest.mark.parametrize(
        "raw",
        [
            b"[]",
            b"{}",
            b'{"format": 1, "facts": []}',
            b'{"format": 2, "facts": []}',
            b'{"format": 3, "facts": [{}]}',
            b"not json",
        ],
    )
    def test_a_malformed_file_is_refused(self, raw: bytes) -> None:
        with pytest.raises(_data.AgentCoreDataError):
            facts.parse_facts(raw, "broken.json")

    def test_loading_never_looks_at_the_clock(self) -> None:
        # A date in the future is the build's business (validators.check_fact_dates);
        # a scan must not fail because the machine has the wrong date
        registry = facts.parse_facts(_registry_bytes(_fact(checked="2099-01-01")))
        assert registry.is_verified("test.fact")
        assert validators.check_fact_dates(registry) == [
            "fact test.fact: checked (docs.aws.amazon.com) is 2099-01-01, which is in the future"
        ]

    def test_a_failing_check_names_its_fact(self) -> None:
        wrong = _fact(
            checks=[
                {
                    "kind": "cfn-enum",
                    "type": "AWS::BedrockAgentCore::Gateway",
                    "path": "AuthorizerType",
                    "values": ["CUSTOM_JWT", "AWS_IAM"],
                },
                {"kind": "iam-action", "action": "bedrock-agentcore:InvokeEverything"},
            ]
        )
        problems = validators.check_fact_evidence(facts.parse_facts(_registry_bytes(wrong)))
        assert len(problems) == 2
        assert all(problem.startswith("fact test.fact: ") for problem in problems)
        assert "AUTHENTICATE_ONLY" in problems[0]
        assert "not an action" in problems[1]


AC = "AWS::BedrockAgentCore::"
BA = "bedrock-agentcore"


class TestCheckShapes:
    """A check with a misspelt, missing or mistyped argument is refused, not run."""

    @pytest.mark.parametrize(
        ("check", "message"),
        [
            ({"kind": "made-up"}, "unknown check kind 'made-up'; the kinds are cfn-enum"),
            (
                {"kind": "cfn-getatts", "type": AC + "Memory", "attributes": ["MemoryArn"]},
                "unknown",
            ),
            # the two the review found: a misspelt key made the check test nothing
            (
                {"kind": "cfn-getatt", "type": AC + "Memory", "attribute": ["NoSuchAttribute"]},
                "a cfn-getatt check takes type, attributes; it has no argument 'attribute'",
            ),
            (
                {"kind": "cfn-types", "type": ["AWS::EC2::Instance"]},
                "a cfn-types check takes types; it has no argument 'type'",
            ),
            (
                {"kind": "iam-action", "action": "ecr:BatchGetImage", "resource": ["image"]},
                "it has no argument 'resource'",
            ),
            (
                {"kind": "managed-policy", "name": "AdministratorAccess", "hasDeny": True},
                "it has no argument 'hasDeny'",
            ),
            ({"kind": "cfn-getatt", "type": AC + "Memory"}, "needs the argument 'attributes'"),
            ({"kind": "cfn-getatt", "type": AC + "Memory", "attributes": []}, "at least one"),
            ({"kind": "cfn-types", "types": []}, "'types' must be a list of at least one"),
            ({"kind": "cfn-types", "types": "AWS::IAM::Role"}, "'types' must be a list"),
            ({"kind": "cfn-enum", "type": AC + "Gateway", "path": "Name"}, "needs the argument"),
            (
                {"kind": "cfn-enum", "type": AC + "Gateway", "path": "Name", "values": []},
                "'values' must be a list of at least one value",
            ),
            ({"kind": "cfn-property", "type": AC + "Gateway", "path": ""}, "'path' must be text"),
            ({"kind": "cfn-property", "type": 7, "path": "Name"}, "'type' must be text"),
            (
                {"kind": "cfn-ref", "type": AC + "Gateway", "properties": ["GatewayIdentifier"]},
                "needs the argument 'sources_agree'",
            ),
            (
                {
                    "kind": "cfn-ref",
                    "type": AC + "Gateway",
                    "properties": ["GatewayIdentifier"],
                    "sources_agree": "yes",
                },
                "'sources_agree' must be true, false or null",
            ),
            (
                {"kind": "cfn-required", "type": AC + "Runtime", "property": "RoleArn"},
                "needs the argument 'required'",
            ),
            (
                {
                    "kind": "cfn-required",
                    "type": AC + "Runtime",
                    "property": "RoleArn",
                    "required": 1,
                },
                "'required' must be true or false",
            ),
            ({"kind": "cfn-type-count", "prefix": AC, "count": "27"}, "'count' must be a whole"),
            ({"kind": "cfn-type-count", "prefix": AC, "count": True}, "'count' must be a whole"),
            ({"kind": "iam-action"}, "needs the argument 'action'"),
            (
                {"kind": "iam-action", "action": "iam:PassRole", "resources": "role"},
                "'resources' must be a list of resource type names",
            ),
            (
                {"kind": "iam-action", "action": "iam:PassRole", "annotations": []},
                "'annotations' must be a list of at least one annotation",
            ),
            (
                {"kind": "iam-operation", "service": BA, "operation": "CreateBrowser"},
                "needs the argument 'actions'",
            ),
            (
                {"kind": "managed-policy", "name": "AdministratorAccess", "has_deny": "no"},
                "'has_deny' must be true or false",
            ),
        ],
    )
    def test_a_malformed_check_is_refused_when_the_registry_is_read(
        self, check: dict[str, Any], message: str
    ) -> None:
        with pytest.raises(FactRegistryError, match="fact test.fact: .*" + message):
            facts.parse_facts(_registry_bytes(_fact(checks=[check])))

    def test_a_check_built_in_code_is_refused_when_it_is_run(self) -> None:
        misspelt = FactCheck("cfn-getatt", (("attribute", ("Nope",)), ("type", AC + "Memory")))
        assert misspelt.shape_problem() is not None
        assert "it has no argument 'attribute'" in str(validators.run_fact_check(misspelt))
        unknown = FactCheck("made-up", ())
        assert "unknown check kind 'made-up'" in str(validators.run_fact_check(unknown))
        item = facts.Fact(
            id="test.direct",
            claim="x",
            status=FactStatus.VERIFIED,
            used_by=("y",),
            checks=(misspelt, unknown),
        )
        problems = validators.check_fact_evidence([item])
        assert len(problems) == 2 and all(p.startswith("fact test.direct: ") for p in problems)

    def test_every_kind_has_a_runner_and_documented_arguments(self) -> None:
        assert set(facts.CHECK_KINDS) == validators.FACT_CHECK_KINDS
        for kind, arguments in facts.CHECK_KINDS.items():
            names = [argument.name for argument in arguments]
            assert names and len(set(names)) == len(names), kind
            assert any(argument.required for argument in arguments), kind
            assert all(argument.form for argument in arguments), kind

    def test_an_optional_argument_may_be_left_out_but_not_emptied_of_meaning(self) -> None:
        sound = [
            {"kind": "iam-action", "action": "iam:PassRole"},
            {"kind": "iam-action", "action": "ecr:GetAuthorizationToken", "resources": []},
            {"kind": "managed-policy", "name": "AdministratorAccess"},
        ]
        registry = facts.parse_facts(_registry_bytes(_fact(checks=sound)))
        assert validators.check_fact_evidence(registry) == []
        first, second, _ = registry.facts[0].checks
        assert not first.has("resources") and second.has("resources")
        assert second.get("resources") == ()


class TestFactChecks:
    """Each kind of check reports a statement the snapshots do not bear out."""

    @pytest.mark.parametrize(
        ("check", "message"),
        [
            (
                {"kind": "cfn-enum", "type": AC + "Gateway", "path": "Name", "values": ["A"]},
                "no enum",
            ),
            (
                {"kind": "cfn-property", "type": AC + "Gateway", "path": "Nope"},
                "has no property Nope",
            ),
            ({"kind": "cfn-no-property", "type": AC + "Gateway", "path": "Name"}, "has a property"),
            (
                {
                    "kind": "cfn-required",
                    "type": AC + "CodeInterpreterCustom",
                    "property": "ExecutionRoleArn",
                    "required": True,
                },
                "ExecutionRoleArn is optional in the schema",
            ),
            (
                {
                    "kind": "cfn-required",
                    "type": AC + "Runtime",
                    "property": "RoleArn",
                    "required": False,
                },
                "RoleArn is required in the schema",
            ),
            (
                {
                    "kind": "cfn-required",
                    "type": AC + "Runtime",
                    "property": "Nope",
                    "required": False,
                },
                "has no property Nope",
            ),
            (
                {
                    "kind": "cfn-ref",
                    "type": AC + "Gateway",
                    "properties": ["GatewayArn"],
                    "sources_agree": True,
                },
                "returns GatewayIdentifier, not GatewayArn",
            ),
            (
                {
                    "kind": "cfn-ref",
                    "type": AC + "Runtime",
                    "properties": ["AgentRuntimeId"],
                    "sources_agree": True,
                },
                "agreement on Ref for AWS::BedrockAgentCore::Runtime is False",
            ),
            (
                {"kind": "cfn-getatt", "type": AC + "GatewayTarget", "attributes": ["TargetArn"]},
                "no read-only attribute TargetArn",
            ),
            ({"kind": "cfn-type-count", "prefix": AC, "count": 3}, "resource types start with"),
            ({"kind": "cfn-types", "types": ["AWS::EC2::Instance"]}, "not vendored: AWS::EC2"),
            (
                {"kind": "iam-action", "action": "ecr:BatchGetImage", "resources": ["image"]},
                "applies to repository, not image",
            ),
            (
                {"kind": "iam-action", "action": "ecr:BatchGetImage", "resources": []},
                "applies to repository, not no resource type",
            ),
            (
                {"kind": "iam-action", "action": "ecr:GetAuthorizationToken", "resources": ["x"]},
                "applies to no resource type, not x",
            ),
            (
                {
                    "kind": "iam-action",
                    "action": BA + ":ConnectBrowserAutomationStream",
                    "annotations": ["IsDataPlane"],
                },
                "is not marked IsDataPlane; AWS marks it nothing",
            ),
            ({"kind": "iam-action", "action": "ecr:batchgetimage"}, "is not an action"),
            ({"kind": "iam-no-action", "action": "ecr:BatchGetImage"}, "is an action"),
            (
                {"kind": "iam-resource", "service": "ecr", "name": "image", "arn": "arn:x"},
                "no resource type image",
            ),
            (
                {"kind": "iam-resource", "service": "ecr", "name": "repository", "arn": "arn:x"},
                "has the ARN formats",
            ),
            (
                {
                    "kind": "iam-operation",
                    "service": BA,
                    "operation": "CreateCodeInterpreter",
                    "actions": [BA + ":CreateCodeInterpreter"],
                },
                "is authorized by bedrock-agentcore:CreateCodeInterpreter, "
                "bedrock-agentcore:TagResource, iam:PassRole, not",
            ),
            (
                {
                    "kind": "iam-operation",
                    "service": BA,
                    "operation": "ConnectBrowserAutomationStream",
                    "actions": [BA + ":ConnectBrowserAutomationStream"],
                },
                "has no operation ConnectBrowserAutomationStream",
            ),
            (
                {
                    "kind": "iam-operation",
                    "service": BA,
                    "operation": "CreateCodeInterpreter",
                    "actions": [
                        BA + ":CreateCodeInterpreter",
                        BA + ":TagResource",
                        "iam:PassRole",
                    ],
                    "passed_to_service": "lambda.amazonaws.com",
                },
                "passes a role to bedrock-agentcore.amazonaws.com, not lambda.amazonaws.com",
            ),
            (
                {
                    "kind": "iam-operation",
                    "service": BA,
                    "operation": "CreateCodeInterpreter",
                    "actions": [
                        BA + ":CreateCodeInterpreter",
                        BA + ":TagResource",
                        "iam:PassRole",
                    ],
                    "further": [BA + ":TagResource", BA + ":GetMemory"],
                },
                "CreateCodeInterpreter is not authorized by bedrock-agentcore:GetMemory",
            ),
            (
                {
                    "kind": "iam-operation",
                    "service": BA,
                    "operation": "InvokeCodeInterpreter",
                    "actions": [BA + ":InvokeCodeInterpreter", BA + ":StartCodeInterpreterSession"],
                    "passed_to_service": "bedrock-agentcore.amazonaws.com",
                },
                "passes a role to no service",
            ),
            ({"kind": "managed-policy", "name": "AWSDenyAll"}, "is not vendored"),
            (
                {"kind": "managed-policy", "name": "AdministratorAccess", "has_deny": True},
                "has_deny is False",
            ),
            ({"kind": "iam-action", "action": "logs:PutLogEvents"}, "'logs' is not vendored"),
            (
                {"kind": "iam-operation", "service": "logs", "operation": "X", "actions": ["a:B"]},
                "'logs' is not vendored",
            ),
            (
                {"kind": "cfn-property", "type": "AWS::EC2::Instance", "path": "ImageId"},
                "AWS::EC2::Instance is not vendored",
            ),
            ({"kind": "iam-action", "action": "PassRole"}, "not an IAM action of the form"),
        ],
    )
    def test_a_false_statement_is_reported(self, check: dict[str, Any], message: str) -> None:
        registry = facts.parse_facts(_registry_bytes(_fact(checks=[check])))
        (problem,) = validators.check_fact_evidence(registry)
        assert problem.startswith("fact test.fact: ") and message in problem

    def test_a_true_statement_is_silent(self) -> None:
        checks = [
            {
                "kind": "cfn-ref",
                "type": AC + "Harness",
                "properties": ["Arn"],
                "sources_agree": None,
            },
            {
                "kind": "cfn-required",
                "type": AC + "BrowserCustom",
                "property": "ExecutionRoleArn",
                "required": False,
            },
            {"kind": "iam-no-action", "action": "lambda:PublishLayer"},
            {"kind": "iam-action", "action": "ecr:GetAuthorizationToken", "resources": []},
            {
                "kind": "iam-action",
                "action": BA + ":InvokeAgentRuntimeCommand",
                "resources": ["runtime-endpoint", "runtime"],
                "annotations": ["IsDataPlane"],
            },
            {
                "kind": "iam-operation",
                "service": BA,
                "operation": "CreateBrowser",
                "actions": ["iam:PassRole", BA + ":TagResource", BA + ":CreateBrowser"],
                "passed_to_service": "bedrock-agentcore.amazonaws.com",
            },
            {"kind": "managed-policy", "name": "AdministratorAccess"},
        ]
        registry = facts.parse_facts(_registry_bytes(_fact(checks=checks)))
        assert validators.check_fact_evidence(registry) == []
        assert registry.get("test.fact").checks[0].get("properties") == ("Arn",)  # type: ignore[union-attr]


class TestKnowFixRound:
    """Facts the review of the fact table, the rules and the catalog added or corrected."""

    ADDED = (
        "iam.actions.no-resource-type",
        "aws.policies.scope-unlisted-actions",
        "aws.resource-policy.evaluation",
        "aws.resource-policy.caller-pin",
        "aws.gateway.exception-level-debug",
        "aws.gateway.default-service-key",
        "aws.memory.default-service-key",
        "aws.gateway.mcp-server-tool-sync",
        "aws.gateway.outbound-auth-by-target",
        "aws.jwt.claims-checked-if-configured",
        "aws.policy.policy-enforcement-mode",
        "aws.policy.validation-default",
        "aws.browser.public-network",
        "aws.network.vpc-mode-no-internet-by-default",
    )

    def test_every_added_fact_is_verified_against_an_aws_page_on_the_day_of_the_round(self) -> None:
        for fact_id in self.ADDED:
            item = facts.fact(fact_id)
            assert item.verified, fact_id
            assert item.checked == "2026-11-22", fact_id
            assert item.primary is not None and item.primary.host == "docs.aws.amazon.com", fact_id
        assert validators.check_fact_evidence([facts.fact(i) for i in self.ADDED]) == []

    def test_iam_s_rule_for_an_action_without_a_resource_type(self) -> None:
        item = facts.fact("iam.actions.no-resource-type")
        assert "does not apply" in item.claim and "all resources (*)" in item.claim
        assert item.source is not None and "service-authorization" in item.source

    def test_aws_s_own_policies_scope_actions_that_list_no_resource_type(self) -> None:
        item = facts.fact("aws.policies.scope-unlisted-actions")
        listed = {
            str(check.get("action")): check.get("resources")
            for check in item.checks
            if check.kind == "iam-action"
        }
        assert listed == {
            f"bedrock-agentcore:{name}": ()
            for name in (
                "CreateBrowser",
                "ConnectBrowserAutomationStream",
                "CreateAgentRuntime",
                "CreateHarness",
                "CreateCodeInterpreter",
            )
        }
        hosts = {reference.source.rsplit("/", 1)[-1] for reference in item.all_references}
        assert "BedrockAgentCoreFullAccess.html" in hosts
        assert "browser-quickstart.html" in hosts
        # the vendored policy is the one the fact describes
        document = snapshots.managed_policy("BedrockAgentCoreFullAccess").policy
        assert document is not None
        granting = [
            statement
            for statement in document.document["Statement"]
            if "bedrock-agentcore:*" in statement.get("Action", [])
        ]
        assert [statement["Resource"] for statement in granting] == [
            "arn:aws:bedrock-agentcore:*:*:*"
        ]

    def test_what_a_scoped_grant_of_such_an_action_is_worth_is_recorded_as_open(self) -> None:
        item = facts.fact("iam.agentcore.unlisted-action-scoped-grant")
        assert item.status is facts.FactStatus.UNRESOLVED
        answers = [alternative.answer for alternative in item.alternatives]
        assert len(answers) == 2
        assert answers[0].startswith("It does not") and answers[1].startswith("It does:")
        assert item.reason is not None and "lab" in item.reason
        cite = validators.Citation
        assert validators.check_citations([cite("C", (item.id,))])
        both = cite("C", ("iam.actions.no-resource-type",), either=(item.id,))
        assert validators.check_citations([both]) == []

    def test_update_gateway_is_no_longer_said_to_be_enough_alone(self) -> None:
        item = facts.fact("aws.policy.update-gateway-disables")
        assert "alone" not in item.claim
        assert "iam:PassRole" in item.claim
        (operation,) = [check for check in item.checks if check.kind == "iam-operation"]
        assert "iam:PassRole" in operation.get("actions")
        assert operation.get("passed_to_service") == "bedrock-agentcore.amazonaws.com"
        assert any("roleArn: Required: Yes" in r.evidence for r in item.references)
        assert validators.check_fact_evidence([item]) == []

    def test_the_documented_trust_policy_pins_an_account_not_a_resource(self) -> None:
        item = facts.fact("aws.execution-role.trust-policy")
        assert "ends in a wildcard" in item.claim
        assert item.evidence is not None and item.evidence.endswith(":123456789012:*")

    def test_a_lambda_target_has_one_credential_mode(self) -> None:
        item = facts.fact("aws.gateway.outbound-auth-by-target")
        assert "a Lambda function only the gateway service role" in item.claim
        assert "caller IAM credentials and token passthrough" in item.claim

    def test_the_resource_policy_facts_say_who_wins(self) -> None:
        assert (
            "an explicit Deny in either denies"
            in facts.fact("aws.resource-policy.evaluation").claim
        )
        pin = facts.fact("aws.resource-policy.caller-pin")
        assert "aws:PrincipalArn" in pin.claim
        assert pin.evidence is not None and "ArnNotEquals" in pin.evidence

    def test_what_public_network_mode_rests_on(self) -> None:
        vpc = facts.fact("aws.network.vpc-mode-no-internet-by-default")
        assert "an inference" in (vpc.note or "")
        assert "public internet resources" in facts.fact("aws.browser.public-network").claim
