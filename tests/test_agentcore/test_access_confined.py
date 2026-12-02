"""One resource or a wildcard: what a grant is confined to, and what follows from it.

A grant is scoped when everything its pattern can match lies inside one resource: the
ARN itself, or the ARN and a character that starts what lies under a resource of that
kind. Such a grant was written for that resource, whether it is a node of the input or
one resource outside it, and raises no finding about the role. A pattern that merely
begins as an ARN does also names every resource whose name begins so: a wildcard.

The tests here hold that rule for every kind the capability catalog names, walk each
capability from the narrowest grant to the widest, and run the inputs on which an
independent review found the rule broken.
"""

from __future__ import annotations

from typing import Any

import pytest

from tests.test_agentcore.scope_support import only_scope
from tests.test_agentcore.test_access_findings import (
    CONDITIONAL,
    DEFINITE,
    PULL,
    READ_SECRET,
    SECRETS,
    STACK,
    TOKEN,
    allow,
    bucket,
    deny,
    get_att,
    memory,
    paths,
    reach,
    repository,
    role,
    runtime,
    scan,
    secret,
    sub,
    template,
    unscoped,
)
from tests.test_agentcore.test_normalize_support import FIXTURES, NAMES
from threatcode import iam
from threatcode.agentcore import (
    access,
    access_adapters,
    access_catalog,
    access_paths,
    access_reach,
    capabilities,
    snapshots,
)
from threatcode.agentcore.access_iam import GENERATED_SUFFIX_LENGTH, Questions, StepBudget
from threatcode.agentcore.access_scope import AccessScope
from threatcode.engine.hybrid import HybridEngine
from threatcode.iam import identity
from threatcode.iam.policy import Known, PolicyValue
from threatcode.iam.roles import PARTITION_REFERENCE
from threatcode.ir.graph import InfraGraph
from threatcode.models.report import ThreatReport
from threatcode.models.threat import UNSCOPED_GRANT_RULE_PREFIX, ReachCertainty, Threat
from threatcode.parsers import detect_and_parse
from threatcode.parsers.cloudformation import CloudFormationParser

CATALOG = access_catalog.adapted()
SAMPLE = "sample-0123456789"
# Every kind a capability of the catalog applies to, with the ARN form of such a resource
KINDS = sorted(
    {
        (kind, capability.id)
        for capability in CATALOG.capabilities()
        for kind in capability.target_kinds
        if capability.probe(kind) is not None
    }
)
# The characters that could start something under a resource
STARTS = "/:"


@pytest.fixture(scope="module")
def engine() -> HybridEngine:
    return HybridEngine()


def asking() -> Questions:
    return Questions(iam.Premises(bindings=(iam.Binding(PARTITION_REFERENCE, "aws"),)))


def sample_of(kind: str, capability: str) -> PolicyValue:
    """The ARN of one resource of a kind: its form with a name written in."""
    found = CATALOG.get(capability)
    assert found is not None
    form = found.probe(kind)
    assert form is not None
    parts = [
        SAMPLE if not isinstance(part, Known) and not part.ref else part for part in form.segments
    ]
    return PolicyValue.of(*parts)


def followed(arn: PolicyValue, text: str) -> PolicyValue:
    return PolicyValue.of(*arn.segments, text)


class TestWhatLiesUnderAResource:
    """``continued_by``: read from the ARN formats of the vendored service reference."""

    @pytest.mark.parametrize(
        ("kind", "starts"),
        [
            # The objects of a bucket are <bucket>/<key>
            ("aws_s3_bucket", {"/"}),
            # The versions and aliases of a function are <function>:<version>
            ("aws_lambda_function", {":"}),
            # The endpoints of a runtime are <runtime>/runtime-endpoint/<name>
            ("runtime", {"/"}),
            # Nothing lies under these: <role>/more is another role
            ("aws_secretsmanager_secret", set()),
            ("aws_iam_role", set()),
            ("aws_ecr_repository", set()),
            # A memory id holds no slash, so <memory>/more is no other memory
            ("memory", {"/"}),
            ("gateway", {"/"}),
            # A kind nobody knows continues with nothing
            ("aws_no_such_thing", set()),
        ],
    )
    def test_what_starts_a_resource_under_one_of_the_kind(
        self, kind: str, starts: set[str]
    ) -> None:
        assert access_adapters.continued_by(kind) == starts

    def test_only_a_character_of_the_format_starts_something_under_it(self) -> None:
        own = "arn:${Partition}:svc:${Region}:${Account}:thing/${Name}"
        formats = [
            own,
            own + "/part/${Part}",
            own + ":${Version}",
            # A longer name of the same type, and another type whose name begins the same
            own + "${More}",
            own.replace("thing/", "thing-set/") + "/x",
        ]

        assert access_adapters.starts_under(own, formats) == {"/", ":"}

    def test_every_kind_of_the_catalog_is_one_the_table_knows(self) -> None:
        known = access_adapters._resource_types_by_kind()

        assert {kind for kind, _ in KINDS} <= set(known)

    @pytest.mark.parametrize(("kind", "capability"), KINDS)
    def test_a_grant_is_confined_by_the_arn_and_by_what_lies_under_it_and_by_nothing_else(
        self, kind: str, capability: str
    ) -> None:
        """For every kind: the confined forms, and the nearest forms that are not."""
        arn = sample_of(kind, capability)
        starts = access_adapters.continued_by(kind)

        def confined(pattern: PolicyValue) -> bool:
            return asking().confined_to(pattern, arn, StepBudget(), continued=starts)

        assert confined(arn)
        for start in STARTS:
            # What starts a resource under this one stays inside it; any other does not
            assert confined(followed(arn, f"{start}*")) is (start in starts)
            assert confined(followed(arn, f"{start}inside")) is (start in starts)
        # Merely beginning as the ARN does is naming every resource that begins so
        assert not confined(followed(arn, "*"))
        assert not confined(followed(arn, "?"))
        assert not confined(followed(arn, "-*"))
        assert not confined(followed(arn, "x"))


# The kinds whose identifier the vendored CloudFormation schema writes with a pattern that
# holds no slash: after the ARN of one of them, "/" starts nothing that is another
# resource of the kind. Derived in access_adapters.identifier_admits_slash; listed here so
# that a schema that comes to admit a slash fails this test
SLASH_FREE = {
    "memory": "MemoryId",
    "gateway": "GatewayIdentifier",
    "browser": "BrowserId",
    "code_interpreter": "CodeInterpreterId",
    "policy": "PolicyId",
    "policy_engine": "PolicyEngineId",
    "harness": "HarnessId",
    "api_key_credential_provider": "Name",
    "oauth2_credential_provider": "Name",
    "aws_bedrockagentcore_payment_credential_provider": "Name",
    "aws_bedrockagentcore_payment_manager": "PaymentManagerId",
}


class TestAnIdentifierWithoutASlash:
    """Item 4 of the labelling study: ``<memory>/*`` is that memory, not every memory."""

    def test_the_kinds_are_derived_from_the_vendored_schemas(self) -> None:
        derived = {
            kind for kind, _ in KINDS if access_adapters.identifier_admits_slash(kind) is False
        }
        assert derived == set(SLASH_FREE)

    @pytest.mark.parametrize(("kind", "attribute"), sorted(SLASH_FREE.items()))
    def test_no_schema_lets_the_identifier_of_a_listed_kind_hold_a_slash(
        self, kind: str, attribute: str
    ) -> None:
        resource = access_adapters._resource_types_by_kind()[kind]
        (row,) = [
            r
            for r in identity.IDENTITIES
            if r.iam_resource == resource and snapshots.has_resource_type(r.cloudformation)
        ]
        info = snapshots.property_info(row.cloudformation, attribute)
        assert info is not None and info.pattern is not None
        assert access_adapters.identifier_pattern(kind) == info.pattern
        # The schema's own pattern, read by the regular expression engine: anchored, and it
        # matches no value with a slash in it that it would match without one
        assert info.pattern.startswith("^") and info.pattern.endswith("$")
        assert not access_adapters.pattern_admits(info.pattern, "/")
        assert "/" in access_adapters.continued_by(kind)

    @pytest.mark.parametrize(
        "kind",
        [
            # A role ARN holds its path, a repository name may hold a slash
            "aws_iam_role",
            "aws_ecr_repository",
            # No pattern in the schemas: unknown, so it stays as it is
            "aws_secretsmanager_secret",
            "aws_dynamodb_table",
            "aws_lambda_function",
            "workload_identity",
            # A pattern that is not anchored says nothing about the whole value
            "runtime",
        ],
    )
    def test_a_kind_whose_identifier_may_hold_a_slash_is_not_listed(self, kind: str) -> None:
        assert access_adapters.identifier_admits_slash(kind) is not False

    @pytest.mark.parametrize(
        ("pattern", "admits"),
        [
            ("^[a-zA-Z][a-zA-Z0-9-_]{0,99}-[a-zA-Z0-9]{10}$", False),
            ("^(aws\\.browser\\.v1|[a-z]{1,4})$", False),
            ("^[a-zA-Z0-9\\-_]+$", False),
            ("^[-a]$", False),
            # Not anchored at both ends, or an alternative outside a group
            ("[a-z]+", True),
            ("^[a-z]+", True),
            ("[a-z]+$", True),
            ("^a|b$", True),
            ("^a\\$", True),
            # A slash, in a range or as text, and what cannot be read
            ("^[a-z/]+$", True),
            ("^[.-0]$", True),
            ("^a\\/b$", True),
            ("^.$", True),
            ("^[^a]$", True),
            ("^\\S+$", True),
            ("^(?=x)a$", True),
            ("^(a$", True),
            ("^a)$", True),
            ("^[a-z$", True),
            ("^[]$", True),
        ],
    )
    def test_what_a_pattern_is_proven_not_to_hold(self, pattern: str, admits: bool) -> None:
        assert access_adapters.pattern_admits(pattern, "/") is admits

    def test_the_arn_of_a_memory_and_a_slash_is_that_memory_in_the_engine(
        self, engine: HybridEngine
    ) -> None:
        mine = sub("${Notes.MemoryArn}/*")
        data = template(
            Role=role(allow(["bedrock-agentcore:GetEvent"], [get_att("Notes", "MemoryArn"), mine])),
            Notes=memory(),
            Agent=runtime("Role", MEMORY_ID=get_att("Notes", "MemoryId")),
        )
        report = scan(engine, data)

        assert unscoped(report) == set()
        assert paths(report) == set()
        assert ("memory.read", "Notes", DEFINITE, True) in reach(report, "Agent")

    def test_a_star_after_the_arn_of_a_memory_is_still_a_wildcard(
        self, engine: HybridEngine
    ) -> None:
        data = template(
            Role=role(allow(["bedrock-agentcore:GetEvent"], [sub("${Notes.MemoryArn}*")])),
            Notes=memory(),
            Agent=runtime("Role"),
        )
        report = scan(engine, data)

        assert {(r, c) for r, c, _ in unscoped(report)} == {("Role", "memory.read")}


S3 = "s3:GetObject"
ECR = "arn:${AWS::Partition}:ecr:${AWS::Region}:${AWS::AccountId}:repository/"


class TestTheKindDecidesWhatLiesUnderAResource:
    """The reach of a role asks with the kind of the resource, not with every separator."""

    def asked(self) -> tuple[access_reach._Asked, AccessScope]:
        data = template(
            Role=role(allow(S3, "*")),
            Data=bucket("agent-data"),
            App=repository("team/app"),
            Agent=runtime("Role"),
        )
        graph = InfraGraph.from_parsed(CloudFormationParser(resolve=True).parse(data))
        (model,) = only_scope(graph).roles.roles
        questions = Questions(access.analysis_premises(only_scope(graph)))
        return access_reach._Asked(model, questions), only_scope(graph)

    def test_a_slash_continues_a_bucket_and_not_a_repository(self) -> None:
        asked, graph = self.asked()
        arns = access_adapters.RoleArns(graph.nodes)
        data, app = arns.spelled(graph.nodes["Data"]), arns.spelled(graph.nodes["App"])
        objects = PolicyValue.known("arn:aws:s3:::agent-data/*")
        typed = "arn:aws:ecr:us-east-1:123456789012:repository/team/app"

        assert asked.is_confined(objects, data, "aws_s3_bucket", "Data")
        assert asked.is_confined(PolicyValue.known(typed), app, "aws_ecr_repository", "App")
        assert not asked.is_confined(
            PolicyValue.known(typed + "/*"), app, "aws_ecr_repository", "App"
        )
        # A pattern that is confined is remembered as no wildcard grant; the other is not
        assert objects in asked.confined
        assert PolicyValue.known(typed + "/*") not in asked.confined


class TestTheInputsOfTheReview:
    """A prefix was taken for a resource: these scanned to nothing on a role of one agent."""

    def test_a_bucket_name_and_a_star_names_every_bucket_that_begins_so(
        self, engine: HybridEngine
    ) -> None:
        # With what the reference lists beside the read (``capabilities.FURTHER_ACTIONS``)
        further = [item.further for item in capabilities.second_permissions(S3)]
        grant = role(allow([S3, *further], "arn:aws:s3:::data-bucket-x*"))

        alone = scan(
            engine, template(Role=grant, Data=bucket("data-bucket-x"), Agent=runtime("Role"))
        )

        assert paths(alone) == {("Agent", "Data", "data.read", 1, DEFINITE)}
        assert unscoped(alone) == {("Role", "data.read", DEFINITE)}

        # The bucket it also covers, once it is in the input: the same finding, one more path
        both = scan(
            engine,
            template(
                Role=grant,
                Data=bucket("data-bucket-x"),
                Other=bucket("data-bucket-xyz"),
                Agent=runtime("Role"),
            ),
        )
        assert paths(both) == {
            ("Agent", "Data", "data.read", 1, DEFINITE),
            ("Agent", "Other", "data.read", 1, DEFINITE),
        }
        assert unscoped(both) == unscoped(alone)

    def test_a_secret_name_and_a_star_names_every_secret_that_begins_so(
        self, engine: HybridEngine
    ) -> None:
        joined = {
            "Fn::Join": [
                "",
                [
                    "arn:",
                    {"Ref": "AWS::Partition"},
                    ":secretsmanager:",
                    {"Ref": "AWS::Region"},
                    ":",
                    {"Ref": "AWS::AccountId"},
                    ":secret:prod/db-*",
                ],
            ]
        }
        grant = role(allow(READ_SECRET, joined))

        alone = scan(engine, template(Role=grant, Vault=secret("prod/db"), Agent=runtime("Role")))

        assert paths(alone) == {("Agent", "Vault", "secrets.read", 1, DEFINITE)}
        assert {capability for _, capability, _ in unscoped(alone)} == {"secrets.read"}

        both = scan(
            engine,
            template(
                Role=grant,
                Vault=secret("prod/db"),
                Replica=secret("prod/db-replica"),
                Agent=runtime("Role"),
            ),
        )
        assert paths(both) == {
            ("Agent", "Replica", "secrets.read", 1, DEFINITE),
            ("Agent", "Vault", "secrets.read", 1, DEFINITE),
        }

    def test_what_follows_a_slash_after_a_repository_is_another_repository(
        self, engine: HybridEngine
    ) -> None:
        """Nothing lies under a repository: ``team/app/*`` names ``team/app/tools`` and more."""
        grant = role(allow(PULL, sub(ECR + "team/app/*")), TOKEN)

        report = scan(
            engine, template(Role=grant, App=repository("team/app"), Agent=runtime("Role"))
        )

        assert {capability for _, capability, _ in unscoped(report)} == {"image.pull"}

    def test_a_glob_under_the_name_of_a_node_is_that_node_and_no_resource_outside(
        self, engine: HybridEngine
    ) -> None:
        """A Deny on the node closes what the Allow spells out around its name."""
        spelled = sub("arn:${AWS::Partition}:s3:::agent-data/*")
        grant = role(allow(S3, spelled), deny(S3, sub("${Data.Arn}/*")))

        report = scan(
            engine, template(Role=grant, Data=bucket("agent-data"), Agent=runtime("Role"))
        )

        assert reach(report, "Agent") == set()
        assert paths(report) == set()
        assert unscoped(report) == set()

    def test_the_objects_of_one_bucket_of_someone_else_are_one_named_resource(
        self, engine: HybridEngine
    ) -> None:
        """The narrowest common way to grant object access is no wildcard grant."""
        grant = role(allow(S3, "arn:aws:s3:::someone-elses-bucket/*"))
        outside = "external:aws_s3_bucket:arn:aws:s3:::someone-elses-bucket"

        report = scan(engine, template(Role=grant, Data=bucket("data"), Agent=runtime("Role")))

        assert unscoped(report) == set()
        assert paths(report) == set()
        assert reach(report, "Agent") == {("data.read", outside, CONDITIONAL, False)}


# For each capability: the action, the node it is asked on, and the rungs of the ladder
# from one resource to everything. ``wide`` says that the rung is a wildcard grant.
LADDERS: dict[str, tuple[Any, dict[str, Any], list[Any], dict[str, tuple[object, bool]]]] = {
    "data.read": (
        S3,
        {"Data": bucket("agent-data")},
        [],
        {
            "one node": (sub("${Data.Arn}/*"), False),
            "one resource outside": ("arn:aws:s3:::their-bucket/*", False),
            "a prefix": ("arn:aws:s3:::their-*", True),
            "the kind": ("arn:aws:s3:::*", True),
            "everything": ("*", True),
        },
    ),
    "secrets.read": (
        READ_SECRET,
        {"Vault": secret()},
        [],
        {
            "one node": (sub(SECRETS + "service/credentials-??????"), False),
            "one resource outside": (
                "arn:aws:secretsmanager:us-east-1:111122223333:secret:theirs-AbCdEf",
                False,
            ),
            # The one secret ``theirs``: its name and the six characters AWS adds
            "one resource outside by its name": (
                "arn:aws:secretsmanager:us-east-1:111122223333:secret:theirs-??????",
                False,
            ),
            "a prefix": (sub(SECRETS + "theirs-*"), True),
            "the kind": (sub(SECRETS + "*"), True),
            "everything": ("*", True),
        },
    ),
    "memory.read": (
        "bedrock-agentcore:*",
        {"Notes": memory()},
        [],
        {
            "one node": (get_att("Notes", "MemoryArn"), False),
            "one resource outside": (sub(STACK + "memory/partner-0123456789"), False),
            "a prefix": (sub(STACK + "memory/partner-*"), True),
            "the kind": (sub(STACK + "memory/*"), True),
            "everything": ("*", True),
        },
    ),
    "image.pull": (
        PULL,
        {"App": repository("team/app")},
        [TOKEN],
        {
            "one node": (get_att("App", "Arn"), False),
            "one resource outside": (
                "arn:aws:ecr:us-east-1:123456789012:repository/team/elsewhere",
                False,
            ),
            "a prefix": (sub(ECR + "team/*"), True),
            "the kind": (sub(ECR + "*"), True),
            "everything": ("*", True),
        },
    ),
}
RUNGS = [(capability, rung) for capability, ladder in LADDERS.items() for rung in ladder[3]]


def climbed(engine: HybridEngine, capability: str, rung: str, *, shared: bool) -> ThreatReport:
    actions, nodes, more, rungs = LADDERS[capability]
    second = {"Second": runtime("Role")} if shared else {}
    grant = role(allow(actions, rungs[rung][0]), *more)
    return scan(engine, template(**nodes, Role=grant, Agent=runtime("Role"), **second))


@pytest.mark.parametrize(("capability", "rung"), RUNGS)
class TestFromOneResourceToEverything:
    def test_a_wildcard_is_a_finding_about_the_role_and_one_resource_is_not(
        self, engine: HybridEngine, capability: str, rung: str
    ) -> None:
        wide = LADDERS[capability][3][rung][1]

        report = climbed(engine, capability, rung, shared=False)

        assert (capability in {found for _, found, _ in unscoped(report)}) is wide

    def test_one_resource_is_listed_and_is_a_path_only_on_a_shared_role(
        self, engine: HybridEngine, capability: str, rung: str
    ) -> None:
        if LADDERS[capability][3][rung][1]:
            pytest.skip("a wildcard: the test above")
        (node,) = LADDERS[capability][1]

        alone = climbed(engine, capability, rung, shared=False)
        shared = climbed(engine, capability, rung, shared=True)

        reached = {
            target
            for found, target, certainty, _ in reach(alone, "Agent")
            if found == capability and certainty != "unknown"
        }
        (target,) = reached
        assert (target == node) is (rung == "one node")
        assert target.startswith(access.EXTERNAL_TARGET_PREFIX) is (rung != "one node")
        if rung == "one resource outside by its name":
            # The resource as the grant writes it: its full ARN is not known
            assert target.endswith(str(LADDERS[capability][3][rung][0]))
        # Someone gave this agent this resource: inventory
        assert not [path for path in paths(alone) if path[2] == capability]
        # The same grant on a role two agents run as: a path for each
        assert {(entry, to) for entry, to, found, _, _ in paths(shared) if found == capability} == {
            ("Agent", target),
            ("Second", target),
        }
        assert capability not in {found for _, found, _ in unscoped(shared)}


TYPED = "arn:aws:secretsmanager:us-east-1:123456789012:secret:prod/db-"
MARKS = "?" * GENERATED_SUFFIX_LENGTH


class TestASecretNamedByItsNameAndSixQuestionMarks:
    """``secret:<name>-??????`` is the secret of that name, in a template too."""

    def reading(
        self, *statements: dict[str, Any], shared: bool = True, **more: Any
    ) -> dict[str, Any]:
        second = {"Second": runtime("Role")} if shared else {}
        return template(
            Vault=secret("prod/db"), Role=role(*statements), Agent=runtime("Role"), **second, **more
        )

    def test_with_the_account_typed_out_it_is_a_path_on_a_shared_role(
        self, engine: HybridEngine
    ) -> None:
        """It was reach of unknown certainty: no path, and nothing said."""
        report = scan(engine, self.reading(allow(READ_SECRET, TYPED + MARKS)))

        # Conditional: the account and the region are taken to be the stack's own
        assert paths(report) == {
            ("Agent", "Vault", "secrets.read", 1, CONDITIONAL),
            ("Second", "Vault", "secrets.read", 1, CONDITIONAL),
        }
        assert unscoped(report) == set()

    def test_on_a_role_of_one_agent_it_is_inventory(self, engine: HybridEngine) -> None:
        report = scan(engine, self.reading(allow(READ_SECRET, TYPED + MARKS), shared=False))

        assert paths(report) == set()
        assert unscoped(report) == set()
        assert reach(report, "Agent") == {("secrets.read", "Vault", CONDITIONAL, False)}

    def test_the_statement_is_cited_as_the_policy_writes_it(self, engine: HybridEngine) -> None:
        report = scan(engine, self.reading(allow(READ_SECRET, TYPED + MARKS)))

        (first, *_) = [threat for threat in report.threats if threat.agent_path is not None]
        assert first.agent_path is not None
        (evidence,) = first.agent_path.hops[0].evidence
        assert evidence.resource == TYPED + MARKS

    @pytest.mark.parametrize("marks", ["?" * 5, "?" * 7])
    def test_another_number_of_question_marks_is_not_that_secret(
        self, engine: HybridEngine, marks: str
    ) -> None:
        report = scan(engine, self.reading(allow(READ_SECRET, sub(SECRETS + "prod/db-" + marks))))

        assert not [path for path in paths(report) if path[4] == DEFINITE]
        assert ("secrets.read", "Vault", DEFINITE, False) not in reach(report, "Agent")

    def test_a_deny_written_that_way_takes_the_secret_away_for_certain(
        self, engine: HybridEngine
    ) -> None:
        report = scan(
            engine,
            self.reading(
                allow(READ_SECRET, "*"),
                deny(READ_SECRET, sub(SECRETS + "prod/db-" + MARKS)),
                Other=secret("prod/api"),
            ),
        )

        assert {target for _, target, _, _, _ in paths(report)} == {"Other"}
        assert not [row for row in reach(report, "Agent") if row[1] == "Vault"]


def role_findings(report: ThreatReport) -> list[Threat]:
    return [t for t in report.threats if t.rule_id.startswith(UNSCOPED_GRANT_RULE_PREFIX)]


def every_fixture_form() -> list[tuple[str, str]]:
    return [(name, file) for name in NAMES for file in ("template.json", "plan.json")]


class TestAConditionalRoleFindingSaysWhatItRestsOn:
    """Its metadata lists every open point under ``assumptions``, whatever kind it is."""

    def assert_rests_on_what_it_says(self, finding: Threat) -> None:
        """On the finding, or on a statement it cites: never on nothing, and never when definite."""
        metadata = finding.metadata
        listed = metadata.get(access.METADATA_ASSUMPTIONS, [])
        cited = [entry["assumptions"] for entry in metadata[access.METADATA_EVIDENCE]]
        if metadata[access.METADATA_CERTAINTY] != ReachCertainty.CONDITIONAL.value:
            assert not listed and not any(cited)
            return
        assert listed or any(cited)
        # An open point about what the finding is stands on the finding, not on a statement
        for assumptions in cited:
            assert not [entry for entry in assumptions if "cannot be told" in entry["text"]]

    def test_a_pattern_of_which_it_cannot_be_told_what_it_names(self, engine: HybridEngine) -> None:
        """That open point was in the description alone."""
        grant = role(allow(S3, sub("${Data.Arn}*")))
        report = scan(engine, template(Role=grant, Data=bucket(), Agent=runtime("Role")))

        (finding,) = role_findings(report)
        self.assert_rests_on_what_it_says(finding)
        (open_point,) = [
            entry
            for entry in finding.metadata[access.METADATA_ASSUMPTIONS]
            if "cannot be told" in entry["text"]
        ]
        assert open_point["text"] in finding.description

    @pytest.mark.parametrize(("name", "file"), every_fixture_form())
    def test_every_role_finding_of_every_fixture(
        self, engine: HybridEngine, name: str, file: str
    ) -> None:
        graph = InfraGraph.from_parsed(detect_and_parse(FIXTURES / name / file))

        for finding in role_findings(engine.analyze(graph, input_file=file)):
            self.assert_rests_on_what_it_says(finding)


AGENTS = 50


def crowd() -> dict[str, Any]:
    """Fifty agents on one role that allows everything, beside one secret and one memory."""
    agents = {f"Agent{number:02d}": runtime("Role") for number in range(AGENTS)}
    return template(Role=role(allow("*", "*")), Vault=secret(), Notes=memory(), **agents)


class TestWhatTheCapOnPathsKeeps:
    """Past fifty paths an entry keeps what matters most, not what sorts first by address."""

    @pytest.fixture(scope="class")
    @staticmethod
    def analyses() -> tuple[access.AccessAnalysis, access.AccessAnalysis]:
        graph = InfraGraph.from_parsed(CloudFormationParser(resolve=True).parse(crowd()))
        cut = access.analyze(only_scope(graph), only_scope(graph).roles, CATALOG)
        patch = pytest.MonkeyPatch()
        patch.setattr(access_paths, "MAX_PATH_THREATS_PER_ENTRY", 100_000)
        try:
            whole = access.analyze(only_scope(graph), only_scope(graph).roles, CATALOG)
        finally:
            patch.undo()
        return cut, whole

    @staticmethod
    def most_severe_first(every: list[Any]) -> list[Any]:
        """By severity, certainty and length; among equals the capabilities take turns."""
        turns: dict[tuple[str, int, int], int] = {}
        weighed = []
        for position, path in enumerate(sorted(every, key=lambda path: path.order_key())):
            capability = CATALOG.get(path.capability)
            assert capability is not None
            order = path.order_key()
            level = (path.capability, order[0], order[1])
            turns[level] = turns.get(level, 0) + 1
            weighed.append(
                ((-capability.severity.rank, order[0], order[1], turns[level]), position)
            )
        ordered = sorted(every, key=lambda path: path.order_key())
        return [ordered[position] for _, position in sorted(weighed)]

    def test_the_cap_cuts(
        self, analyses: tuple[access.AccessAnalysis, access.AccessAnalysis]
    ) -> None:
        cut, whole = analyses

        assert len(cut.paths) == AGENTS * access.MAX_PATH_THREATS_PER_ENTRY
        assert len(whole.paths) > len(cut.paths)
        assert all(radius.truncated for radius in cut.blast_radius)

    def test_the_path_to_the_secret_survives_for_every_agent(
        self, analyses: tuple[access.AccessAnalysis, access.AccessAnalysis]
    ) -> None:
        cut, _ = analyses

        kept = {path.entry for path in cut.paths if path.capability == "secrets.read"}
        assert kept == {f"Agent{number:02d}" for number in range(AGENTS)}

    def test_what_is_kept_is_the_most_severe_then_the_surest_then_the_shortest(
        self, analyses: tuple[access.AccessAnalysis, access.AccessAnalysis]
    ) -> None:
        cut, whole = analyses
        entry = "Agent07"
        every = [path for path in whole.paths if path.entry == entry]
        kept = [path for path in cut.paths if path.entry == entry]

        first = self.most_severe_first(every)[: access.MAX_PATH_THREATS_PER_ENTRY]
        # What is kept is reported in the order paths always were
        assert kept == sorted(first, key=lambda path: path.order_key())
        severity = {path: CATALOG.get(path.capability) for path in every}
        ranks = {path: found.severity.rank for path, found in severity.items() if found is not None}
        dropped = [path for path in every if path not in kept]
        assert min(ranks[path] for path in kept) >= max(ranks[path] for path in dropped)
        # Every capability of the severity that is kept has a path among the kept
        top = max(ranks.values())
        assert {path.capability for path in every if ranks[path] == top} == {
            path.capability for path in kept if ranks[path] == top
        }

    def test_an_entry_under_the_cap_reports_what_it_did(self, engine: HybridEngine) -> None:
        graph = InfraGraph.from_parsed(
            detect_and_parse(FIXTURES / "shared_wildcard_role" / "template.json")
        )
        analysis = access.analyze(only_scope(graph), only_scope(graph).roles, CATALOG)

        for entry in {path.entry for path in analysis.paths}:
            mine = [path for path in analysis.paths if path.entry == entry]
            assert mine == sorted(mine, key=lambda path: path.order_key())
