"""No work hides from the resolution budget: a fuzz test on a step bound.

Resolution is bounded by a budget of steps. That bounds the time it takes only if every
loop charges the budget for the work it does: twice, input was found that took minutes
while the budget saw almost nothing, because a comparison or a rewrite was repeated
without a charge (options of nested ``Fn::If`` compared member by member, planned
blocks written out once per configuration block).

The tests here generate nested and repeated shapes, of intrinsic functions for
CloudFormation and of blocks, instances, modules and documents for Terraform plans,
and hold every run to a bound that needs no clock:

- the steps charged never exceed the limit of the budget, whatever the limit is;
- the work done, counted in calls of the interpreter (``work_count``), is at most a
  fixed number of calls per step charged and per value of the input.

So any input either finishes within a bound proportional to its size, or ends as
unknown with the reason "budget", within a bound proportional to the budget. A loop
that does not charge shows as work that grows faster than the steps, and the run is
stopped at the allowed number of calls instead of running on.

The examples are derived from the test names, as in ``test_reference_properties``; set
``THREATCODE_PROPERTY_EXAMPLES`` to search further.
"""

from __future__ import annotations

import os
from collections.abc import Callable, Iterator
from contextlib import ExitStack, contextmanager
from typing import Any
from unittest.mock import patch

import pytest
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

import threatcode.parsers.cloudformation as cloudformation
import threatcode.parsers.terraform_hcl as terraform_hcl
import threatcode.parsers.terraform_plan as terraform_plan
from tests.test_parsers.terraform_plans import Json, block, change, const, plan, planned, refs
from tests.test_parsers.work_count import counted, most_calls
from threatcode.ir._build import budget_for, count_distinct_values
from threatcode.ir.attributes import Resolution, UnitResolution
from threatcode.ir.resolved import UnknownReason, ValueState
from threatcode.parsers._hcl_adapter import HclBlock
from threatcode.parsers.base import ParsedOutput, ParsedResource
from threatcode.parsers.cloudformation import CloudFormationParser
from threatcode.parsers.cloudformation_refs import resolve_template
from threatcode.parsers.terraform_plan import TerraformPlanParser

EXTRA_EXAMPLES = os.environ.get("THREATCODE_PROPERTY_EXAMPLES")
FUZZ = settings(
    max_examples=int(EXTRA_EXAMPLES) if EXTRA_EXAMPLES else 60,
    deadline=None,
    derandomize=EXTRA_EXAMPLES is None,
    database=None,
    suppress_health_check=[HealthCheck.too_slow, HealthCheck.data_too_large],
)

# The steps a generated input may be given per value it holds, and a floor. The shapes
# below multiply (every instance reads every instance, every block fits every block),
# so some of them spend all of it and end as unknown: that is the second half of the
# claim, and it is held to the same bound.
STEPS_PER_VALUE = 40
STEPS_FLOOR = 2_000


def step_limit(document: Any) -> int:
    return STEPS_PER_VALUE * count_distinct_values(document) + STEPS_FLOOR


# The entry point of the resolution in each parser. 1.0.0's own parse of the input comes
# first and is not resolution: only what these do is counted
RESOLUTION_ENTRIES = (
    (cloudformation, "_attach_resolution"),
    (terraform_plan, "_attach_resolution"),
    (terraform_hcl, "_resolve_unit"),
)


@contextmanager
def resolution_counted(allowed: int) -> Iterator[list[int]]:
    """Count the calls of the resolution only, and stop it past ``allowed`` calls.

    The list it gives holds the calls of each resolution run inside the block.
    """
    calls: list[int] = []

    def counting(original: Callable[..., Any]) -> Callable[..., Any]:
        def run(*args: Any, **kwargs: Any) -> Any:
            with counted(allowed) as work:
                result = original(*args, **kwargs)
            calls.append(work.calls)
            return result

        return run

    with ExitStack() as stack:
        for module, name in RESOLUTION_ENTRIES:
            stack.enter_context(patch.object(module, name, counting(getattr(module, name))))
        yield calls


def assert_work_is_charged(parse: Any, document: Any, limit: int) -> ParsedOutput:
    """Parse under a budget of ``limit`` steps; the resolution does no more work than the
    steps pay for."""
    values = count_distinct_values(document)
    with resolution_counted(most_calls(limit, values)) as calls:
        parsed: ParsedOutput = parse(limit).parse(document)
    (spent,) = calls
    steps = parsed.resolution.steps
    assert parsed.resolution.step_limit == limit
    assert steps <= limit
    assert spent <= most_calls(steps, values), (spent, steps, values)
    if parsed.resolution.truncated:
        # What the budget did not reach is unknown for that reason, on a marked resource
        assert any(
            resource.resolution.truncated
            for resource in parsed.resources
            if resource.resolution is not None
        )
    return parsed


# -- CloudFormation: nested and repeated intrinsic functions ----------------------------------

NAMES = ["Bucket", "Queue", "Role"]
# Resources that exist only to be referred to: many different reads
MANY = [f"R{index}" for index in range(40)]

LEAF = st.one_of(
    st.sampled_from(["text", "", "arn:aws:s3:::x/*", "{{resolve:ssm:/p}}", "${NotAVariable}"]),
    st.integers(0, 3),
    st.sampled_from(NAMES).map(lambda name: {"Ref": name}),
    st.sampled_from(NAMES).map(lambda name: {"Fn::GetAtt": [name, "Arn"]}),
    st.just({"Ref": "Stage"}),
    st.just({"Ref": "AWS::Region"}),
    st.just({"Ref": "AWS::NoValue"}),
    st.just({"Ref": "Undefined"}),
    st.just({"Fn::ImportValue": "shared"}),
)

# How one value is wrapped in another; applied over and over, this nests
WRAPPERS = {
    "if_then": lambda inner, tail: {"Fn::If": ["Condition", inner, tail]},
    "if_else": lambda inner, tail: {"Fn::If": ["Condition", tail, inner]},
    "join": lambda inner, tail: {"Fn::Join": ["-", [tail, inner, "x"]]},
    "sub": lambda inner, tail: {"Fn::Sub": ["${A}/${B}/${Bucket}", {"A": inner, "B": tail}]},
    "select": lambda inner, tail: {"Fn::Select": [0, [inner, tail]]},
    "base64": lambda inner, tail: {"Fn::Base64": inner},
    "list": lambda inner, tail: [tail, inner],
    "map": lambda inner, tail: {"key": inner, "other": tail},
    "for_each": lambda inner, tail: {
        "stated": inner,
        "Fn::ForEach::Loop": ["N", ["a", "b"], {"Key${N}": tail}],
    },
    "transform": lambda inner, tail: {"Fn::Transform": {"Name": "Macro"}, "stated": inner},
}


@st.composite
def intrinsic_shapes(draw: st.DrawFn) -> Any:
    """A value built by nesting wrappers around repeated members."""
    value: Any = draw(LEAF)
    for _ in range(draw(st.integers(1, 4))):
        kind = draw(st.sampled_from(sorted(WRAPPERS)))
        depth = draw(st.integers(1, 30))
        width = draw(st.integers(0, 40))
        member = draw(LEAF)
        distinct = draw(st.booleans())
        for level in range(depth):
            # A long run of the same member that differs only at its end, or a run of
            # references to as many different resources
            tail: Any = [member] * width + [f"end{level}"] if width else member
            if distinct and width:
                tail = [{"Ref": name} for name in MANY[:width]]
            if draw(st.booleans()) and kind in ("join", "sub"):
                tail = member
            value = WRAPPERS[kind](value, tail)
    return value


@st.composite
def templates(draw: st.DrawFn) -> Json:
    transform = draw(
        st.sampled_from(
            [
                None,
                "AWS::LanguageExtensions",
                "AWS::Serverless-2016-10-31",
                ["AWS::LanguageExtensions", "AWS::Serverless-2016-10-31"],
                "MyMacro",
            ]
        )
    )
    shapes = draw(st.lists(intrinsic_shapes(), min_size=1, max_size=3))
    copies = draw(st.integers(1, 6))
    resources: Json = {
        "Bucket": {"Type": "AWS::S3::Bucket", "Properties": {"BucketName": "b"}},
        "Queue": {"Type": "AWS::SQS::Queue"},
        **{name: {"Type": "AWS::SNS::Topic"} for name in MANY},
    }
    for index, shape in enumerate(shapes):
        for copy in range(copies):
            kind = draw(st.sampled_from(["AWS::IAM::Role", "AWS::Serverless::Function"]))
            resources[f"Role{index}x{copy}" if index or copy else "Role"] = {
                "Type": kind,
                "Properties": {"Value": shape, "Other": [shape, shape]},
            }
    if draw(st.booleans()):
        resources["Fn::ForEach::Generated"] = [
            "N",
            ["a", "b"],
            {"Fn${N}": {"Type": "AWS::Serverless::Function", "Properties": {"V": shapes[0]}}},
        ]
    document: Json = {
        "Parameters": {"Stage": {"Type": "String"}},
        "Conditions": {"Condition": {"Fn::Equals": ["a", "b"]}},
        "Resources": resources,
    }
    if transform is not None:
        document["Transform"] = transform
    if draw(st.booleans()):
        document["Globals"] = {"Function": {"Environment": {"Variables": {"V": shapes[-1]}}}}
    return document


class TestCloudFormation:
    @FUZZ
    @given(document=templates(), fraction=st.sampled_from([1.0, 1.0, 0.5, 0.1, 0.01]))
    def test_nested_and_repeated_intrinsics_cost_what_the_budget_charges(
        self, document: Json, fraction: float
    ) -> None:
        limit = int(step_limit(document) * fraction)
        parsed = assert_work_is_charged(
            lambda steps: CloudFormationParser(budget_limit=steps, resolve=True), document, limit
        )
        if not parsed.resolution.truncated:
            # Within the budget, what the template states is never absent
            bucket = next(r for r in parsed.resources if r.address == "Bucket")
            assert bucket.resolution.attribute_state("BucketName") is not ValueState.ABSENT

    @pytest.mark.parametrize("kind", sorted(WRAPPERS))
    @pytest.mark.parametrize(("depth", "width"), [(40, 40), (90, 10), (10, 300)])
    @pytest.mark.parametrize("members", ["text", "references", "nulls"])
    def test_every_wrapper_nested_deep_and_wide(
        self, kind: str, depth: int, width: int, members: str
    ) -> None:
        # Each wrapper on its own, past the depth to which values are resolved, around
        # long runs of text, of references to different resources, and of nulls
        value: Any = "leaf"
        names = [f"R{index}" for index in range(width)]
        for level in range(depth):
            tail: Any = ["x"] * width + [f"end{level}"]
            if members == "references":
                tail = [{"Ref": name} for name in names]
            elif members == "nulls":
                tail = [None] * width
            value = WRAPPERS[kind](value, tail)
        document = {
            "Conditions": {"Condition": {"Fn::Equals": ["a", "b"]}},
            "Resources": {
                "Bucket": {"Type": "AWS::S3::Bucket"},
                "Role": {"Type": "AWS::IAM::Role", "Properties": {"Value": value}},
                **{name: {"Type": "AWS::SNS::Topic"} for name in names},
            },
        }
        assert_work_is_charged(
            lambda steps: CloudFormationParser(budget_limit=steps, resolve=True),
            document,
            step_limit(document),
        )

    @pytest.mark.parametrize("kind", ["base64", "select", "transform", "for_each"])
    def test_what_an_unknown_part_reads_is_charged_at_every_level_it_is_handed_up(
        self, kind: str
    ) -> None:
        # 3,000 references under 90 levels of a function that is not evaluated: each
        # level hands the reads of the level below on to its own unknown part
        names = [f"R{index}" for index in range(3_000)]
        value: Any = [{"Ref": name} for name in names]
        for _ in range(90):
            value = WRAPPERS[kind](value, "x")
        document = {
            "Resources": {
                "Role": {"Type": "AWS::IAM::Role", "Properties": {"Value": value}},
                **{name: {"Type": "AWS::SNS::Topic"} for name in names},
            },
        }
        assert_work_is_charged(
            lambda steps: CloudFormationParser(budget_limit=steps, resolve=True),
            document,
            step_limit(document),
        )


def shared_many_times_over(leaf: Any, width: int = 30, depth: int = 6) -> Any:
    """A value in which one list is reached ``width ** depth`` times.

    The loaders copy what they read into a plain tree, so a file cannot hold this; a
    caller of the parsers can. It is few values to count and very many to walk, and the
    budget is what stops the walk: every value that is looked at has to be charged, also
    one that is null.
    """
    value: Any = [leaf] * width
    for _ in range(depth):
        value = [value] * width
    return value


@pytest.mark.parametrize("leaf", [None, "text", 7, {"Ref": "AWS::NoValue"}], ids=repr)
class TestAValueSharedManyTimesOver:
    def test_in_a_template(self, leaf: Any) -> None:
        document = {
            "Resources": {
                "Role": {
                    "Type": "AWS::IAM::Role",
                    "Properties": {"Value": shared_many_times_over(leaf)},
                }
            }
        }
        limit = step_limit(document)
        values = count_distinct_values(document)
        with counted(most_calls(limit, values)) as work:
            resolution = resolve_template(document, limit)
        assert resolution.unit.steps <= limit
        assert work.calls <= most_calls(resolution.unit.steps, values)
        assert resolution.unit.truncated is True
        assert resolution.resources["Role"].attribute_state("Value") is ValueState.UNKNOWN

    def test_in_raw_terraform(self, leaf: Any) -> None:
        # python-hcl2 and 1.0.0's adapter hand the resolver a tree; the body of a block
        # is resolved under the budget all the same
        body = {"v": shared_many_times_over(leaf)}
        limit = step_limit(body)
        values = count_distinct_values(body)
        scope = terraform_hcl._Scope(terraform_hcl._Session(no_variables=True))
        budget = budget_for(body, limit)
        with counted(most_calls(limit, values)) as work:
            resolution = terraform_hcl._resolve_block(
                scope, "aws_x.y", HclBlock("resource", ("aws_x", "y"), body), budget, frozenset()
            )
        assert work.calls <= most_calls(budget.spent, values)
        assert resolution.truncated is True
        assert resolution.attribute_state("v") is ValueState.UNKNOWN

    def test_in_the_planned_values_of_a_plan(self, leaf: Any) -> None:
        value = shared_many_times_over(leaf if not isinstance(leaf, dict) else None)
        for marks in ({}, None):
            document = plan(
                [planned("aws_x", "y", v=value)],
                [block("aws_x", "y")],
                changes=[change("aws_x.y", marks)] if marks is not None else None,
            )
            assert assert_plan_resolution_is_charged(document).truncated is True

    def test_in_the_marks_of_a_plan(self, leaf: Any) -> None:
        # after_unknown is walked once per resource, before any value is built
        marks = shared_many_times_over(False)
        document = plan(
            [planned("aws_x", "y", key=index, v=[]) for index in range(50)],
            [block("aws_x", "y", count_expression=const(50))],
            changes=[change(f"aws_x.y[{index}]", {"v": marks}) for index in range(50)],
        )
        assert_plan_resolution_is_charged(document)


def assert_plan_resolution_is_charged(document: Json) -> UnitResolution:
    """Resolve a plan under its step limit without 1.0.0's parse of it, which walks a
    value shared many times over without a budget of its own; return the unit."""
    limit = step_limit(document)
    values = count_distinct_values(document)
    skipped: list[str] = []
    planned = TerraformPlanParser()._collect_planned(document, skipped)
    resources = [ParsedResource("aws_x", p.address, "y", "aws") for p in planned]
    with counted(most_calls(limit, values)) as work:
        unit = terraform_plan._attach_resolution(document, planned, resources, skipped, limit)
    assert unit.steps <= limit
    assert work.calls <= most_calls(unit.steps, values), (work.calls, unit.steps, values)
    assert all(isinstance(r.resolution, Resolution) for r in resources)
    return unit


# -- Terraform plans: nested and repeated blocks, instances, modules and documents -------------

KEYS = st.sampled_from(["same", "own", "mixed", "none"])


def _config_block(index: int, keys: str, nested: int, reads: str) -> Json:
    """One configuration block; ``keys`` says which constants it sets."""
    body: Json = {"security_groups": refs(reads)}
    if keys in ("same", "mixed"):
        body["port"] = const(22 if keys == "same" else index % 3)
    if keys == "own":
        body[f"u{index}"] = const("y")
        body["k"] = const("x")
    if nested:
        body["match"] = [_config_block(index, keys, nested - 1, reads)]
    return body


def _planned_block(index: int, keys: str, nested: int, members: int) -> Json:
    body: Json = {"k": [f"v{member}" for member in range(members)], "n": index}
    if keys in ("same", "mixed"):
        body["port"] = 22 if keys == "same" else index % 3
    if nested:
        body["match"] = [_planned_block(index, keys, nested - 1, members)]
    return body


def _marks(nested: int) -> Json:
    marks: Json = {"security_groups": True}
    if nested:
        marks["match"] = [_marks(nested - 1)]
    return marks


@st.composite
def block_plans(draw: st.DrawFn) -> Json:
    """One resource with planned and configuration blocks in every proportion."""
    planned_blocks = draw(st.integers(0, 40))
    config_blocks = draw(st.integers(0, 60))
    members = draw(st.integers(0, 60))
    keys = draw(KEYS)
    nested = draw(st.integers(0, 3))
    instances = draw(st.integers(1, 12))
    resources = [planned("aws_security_group", "a", key=index) for index in range(instances)]
    rules = [_planned_block(index, keys, nested, members) for index in range(planned_blocks)]
    resources.append(planned("aws_network_acl", "acl", rule=rules))
    reads = draw(st.sampled_from(["aws_security_group.a", "aws_security_group.a[0].id"]))
    return plan(
        resources,
        [
            block("aws_security_group", "a", count_expression=const(instances)),
            block(
                "aws_network_acl",
                "acl",
                expressions={
                    "rule": [
                        _config_block(index, keys, nested, reads) for index in range(config_blocks)
                    ]
                },
            ),
        ],
        changes=[change("aws_network_acl.acl", {"rule": [_marks(nested)] * planned_blocks})],
    )


@st.composite
def instance_plans(draw: st.DrawFn) -> Json:
    """Counted resources that read each other, through modules and data sources."""
    readers = draw(st.integers(1, 25))
    targets = draw(st.integers(1, 40))
    arguments = draw(st.integers(1, 4))
    chain = draw(st.integers(0, 6))
    style = draw(st.sampled_from(["splat", "paired", "indexed", "depends_on", "data"]))
    marked = draw(st.booleans())
    names = {
        "splat": ["aws_s3_bucket.b"],
        "paired": ["aws_s3_bucket.b", "count.index"],
        "indexed": ["aws_s3_bucket.b[0].arn", "aws_s3_bucket.b[0]", "aws_s3_bucket.b"],
        "depends_on": ["aws_s3_bucket.b"],
        "data": ["data.aws_iam_policy_document.doc.json", "data.aws_iam_policy_document.doc"],
    }[style]
    resources = [planned("aws_s3_bucket", "b", key=index) for index in range(targets)]
    resources += [planned("aws_iam_role", "r", key=index) for index in range(readers)]
    statements = [
        {"sid": f"S{index % 3}", "actions": ["s3:GetObject"], "resources": [None]}
        for index in range(draw(st.integers(0, 12)))
    ]
    resources.append(planned("aws_iam_policy_document", "doc", mode="data", statement=statements))
    blocks = [
        block("aws_s3_bucket", "b", count_expression=const(targets)),
        block(
            "aws_iam_role",
            "r",
            count_expression=const(readers),
            expressions={f"x{index}": refs(*names) for index in range(arguments)},
            depends_on=["aws_s3_bucket.b"] * (chain if style == "depends_on" else 0),
        ),
        block(
            "aws_iam_policy_document",
            "doc",
            mode="data",
            expressions={
                "statement": [{"resources": refs("aws_s3_bucket.b")} for _ in statements],
                "source_policy_documents": refs(
                    "data.aws_iam_policy_document.doc.json", "data.aws_iam_policy_document.doc"
                ),
            },
        ),
    ]
    changes = None
    if marked:
        changes = [
            change(f"aws_iam_role.r[{index}]", {f"x{n}": True for n in range(arguments)})
            for index in range(readers)
        ]
        changes.append(
            change(
                "data.aws_iam_policy_document.doc",
                {"json": True, "statement": [{"resources": [True]} for _ in statements]},
            )
        )
    # A chain of modules that hand one value on
    calls: Json = {}
    children: list[Json] = []
    inner_calls = calls
    for level in range(chain):
        module: Json = {
            "variables": {"v": {}},
            "outputs": {"o": {"expression": refs("var.v", *names)}},
            "resources": [
                block("aws_sqs_queue", "q", expressions={"name": refs("var.v", f"module.m{level}")})
            ],
            "module_calls": {},
        }
        inner_calls[f"m{level}"] = {
            "expressions": {"v": refs(f"module.m{level - 1}.o" if level else names[0])},
            "module": module,
        }
        inner_calls = module["module_calls"]
        prefix = ".".join(f"module.m{n}" for n in range(level + 1))
        children.append(
            {"address": prefix, "resources": [planned("aws_sqs_queue", "q", module=prefix)]}
        )
    nested_children: list[Json] = []
    for child in reversed(children):
        if nested_children:
            child["child_modules"] = nested_children
        nested_children = [child]
    return plan(
        resources, blocks, child_modules=nested_children, module_calls=calls, changes=changes
    )


class TestTerraformPlans:
    @FUZZ
    @given(document=block_plans(), fraction=st.sampled_from([1.0, 1.0, 0.5, 0.1, 0.01]))
    def test_blocks_in_every_proportion_cost_what_the_budget_charges(
        self, document: Json, fraction: float
    ) -> None:
        limit = int(step_limit(document) * fraction)
        assert_work_is_charged(
            lambda steps: TerraformPlanParser(budget_limit=steps, resolve=True), document, limit
        )

    @FUZZ
    @given(document=instance_plans(), fraction=st.sampled_from([1.0, 1.0, 0.5, 0.1, 0.01]))
    def test_instances_modules_and_documents_cost_what_the_budget_charges(
        self, document: Json, fraction: float
    ) -> None:
        limit = int(step_limit(document) * fraction)
        parsed = assert_work_is_charged(
            lambda steps: TerraformPlanParser(budget_limit=steps, resolve=True), document, limit
        )
        for resource in parsed.resources:
            resolution = resource.resolution
            if resolution is None:
                # A data source of the plan is context; it is not resolved
                assert resource.mode == "data"
            elif resolution.truncated and resolution.unresolved is not None:
                assert resolution.unresolved.reason is UnknownReason.BUDGET

    @pytest.mark.parametrize("keys", ["same", "own", "mixed", "none"])
    @pytest.mark.parametrize(
        ("planned_blocks", "config_blocks", "members"),
        [(60, 60, 5), (5, 300, 200), (1, 1500, 3), (300, 1, 3)],
    )
    def test_many_blocks_of_each_kind(
        self, keys: str, planned_blocks: int, config_blocks: int, members: int
    ) -> None:
        # Every configuration block reads an instance of its own, so that what is
        # recorded for one planned block grows with the blocks that may describe it
        groups = 200
        rules = [_planned_block(index, keys, 1, members) for index in range(planned_blocks)]
        document = plan(
            [
                *(planned("aws_security_group", "a", key=index) for index in range(groups)),
                planned("aws_network_acl", "acl", rule=rules),
            ],
            [
                block("aws_security_group", "a", count_expression=const(groups)),
                block(
                    "aws_network_acl",
                    "acl",
                    expressions={
                        "rule": [
                            _config_block(
                                index, keys, 1, f"aws_security_group.a[{index % groups}].id"
                            )
                            for index in range(config_blocks)
                        ]
                    },
                ),
            ],
            changes=[change("aws_network_acl.acl", {"rule": [_marks(1)] * planned_blocks})],
        )
        assert_work_is_charged(
            lambda steps: TerraformPlanParser(budget_limit=steps, resolve=True),
            document,
            step_limit(document),
        )

    @pytest.mark.parametrize(("instances", "outputs", "readers"), [(40, 30, 40), (200, 5, 60)])
    def test_a_module_with_many_instances_and_outputs_read_as_a_whole(
        self, instances: int, outputs: int, readers: int
    ) -> None:
        # Every reader reads the module call as a whole: every output of every instance
        module: Json = {
            "outputs": {f"o{index}": {"expression": const("x")} for index in range(outputs)},
            "resources": [block("aws_sqs_queue", "q")],
        }
        children = [
            {
                "address": f"module.m[{index}]",
                "resources": [planned("aws_sqs_queue", "q", module=f"module.m[{index}]")],
            }
            for index in range(instances)
        ]
        document = plan(
            [planned("aws_iam_role", "r", key=index) for index in range(readers)],
            [
                block(
                    "aws_iam_role",
                    "r",
                    count_expression=const(readers),
                    expressions={"name": refs("module.m")},
                )
            ],
            child_modules=children,
            module_calls={"m": {"count_expression": const(instances), "module": module}},
        )
        assert_work_is_charged(
            lambda steps: TerraformPlanParser(budget_limit=steps, resolve=True),
            document,
            step_limit(document),
        )

    @pytest.mark.parametrize("width", [2_000, 20_000])
    def test_a_long_list_of_nulls(self, width: int) -> None:
        document = plan(
            [planned("aws_x", "y", members=[None] * width, tags={"a": None})],
            [block("aws_x", "y", expressions={"members": refs("var.members")})],
            changes=[change("aws_x.y", {"members": [False] * width})],
        )
        assert_work_is_charged(
            lambda steps: TerraformPlanParser(budget_limit=steps, resolve=True),
            document,
            step_limit(document),
        )


# -- Raw HCL as python-hcl2 returns it -------------------------------------------------------------


@st.composite
def hcl_bodies(draw: st.DrawFn) -> Json:
    value: Any = draw(st.sampled_from(["${var.x}", 1, True, None, "text"]))
    for _ in range(draw(st.integers(1, 4))):
        depth = draw(st.integers(1, 30))
        width = draw(st.integers(0, 40))
        kind = draw(st.sampled_from(["list", "map", "dynamic"]))
        for level in range(depth):
            if kind == "list":
                value = [value] * (width + 1)
            elif kind == "map":
                value = {"key": value, **{f"k{n}": level for n in range(width)}}
            else:
                value = {"rule": [value], "dynamic": [{"rule": {"for_each": "${var.r}"}}]}
    return {
        "resource": [{"aws_x": {f"y{n}": {"v": value} for n in range(draw(st.integers(1, 4)))}}]
    }


class TestRawTerraform:
    @FUZZ
    @given(document=hcl_bodies(), fraction=st.sampled_from([1.0, 0.5, 0.01]))
    def test_nested_and_repeated_bodies_cost_what_the_budget_charges(
        self, document: Json, fraction: float
    ) -> None:
        # The bodies share their parts, which 1.0.0's adapter copies without a budget of
        # its own (a file cannot hold such a body); they are resolved directly
        limit = int(step_limit(document) * fraction)
        assert_hcl_resolution_is_charged(document, limit)


def assert_hcl_resolution_is_charged(document: Json, limit: int) -> None:
    """Resolve every body of ``document`` under one budget of ``limit`` steps, as
    ``_resolve_unit`` does; no more work than the steps pay for."""
    bodies = list(document["resource"][0]["aws_x"].items())
    scope = terraform_hcl._Scope(terraform_hcl._Session(no_variables=True))
    budget = budget_for([body for _, body in bodies], limit)
    values = count_distinct_values(document)
    with counted(most_calls(limit, values)) as work:
        for name, body in bodies:
            block = HclBlock("resource", ("aws_x", name), body)
            terraform_hcl._resolve_block(scope, f"aws_x.{name}", block, budget, frozenset())
    assert budget.spent <= limit
    assert work.calls <= most_calls(budget.spent, values), (work.calls, budget.spent, values)
