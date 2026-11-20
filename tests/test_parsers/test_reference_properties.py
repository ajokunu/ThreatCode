"""Property and metamorphic tests for reference resolution, in both dialects.

Metamorphic: renaming a resource, reordering resources and adding an unrelated resource
leave the resolved values of every other resource as they were, apart from the renamed
address. Robustness: resolution never raises, whatever is nested in the input, and what
it builds stays within the resolution budget.

The examples are derived from the test names (``derandomize``), so a run is repeatable
and nothing is written to an example database. To search further, set
``THREATCODE_PROPERTY_EXAMPLES`` to a number of examples: the run then draws fresh
random examples, that many per metamorphic test and twice that per robustness test.
"""

from __future__ import annotations

import os
from typing import Any

import pytest
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

import threatcode.ir.values as values_module
from tests.test_parsers.terraform_plans import Json, address, block, change, plan, planned, refs
from threatcode.ir.graph import InfraGraph
from threatcode.ir.values import (
    AttributePath,
    Choice,
    ListValue,
    MapValue,
    NodeAttribute,
    Scalar,
    Segment,
    Unknown,
    Value,
    collect_references,
    count_distinct_values,
    elements,
    lookup,
    node_attributes,
    size_of,
    state_of,
)
from threatcode.parsers.base import ParsedOutput
from threatcode.parsers.cloudformation import CloudFormationParser
from threatcode.parsers.terraform_hcl import TerraformHCLParser
from threatcode.parsers.terraform_plan import TerraformPlanParser

EXTRA_EXAMPLES = os.environ.get("THREATCODE_PROPERTY_EXAMPLES")
PROPERTY = settings(
    max_examples=int(EXTRA_EXAMPLES) if EXTRA_EXAMPLES else 150,
    deadline=None,
    derandomize=EXTRA_EXAMPLES is None,
    database=None,
    suppress_health_check=[HealthCheck.too_slow, HealthCheck.function_scoped_fixture],
)

References = dict[AttributePath, tuple[NodeAttribute, ...]]
# What is compared per resource: its resolved value, references and dependencies
Outcome = tuple[Value | None, References, list[str]]


# -- Renaming a resolved value -------------------------------------------------------------


def rename_reference(reference: NodeAttribute, names: dict[str, str]) -> NodeAttribute:
    return NodeAttribute(
        names.get(reference.address, reference.address),
        reference.attribute,
        reference.access,
        reference.certainty,
    )


def rename_segment(segment: Segment, names: dict[str, str]) -> Segment:
    if isinstance(segment, NodeAttribute):
        return rename_reference(segment, names)
    if isinstance(segment, Unknown):
        reads = tuple(rename_reference(read, names) for read in segment.reads)
        return Unknown(segment.reason, segment.detail, reads)
    return segment


def rename_value(value: Value | None, names: dict[str, str]) -> Value | None:
    """The same value with node addresses replaced as ``names`` says."""
    if value is None:
        return None
    if isinstance(value, Scalar):
        return Scalar(tuple(rename_segment(segment, names) for segment in value.segments))
    if isinstance(value, ListValue):
        return ListValue(tuple(_renamed(item, names) for item in value.items))
    if isinstance(value, MapValue):
        return MapValue(tuple((key, _renamed(child, names)) for key, child in value.entries))
    return Choice(tuple(rename_value(option, names) for option in value.options))


def _renamed(value: Value, names: dict[str, str]) -> Value:
    renamed = rename_value(value, names)
    assert renamed is not None
    return renamed


def rename_outcome(outcome: Outcome, names: dict[str, str]) -> Outcome:
    resolved, references, dependencies = outcome
    return (
        rename_value(resolved, names),
        {
            path: tuple(rename_reference(reference, names) for reference in found)
            for path, found in references.items()
        },
        [names.get(dependency, dependency) for dependency in dependencies],
    )


def outcomes(parsed: ParsedOutput) -> dict[str, Outcome]:
    return {r.address: (r.resolved, r.references, r.dependencies) for r in parsed.resources}


# -- CloudFormation: generated templates ---------------------------------------------------

MAX_RESOURCES = 5
TEXT = st.text(alphabet="abc:/-*", max_size=6)
TARGET = st.integers(min_value=0, max_value=MAX_RESOURCES - 1)
ATTRIBUTE = st.sampled_from(["Arn", "Name", "Endpoint.Address"])

# A value is described without names, so that one description can be rendered under
# several names: ("ref", 2) refers to "the third resource", whatever it is called.
LEAF = st.one_of(
    st.tuples(st.just("text"), TEXT),
    st.tuples(st.just("ref"), TARGET),
    st.tuples(st.just("att"), TARGET, ATTRIBUTE),
    st.just(("parameter",)),
    st.just(("pseudo",)),
    st.just(("import",)),
)
SPEC = st.recursive(
    LEAF,
    lambda children: st.one_of(
        st.tuples(st.just("sub"), st.lists(LEAF, max_size=4)),
        st.tuples(st.just("join"), TEXT, st.lists(children, max_size=3)),
        st.tuples(st.just("if"), children, children),
        st.tuples(st.just("list"), st.lists(children, max_size=3)),
        st.tuples(st.just("map"), st.dictionaries(st.sampled_from("xyz"), children, max_size=3)),
        st.tuples(st.just("select"), children),
    ),
    max_leaves=12,
)
TEMPLATE_SPEC = st.lists(SPEC, min_size=2, max_size=MAX_RESOURCES)


def render(spec: Any, names: list[str]) -> Any:
    """Write a described value as CloudFormation, with ``names`` for the resources."""
    kind = spec[0]
    if kind == "text":
        return spec[1]
    if kind == "ref":
        return {"Ref": names[spec[1] % len(names)]}
    if kind == "att":
        return {"Fn::GetAtt": [names[spec[1] % len(names)], spec[2]]}
    if kind == "parameter":
        return {"Ref": "Stage"}
    if kind == "pseudo":
        return {"Ref": "AWS::Region"}
    if kind == "import":
        return {"Fn::ImportValue": "shared"}
    if kind == "sub":
        parts: list[str] = []
        for part in spec[1]:
            if part[0] == "text":
                parts.append(part[1])
            elif part[0] == "ref":
                parts.append("${" + names[part[1] % len(names)] + "}")
            elif part[0] == "att":
                parts.append("${" + names[part[1] % len(names)] + "." + part[2] + "}")
            elif part[0] == "parameter":
                parts.append("${Stage}")
            elif part[0] == "pseudo":
                parts.append("${AWS::Region}")
            else:
                parts.append("${!literal}")
        return {"Fn::Sub": "".join(parts)}
    if kind == "join":
        return {"Fn::Join": [spec[1], [render(member, names) for member in spec[2]]]}
    if kind == "if":
        return {"Fn::If": ["IsProd", render(spec[1], names), render(spec[2], names)]}
    if kind == "list":
        return [render(member, names) for member in spec[1]]
    if kind == "map":
        return {key: render(member, names) for key, member in spec[1].items()}
    return {"Fn::Select": [0, [render(spec[1], names)]]}


def template(specs: list[Any], names: list[str], order: list[int] | None = None) -> Json:
    indexes = order if order is not None else list(range(len(specs)))
    return {
        "Parameters": {"Stage": {"Type": "String"}},
        "Conditions": {"IsProd": {"Fn::Equals": [{"Ref": "Stage"}, "prod"]}},
        "Resources": {
            names[index]: {
                "Type": "AWS::Example::Thing",
                "Properties": {"Value": render(specs[index], names)},
            }
            for index in indexes
        },
    }


def cloudformation(document: Json) -> dict[str, Outcome]:
    return outcomes(CloudFormationParser().parse(document))


class TestCloudFormationMetamorphic:
    @PROPERTY
    @given(specs=TEMPLATE_SPEC, data=st.data())
    def test_renaming_a_resource_changes_only_its_address(
        self, specs: list[Any], data: Any
    ) -> None:
        names = [f"Resource{index}" for index in range(len(specs))]
        renamed_index = data.draw(st.integers(0, len(specs) - 1))
        renamed = list(names)
        renamed[renamed_index] = "RenamedThing"
        mapping = {names[renamed_index]: "RenamedThing"}

        before = cloudformation(template(specs, names))
        after = cloudformation(template(specs, renamed))

        assert set(after) == {mapping.get(name, name) for name in before}
        for name, outcome in before.items():
            assert after[mapping.get(name, name)] == rename_outcome(outcome, mapping), name

    @PROPERTY
    @given(specs=TEMPLATE_SPEC, data=st.data())
    def test_reordering_resources_changes_nothing(self, specs: list[Any], data: Any) -> None:
        names = [f"Resource{index}" for index in range(len(specs))]
        order = data.draw(st.permutations(range(len(specs))))
        assert cloudformation(template(specs, names, list(order))) == cloudformation(
            template(specs, names)
        )

    @PROPERTY
    @given(specs=TEMPLATE_SPEC, extra=SPEC)
    def test_adding_an_unrelated_resource_changes_nothing(
        self, specs: list[Any], extra: Any
    ) -> None:
        names = [f"Resource{index}" for index in range(len(specs))]
        before = cloudformation(template(specs, names))
        document = template(specs, names)
        # The new resource may refer to the others; none of them refers to it
        document["Resources"]["Unrelated"] = {
            "Type": "AWS::Example::Thing",
            "Properties": {"Value": render(extra, names)},
        }
        after = cloudformation(document)
        assert {name: after[name] for name in before} == before


# -- Terraform: generated plans --------------------------------------------------------------

# How a resource is instanced: once, by count, or by for_each over these keys
INSTANCING = st.one_of(
    st.none(),
    st.integers(min_value=1, max_value=3),
    st.lists(st.sampled_from(["a", "b", "c"]), min_size=1, max_size=3, unique=True),
)
# One reference of an expression, described without names
TERRAFORM_REFERENCE = st.one_of(
    st.tuples(st.just("attribute"), TARGET, st.sampled_from(["arn", "id", "name"])),
    st.tuples(st.just("whole"), TARGET),
    st.tuples(st.just("indexed"), TARGET, st.sampled_from([0, 1, "a", "b"])),
    st.tuples(st.just("paired"), TARGET),
    st.just(("variable",)),
    st.just(("local",)),
)
EXPRESSION = st.lists(TERRAFORM_REFERENCE, min_size=1, max_size=3)
RESOURCE_SPEC = st.fixed_dictionaries(
    {
        "instancing": INSTANCING,
        "top": st.lists(EXPRESSION, max_size=2),
        "nested": st.lists(EXPRESSION, max_size=2),
        "depends_on": st.lists(TARGET, max_size=1),
    }
)
PLAN_SPEC = st.lists(RESOURCE_SPEC, min_size=2, max_size=MAX_RESOURCES)


def keys_of(instancing: Any) -> list[str | int | None]:
    if instancing is None:
        return [None]
    if isinstance(instancing, int):
        return list(range(instancing))
    return list(instancing)


def reference_names(reference: Any, names: list[tuple[str, str]], paired_with: str) -> list[str]:
    """The names Terraform writes for one described reference.

    ``names`` are the resources a reference may reach: a target is taken modulo their
    number.
    """
    kind = reference[0]
    if kind == "variable":
        return ["var.setting"]
    if kind == "local":
        return ["local.setting"]
    resource_type, resource_name = names[reference[1] % len(names)]
    base = f"{resource_type}.{resource_name}"
    if kind == "attribute":
        return [f"{base}.{reference[2]}", base]
    if kind == "whole":
        return [base]
    if kind == "indexed":
        key = reference[2]
        indexed = f"{base}[{key}]" if isinstance(key, int) else f'{base}["{key}"]'
        return [f"{indexed}.arn", indexed, base]
    return [base, paired_with]


def terraform_plan(
    specs: list[Any],
    names: list[tuple[str, str]],
    order: list[int] | None = None,
    reachable: int | None = None,
) -> Json:
    """A plan of the described resources; references reach the first ``reachable`` ones."""
    indexes = order if order is not None else list(range(len(specs)))
    targets = names[: reachable if reachable is not None else len(names)]
    resources: list[Json] = []
    blocks: list[Json] = []
    changes: list[Json] = []
    for index in indexes:
        spec = specs[index]
        resource_type, resource_name = names[index]
        instancing = spec["instancing"]
        paired_with = "count.index" if isinstance(instancing, int) else "each.key"
        expressions: Json = {}
        for position, expression in enumerate(spec["top"]):
            expressions[f"top{position}"] = refs(
                *(name for ref in expression for name in reference_names(ref, targets, paired_with))
            )
        if spec["nested"]:
            expressions["nested"] = [
                {
                    "label": {"constant_value": f"block{position}"},
                    "target": refs(
                        *(
                            name
                            for ref in expression
                            for name in reference_names(ref, targets, paired_with)
                        )
                    ),
                }
                for position, expression in enumerate(spec["nested"])
            ]
        parts: Json = {"expressions": expressions}
        if isinstance(instancing, int):
            parts["count_expression"] = {"constant_value": instancing}
        elif instancing is not None:
            parts["for_each_expression"] = refs("var.keys")
        if spec["depends_on"]:
            parts["depends_on"] = [
                ".".join(targets[target % len(targets)]) for target in spec["depends_on"]
            ]
        blocks.append(block(resource_type, resource_name, **parts))

        # Planned values list the nested blocks in reverse, as a set may
        nested_values = [
            {"label": f"block{position}"} for position in reversed(range(len(spec["nested"])))
        ]
        unknown: Json = {f"top{position}": True for position in range(len(spec["top"]))}
        unknown["arn"] = True
        if nested_values:
            unknown["nested"] = [{"target": True} for _ in nested_values]
        for key in keys_of(instancing):
            resources.append(
                planned(resource_type, resource_name, key, label="x", nested=nested_values)
            )
            changes.append(change(address(resource_type, resource_name, key), unknown))
    return plan(resources, blocks, changes=changes)


def terraform(document: Json) -> dict[str, Outcome]:
    return outcomes(TerraformPlanParser().parse(document))


def plan_names(count: int) -> list[tuple[str, str]]:
    return [(f"aws_kind{index}", f"thing{index}") for index in range(count)]


class TestTerraformMetamorphic:
    @PROPERTY
    @given(specs=PLAN_SPEC, data=st.data())
    def test_renaming_a_resource_changes_only_its_address(
        self, specs: list[Any], data: Any
    ) -> None:
        names = plan_names(len(specs))
        renamed_index = data.draw(st.integers(0, len(specs) - 1))
        renamed = list(names)
        renamed[renamed_index] = (names[renamed_index][0], "renamed")
        mapping = {
            address(*names[renamed_index], key): address(*renamed[renamed_index], key)
            for key in keys_of(specs[renamed_index]["instancing"])
        }

        before = terraform(terraform_plan(specs, names))
        after = terraform(terraform_plan(specs, renamed))

        assert set(after) == {mapping.get(name, name) for name in before}
        for name, outcome in before.items():
            assert after[mapping.get(name, name)] == rename_outcome(outcome, mapping), name

    @PROPERTY
    @given(specs=PLAN_SPEC, data=st.data())
    def test_reordering_resources_changes_nothing(self, specs: list[Any], data: Any) -> None:
        names = plan_names(len(specs))
        order = data.draw(st.permutations(range(len(specs))))
        assert terraform(terraform_plan(specs, names, list(order))) == terraform(
            terraform_plan(specs, names)
        )

    @PROPERTY
    @given(specs=PLAN_SPEC, extra=RESOURCE_SPEC)
    def test_adding_an_unrelated_resource_changes_nothing(
        self, specs: list[Any], extra: Any
    ) -> None:
        names = plan_names(len(specs))
        before = terraform(terraform_plan(specs, names))
        # The new resource may refer to the others; none of them refers to it
        with_extra = terraform_plan(
            [*specs, extra], [*names, ("aws_unrelated", "extra")], reachable=len(names)
        )
        after = terraform(with_extra)
        assert {name: after[name] for name in before} == before

    @PROPERTY
    @given(specs=PLAN_SPEC)
    def test_every_reference_names_an_instance_of_the_plan(self, specs: list[Any]) -> None:
        result = terraform(terraform_plan(specs, plan_names(len(specs))))
        for resolved, references, dependencies in result.values():
            for found in references.values():
                assert {reference.address for reference in found} <= set(result)
            assert set(dependencies) <= set(result)
            assert {reference.address for reference in node_attributes(resolved)} <= set(result)


# -- Robustness: arbitrary nested input ------------------------------------------------------

JUNK_TEXT = st.one_of(
    st.sampled_from(
        [
            "A",
            "B",
            "A.Arn",
            "${A}",
            "${A.Arn}/*",
            "${!x}${",
            "${Missing}",
            "AWS::NoValue",
            "AWS::Region",
            "aws_a.x",
            "aws_a.x.arn",
            'aws_a.y["k"]',
            'aws_a.y["k"].arn',
            "aws_a.y",
            "module.m.out",
            "module.m",
            'module.m["k"].out',
            "var.v",
            "local.l",
            "each.key",
            "each.value.z",
            "count.index",
            "data.aws_iam_policy_document.d.json",
            "data.aws_iam_policy_document.d",
            "a[",
            '["',
            "..",
            "module",
            "data",
            "",
        ]
    ),
    st.text(max_size=8),
)
JUNK_KEY = st.one_of(
    st.sampled_from(
        [
            "Ref",
            "Fn::GetAtt",
            "Fn::Sub",
            "Fn::Join",
            "Fn::If",
            "Fn::ImportValue",
            "Fn::FindInMap",
            "Fn::Select",
            "Condition",
            "references",
            "constant_value",
            "expressions",
            "resources",
            "module_calls",
            "module",
            "outputs",
            "expression",
            "for_each_expression",
            "count_expression",
            "depends_on",
            "statement",
            "address",
            "type",
            "name",
            "mode",
            "change",
            "after_unknown",
            "A",
            "x",
        ]
    ),
    st.text(max_size=4),
)
JUNK = st.recursive(
    st.one_of(st.none(), st.booleans(), st.integers(), st.floats(allow_nan=False), JUNK_TEXT),
    lambda children: st.one_of(
        st.lists(children, max_size=4), st.dictionaries(JUNK_KEY, children, max_size=4)
    ),
    max_leaves=30,
)
JUNK_MAPPING = st.dictionaries(JUNK_KEY, JUNK, max_size=5)


def exercise(parsed: ParsedOutput) -> int:
    """Read every resolved tree the ways a consumer does; return how much was built."""
    graph = InfraGraph.from_parsed(parsed)
    size = 0
    for resource in parsed.resources:
        size += size_of(resource.resolved)
        assert resource.resolved is not None
        state_of(resource.resolved)
        elements(resource.resolved)
        assert collect_references(resource.resolved).keys() >= set()
        for path in resource.references:
            lookup(resource.resolved, path)
            resource.attribute_state(path)
        for key in list(resource.resolved.keys())[:3]:
            resource.attribute((key, 0, "x"))
            resource.attribute(f"{key}.x.0")
        node = graph.get_node(resource.address)
        if node is not None:
            node.attribute_state("x")
    return size


def junk_template(first: Any, second: Any, parameters: Any) -> Json:
    return {
        "Parameters": parameters,
        "Resources": {
            "A": {"Type": "AWS::S3::Bucket", "Properties": first},
            "B": {"Type": "AWS::IAM::Role", "Properties": second, "DependsOn": "A"},
        },
    }


def junk_plan(values: Any, configuration: Any, changes: Any) -> Json:
    return {
        "planned_values": {
            "root_module": {
                "resources": [
                    {"address": "aws_a.x", "type": "aws_a", "name": "x", "values": values},
                    {"address": 'aws_a.y["k"]', "type": "aws_a", "name": "y", "index": "k"},
                    {
                        "address": "data.aws_iam_policy_document.d",
                        "mode": "data",
                        "type": "aws_iam_policy_document",
                        "name": "d",
                        "values": values,
                    },
                ],
                "child_modules": [
                    {
                        "address": "module.m",
                        "resources": [
                            {"address": "module.m.aws_a.z", "type": "aws_a", "name": "z"}
                        ],
                    }
                ],
            }
        },
        "configuration": configuration,
        "resource_changes": changes,
    }


def shaped_configuration(first: Any, second: Any, third: Any, call: Any, outputs: Any) -> Json:
    """A configuration with the right skeleton and anything at all inside it."""
    return {
        "root_module": {
            "resources": [
                {"type": "aws_a", "name": "x", "expressions": first, "depends_on": third},
                {
                    "type": "aws_a",
                    "name": "y",
                    "expressions": second,
                    "for_each_expression": third,
                },
                {
                    "address": "data.aws_iam_policy_document.d",
                    "mode": "data",
                    "type": "aws_iam_policy_document",
                    "name": "d",
                    "expressions": first,
                },
            ],
            "module_calls": {
                "m": {
                    "expressions": call,
                    "depends_on": third,
                    "module": {
                        "resources": [{"type": "aws_a", "name": "z", "expressions": second}],
                        "outputs": outputs,
                    },
                }
            },
        }
    }


ROBUST = settings(PROPERTY, max_examples=2 * PROPERTY.max_examples)


class TestNeverRaises:
    @ROBUST
    @given(first=JUNK_MAPPING, second=JUNK_MAPPING, parameters=JUNK)
    def test_cloudformation_properties_with_anything_inside(
        self, first: Any, second: Any, parameters: Any
    ) -> None:
        exercise(CloudFormationParser().parse(junk_template(first, second, parameters)))

    @ROBUST
    @given(values=JUNK_MAPPING, configuration=JUNK, changes=JUNK)
    def test_terraform_plan_parts_of_any_shape(
        self, values: Any, configuration: Any, changes: Any
    ) -> None:
        exercise(TerraformPlanParser().parse(junk_plan(values, configuration, changes)))

    @ROBUST
    @given(
        values=JUNK_MAPPING,
        first=JUNK,
        second=JUNK,
        third=JUNK,
        call=JUNK,
        outputs=JUNK,
        unknown=JUNK,
    )
    def test_terraform_configuration_with_anything_inside(
        self,
        values: Any,
        first: Any,
        second: Any,
        third: Any,
        call: Any,
        outputs: Any,
        unknown: Any,
    ) -> None:
        configuration = shaped_configuration(first, second, third, call, outputs)
        changes = [
            {"address": "aws_a.x", "change": {"after_unknown": unknown}},
            {"address": "data.aws_iam_policy_document.d", "change": {"after_unknown": unknown}},
            {"address": "module.m.aws_a.z", "change": {"after_unknown": first}},
        ]
        exercise(TerraformPlanParser().parse(junk_plan(values, configuration, changes)))

    @ROBUST
    @given(properties=JUNK_MAPPING)
    def test_hcl_properties_of_any_shape(self, properties: Any) -> None:
        parsed = TerraformHCLParser().parse({"resource": [{"aws_a": {"x": properties}}]})
        exercise(parsed)


class TestStaysWithinTheBudget:
    BASE = 60
    PER_VALUE = 2

    @pytest.fixture(autouse=True)
    def small_budget(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(values_module, "BASE_BUDGET", self.BASE)
        monkeypatch.setattr(values_module, "BUDGET_PER_INPUT_VALUE", self.PER_VALUE)

    def limit(self, document: Any) -> int:
        # A value that is spent on can be a scalar with one segment: two parts per unit,
        # and one more for the marker a cut-off container ends with
        return 3 * (self.BASE + self.PER_VALUE * count_distinct_values(document)) + 3

    @ROBUST
    @given(first=JUNK_MAPPING, second=JUNK_MAPPING, parameters=JUNK)
    def test_cloudformation(self, first: Any, second: Any, parameters: Any) -> None:
        document = junk_template(first, second, parameters)
        assert exercise(CloudFormationParser().parse(document)) <= self.limit(document)

    @ROBUST
    @given(
        values=JUNK_MAPPING,
        first=JUNK,
        second=JUNK,
        third=JUNK,
        call=JUNK,
        outputs=JUNK,
        unknown=JUNK,
    )
    def test_terraform(
        self,
        values: Any,
        first: Any,
        second: Any,
        third: Any,
        call: Any,
        outputs: Any,
        unknown: Any,
    ) -> None:
        configuration = shaped_configuration(first, second, third, call, outputs)
        changes = [{"address": "aws_a.x", "change": {"after_unknown": unknown}}]
        document = junk_plan(values, configuration, changes)
        assert exercise(TerraformPlanParser().parse(document)) <= self.limit(document)

    def test_a_value_shared_many_times_over_is_cut_off(self) -> None:
        # 2 ** 40 leaves for a walker, 41 lists in memory: what a YAML alias bomb becomes
        # when a caller hands loaded data to the parser without copying it first
        bomb: Any = ["leaf"]
        for _ in range(40):
            bomb = [bomb, bomb]
        document = junk_template({"Value": bomb}, {}, {})
        parsed = CloudFormationParser().parse(document)
        assert parsed.metadata["resolution_truncated"] is True
        assert exercise(parsed) <= self.limit(document)

    def test_a_value_that_contains_itself_is_cut_off(self) -> None:
        loop: dict[str, Any] = {"Fn::Join": ["", []]}
        loop["Fn::Join"][1].extend([loop, loop])
        properties: dict[str, Any] = {"Value": loop}
        properties["Self"] = properties
        document = junk_template(properties, {}, {})
        parsed = CloudFormationParser().parse(document)
        assert parsed.metadata["resolution_truncated"] is True
        assert exercise(parsed) <= self.limit(document)

    def test_terraform_values_that_contain_themselves_are_cut_off(self) -> None:
        values: dict[str, Any] = {"name": "x"}
        values["self"] = [values, values]
        unknown: dict[str, Any] = {}
        unknown["self"] = [unknown, unknown]
        expressions: dict[str, Any] = {}
        expressions["nested"] = [expressions, expressions]
        document = junk_plan(
            values,
            {
                "root_module": {
                    "resources": [{"type": "aws_a", "name": "x", "expressions": expressions}]
                }
            },
            [{"address": "aws_a.x", "change": {"after_unknown": unknown}}],
        )
        parsed = TerraformPlanParser().parse(document)
        assert parsed.metadata["resolution_truncated"] is True
        assert exercise(parsed) <= self.limit(document)
