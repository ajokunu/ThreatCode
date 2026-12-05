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

import threatcode.ir._build as build_module
import threatcode.ir.resolved as resolved_module
from tests.test_parsers.terraform_plans import Json, address, block, change, plan, planned, refs
from tests.values_support import (
    graph_truncated,
    stated_resources,
    truncated_nodes,
    unknown,
)
from threatcode.exceptions import ParseError
from threatcode.ir._build import (
    collect_references,
    count_distinct_values,
    size_of,
)
from threatcode.ir.attributes import Resolution
from threatcode.ir.graph import InfraGraph
from threatcode.ir.resolved import (
    AnyInstance,
    AttributePath,
    Choice,
    ListValue,
    MapValue,
    NodeAttribute,
    Read,
    Scalar,
    Segment,
    Unknown,
    Value,
    elements,
    lookup,
    reads_of,
    state_of,
)
from threatcode.parsers.base import ParsedOutput, ParsedResource
from threatcode.parsers.cloudformation import CloudFormationParser
from threatcode.parsers.cloudformation_refs import resolve_template
from threatcode.parsers.terraform_hcl import TerraformHCLParser
from threatcode.parsers.terraform_plan import TerraformPlanParser, _attach_resolution

EXTRA_EXAMPLES = os.environ.get("THREATCODE_PROPERTY_EXAMPLES")
PROPERTY = settings(
    max_examples=int(EXTRA_EXAMPLES) if EXTRA_EXAMPLES else 150,
    deadline=None,
    derandomize=EXTRA_EXAMPLES is None,
    database=None,
    suppress_health_check=[HealthCheck.too_slow, HealthCheck.function_scoped_fixture],
)

References = dict[AttributePath, tuple[Read, ...]]
# What is compared per resource: its resolved value, references and dependencies
Outcome = tuple[Value | None, References, list[str]]


# -- Renaming a resolved value -------------------------------------------------------------


def rename_node(reference: NodeAttribute, names: dict[str, str]) -> NodeAttribute:
    return NodeAttribute(
        names.get(reference.address, reference.address),
        reference.attribute,
        reference.access,
        reference.certainty,
    )


def rename_reference(read: Read, names: dict[str, str]) -> Read:
    if isinstance(read, NodeAttribute):
        return rename_node(read, names)
    if isinstance(read, AnyInstance):
        return AnyInstance(
            names.get(read.block, read.block),
            tuple(names.get(address, address) for address in read.addresses),
            read.attribute,
            read.access,
        )
    return read


def rename_segment(segment: Segment, names: dict[str, str]) -> Segment:
    if isinstance(segment, NodeAttribute):
        return rename_node(segment, names)
    if isinstance(segment, Unknown):
        reads = tuple(rename_reference(read, names) for read in segment.reads)
        return unknown(segment.reason, segment.detail, reads)
    return segment


def rename_value(value: Value | None, names: dict[str, str]) -> Value | None:
    """The same value with node addresses replaced as ``names`` says."""
    if value is None:
        return None
    if isinstance(value, Scalar):
        return Scalar(tuple(rename_segment(segment, names) for segment in value.segments))
    if isinstance(value, ListValue):
        return ListValue(
            tuple(_renamed(item, names) for item in value.items), _renamed_rest(value.rest, names)
        )
    if isinstance(value, MapValue):
        return MapValue(
            tuple((key, _renamed(child, names)) for key, child in value.entries),
            _renamed_rest(value.rest, names),
        )
    return Choice(tuple(rename_value(option, names) for option in value.options), value.condition)


def _renamed_rest(rest: Scalar | None, names: dict[str, str]) -> Scalar | None:
    renamed = rename_value(rest, names)
    assert renamed is None or isinstance(renamed, Scalar)
    return renamed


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


def resolved_resources(parsed: ParsedOutput) -> list[ParsedResource]:
    """The resources that carry a resolution: every one but a data source of a plan."""
    return [r for r in parsed.resources if r.resolution is not None]


def outcomes(parsed: ParsedOutput) -> dict[str, Outcome]:
    return {
        r.address: (r.resolution.resolved, r.resolution.reads, r.resolution.dependencies)
        for r in resolved_resources(parsed)
    }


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
    return outcomes(CloudFormationParser(resolve=True).parse(document))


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
    return outcomes(TerraformPlanParser(resolve=True).parse(document))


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
        # Unknown reach names the block, which is the address without an instance key
        mapping[address(*names[renamed_index])] = address(*renamed[renamed_index])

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
            for found in (*references.values(), reads_of(resolved)):
                for read in found:
                    if isinstance(read, NodeAttribute):
                        assert read.address in result
                    elif isinstance(read, AnyInstance):
                        assert set(read.addresses) <= set(result)
            assert set(dependencies) <= set(result)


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
    for resource in resolved_resources(parsed):
        size += size_of(resource.resolution.resolved)
        state_of(resource.resolution.resolved)
        elements(resource.resolution.resolved)
        assert collect_references(resource.resolution.resolved).keys() >= set()
        for path in resource.resolution.reads:
            lookup(resource.resolution.resolved, path)
            resource.resolution.attribute_state(path)
        for key in list(resource.resolution.resolved.keys())[:3]:
            resource.resolution.attribute((key, 0, "x"))
            resource.resolution.attribute(f"{key}.x.0")
        node = graph.get_node(resource.address)
        if node is not None and node.resolution is not None:
            node.resolution.attribute_state("x")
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
# Properties, planned values or a resource body: a mapping as a rule, and anything else
# often enough to matter
ANY_SHAPE = st.one_of(JUNK_MAPPING, JUNK)


def plan_unless_refused(document: Any) -> ParsedOutput | None:
    """The plan parsed with its resolution; None when 1.0.0's parser refuses it itself.

    1.0.0's parser raises on some junk (``depends_on: 1``); a scan reports that as the
    input error ``parse.failed``. On every plan it accepts, the resolution never raises.
    """
    try:
        TerraformPlanParser(resolve=False).parse(document)
    except Exception:  # noqa: BLE001 - whatever 1.0.0 refuses is its own input error
        return None
    return TerraformPlanParser(resolve=True).parse(document)


def resolution_of(parsed: ParsedOutput, address_: str) -> Resolution | None:
    """The resolution of a resource, or of the stand-in of one that 1.0.0 skipped."""
    for resource in parsed.resources:
        if resource.address == address_:
            return resource.resolution
    unit = parsed.resolution
    for stand_in in unit.stand_ins if unit is not None else ():
        if stand_in.address == address_:
            return stand_in.resolution
    return None


def assert_unreadable_is_unknown(parsed: ParsedOutput, address_: str, stated: Any) -> None:
    """Properties that are not a mapping make their resource unknown, never empty.

    ``stated`` is what the input holds as the properties of the resource at ``address_``.
    The raw properties a rule matches on are a mapping whatever the input held.
    1.0.0 skips such a CloudFormation resource, and the unit keeps a stand-in for it;
    python-hcl2's adapter drops an HCL body that is not a mapping.
    """
    for resource in parsed.resources:
        assert isinstance(resource.properties, dict)
    if stated is None or isinstance(stated, dict):
        return
    resolution = resolution_of(parsed, address_)
    if resolution is None:
        assert parsed.format_type == "terraform_hcl", stated
        return
    assert resolution.unresolved is not None, stated
    assert resolution.unresolved.reason is resolved_module.UnknownReason.MALFORMED_INPUT, stated
    assert resolution.attribute_state("x") is resolved_module.ValueState.UNKNOWN
    node = InfraGraph.from_parsed(parsed).get_node(address_)
    if node is not None:
        assert node.resolution is not None
        assert node.resolution.unresolved == resolution.unresolved
    assert any("cannot be read" in gap for gap in [gap.sentence for gap in parsed.resolution.gaps])


class TestNeverRaises:
    @ROBUST
    @given(first=ANY_SHAPE, second=ANY_SHAPE, parameters=JUNK)
    def test_cloudformation_properties_of_any_shape_with_anything_inside(
        self, first: Any, second: Any, parameters: Any
    ) -> None:
        parsed = CloudFormationParser(resolve=True).parse(junk_template(first, second, parameters))
        exercise(parsed)
        assert_unreadable_is_unknown(parsed, "A", first)
        assert_unreadable_is_unknown(parsed, "B", second)

    @ROBUST
    @given(values=ANY_SHAPE, configuration=JUNK, changes=JUNK)
    def test_terraform_plan_parts_of_any_shape(
        self, values: Any, configuration: Any, changes: Any
    ) -> None:
        parsed = plan_unless_refused(junk_plan(values, configuration, changes))
        if parsed is None:
            return
        exercise(parsed)
        assert_unreadable_is_unknown(parsed, "aws_a.x", values)

    @ROBUST
    @given(
        values=ANY_SHAPE,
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
        parsed = plan_unless_refused(junk_plan(values, configuration, changes))
        if parsed is None:
            return
        exercise(parsed)
        assert_unreadable_is_unknown(parsed, "aws_a.x", values)

    @ROBUST
    @given(properties=ANY_SHAPE)
    def test_hcl_properties_of_any_shape(self, properties: Any) -> None:
        parsed = TerraformHCLParser(resolve=True).parse(
            {"resource": [{"aws_a": {"x": properties}}]}
        )
        exercise(parsed)
        if not parsed.resources:
            # python-hcl2's adapter drops a body that is not a mapping (1.0.0's behaviour)
            assert not isinstance(properties, dict)
            return
        for resource in parsed.resources:
            assert isinstance(resource.properties, dict)
            assert resource.resolution is not None


class TestStaysWithinTheBudget:
    BASE = 60
    PER_VALUE = 2

    @pytest.fixture(autouse=True)
    def small_budget(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(build_module, "BASE_BUDGET", self.BASE)
        monkeypatch.setattr(build_module, "BUDGET_PER_INPUT_VALUE", self.PER_VALUE)

    def limit(self, document: Any) -> int:
        # A value that is spent on can be a scalar with one segment: two parts per unit,
        # and one more for the marker a cut-off container ends with
        return 3 * (self.BASE + self.PER_VALUE * count_distinct_values(document)) + 3

    @ROBUST
    @given(first=ANY_SHAPE, second=ANY_SHAPE, parameters=JUNK)
    def test_cloudformation(self, first: Any, second: Any, parameters: Any) -> None:
        document = junk_template(first, second, parameters)
        assert exercise(CloudFormationParser(resolve=True).parse(document)) <= self.limit(document)

    @ROBUST
    @given(
        values=ANY_SHAPE,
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
        parsed = plan_unless_refused(document)
        if parsed is not None:
            assert exercise(parsed) <= self.limit(document)

    def test_a_value_shared_many_times_over_is_cut_off(self) -> None:
        # 2 ** 40 leaves for a walker, 41 lists in memory: what a YAML alias bomb becomes
        # when a caller hands loaded data to the parser without copying it first
        bomb: Any = ["leaf"]
        for _ in range(40):
            bomb = [bomb, bomb]
        document = junk_template({"Value": bomb}, {}, {})
        # 1.0.0's parser refuses it before anything is resolved; the resolver on its own
        # is cut off within its budget
        with pytest.raises(ParseError, match="more than 3,000,000 values"):
            CloudFormationParser(resolve=True).parse(document)
        resolution = resolve_template(document)
        assert resolution.unit.truncated is True
        size = sum(size_of(r.resolved) for r in resolution.resources.values())
        assert size <= self.limit(document)

    def test_a_value_that_contains_itself_is_cut_off(self) -> None:
        loop: dict[str, Any] = {"Fn::Join": ["", []]}
        loop["Fn::Join"][1].extend([loop, loop])
        properties: dict[str, Any] = {"Value": loop}
        properties["Self"] = properties
        document = junk_template(properties, {}, {})
        parsed = CloudFormationParser(resolve=True).parse(document)
        assert parsed.resolution.truncated is True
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
        # 1.0.0's parser walks such expressions without end (a plan read from a file
        # shares nothing); the resolver on its own is cut off within its budget
        parser = TerraformPlanParser(resolve=True)
        skipped: list[str] = []
        planned = parser._collect_planned(document, skipped)
        resources = [
            ParsedResource(p.resource["type"], p.address, p.resource["name"], "aws")
            for p in planned
        ]
        unit = _attach_resolution(document, planned, resources, skipped, None)
        assert unit.truncated is True
        parsed = ParsedOutput(resources=resources, format_type="terraform_plan", resolution=unit)
        assert exercise(parsed) <= self.limit(document)


# -- What cannot be processed never reads as absent, and never as known ------------------------
#
# Two rules, in three dialects. A construct that the resolver does not or cannot process,
# put anywhere under a resource, never turns an attribute that was known or unknown into
# an absent one, and never turns an unknown one into a known one. And with a budget too
# small for the input, no attribute the input holds reads as absent.

ABSENT = resolved_module.ValueState.ABSENT
KNOWN = resolved_module.ValueState.KNOWN
UNKNOWN = resolved_module.ValueState.UNKNOWN
States = dict[AttributePath, resolved_module.ValueState]


def is_intrinsic(node: Any) -> bool:
    """Whether a mapping of a template is one intrinsic function call."""
    if not isinstance(node, dict) or len(node) != 1:
        return False
    (key,) = node
    return key == "Ref" or key.startswith("Fn::")


def attribute_paths(node: Any, path: AttributePath = ()) -> list[AttributePath]:
    """Every attribute path of raw properties: through mappings and lists, down to leaves.

    An intrinsic function call is a leaf: what is inside it is not an attribute.
    """
    paths = [path]
    if isinstance(node, dict) and not is_intrinsic(node):
        for key, child in node.items():
            paths.extend(attribute_paths(child, (*path, key)))
    elif isinstance(node, list):
        for index, child in enumerate(node):
            paths.extend(attribute_paths(child, (*path, index)))
    return paths


def sites(node: Any, path: tuple[Any, ...] = ()) -> list[tuple[Any, ...]]:
    """Every place of raw properties a construct can be put at, also inside intrinsics."""
    found = [path]
    if isinstance(node, dict):
        for key, child in node.items():
            found.extend(sites(child, (*path, key)))
    elif isinstance(node, list):
        for index, child in enumerate(node):
            found.extend(sites(child, (*path, index)))
    return found


def node_at(root: Any, path: tuple[Any, ...]) -> Any:
    for part in path:
        root = root[part]
    return root


def put_at(root: Any, path: tuple[Any, ...], value: Any) -> Any:
    """A copy of ``root`` with ``value`` at ``path``."""
    if not path:
        return value
    copy = dict(root) if isinstance(root, dict) else list(root)
    copy[path[0]] = put_at(root[path[0]], path[1:], value)
    return copy


def states_of(resource: Any, paths: list[AttributePath]) -> States:
    return {path: resource.resolution.attribute_state(path) for path in paths}


def assert_nothing_hidden(before: States, after: States, what: Any) -> None:
    for path, state in before.items():
        if state is not ABSENT:
            assert after[path] is not ABSENT, (path, state, what)
        if state is UNKNOWN:
            assert after[path] is not KNOWN, (path, what)


INCLUDE = {"Name": "AWS::Include", "Parameters": {"Location": "s3://bucket/snippet.yml"}}

# What replaces a value: each is given the value it replaces, which most of them keep
# as their argument
REPLACEMENTS: dict[str, Any] = {
    "include": lambda node: {"Fn::Transform": INCLUDE},
    "macro": lambda node: {"Fn::Transform": {"Name": "MyMacro", "Parameters": {"Input": node}}},
    "transform_text": lambda node: {"Fn::Transform": "MyMacro"},
    "for_each": lambda node: {"Fn::ForEach::Loop": ["Name", ["a", "b"], {"Key${Name}": node}]},
    "length": lambda node: {"Fn::Length": node},
    "to_json_string": lambda node: {"Fn::ToJsonString": node},
    "select": lambda node: {"Fn::Select": [0, [node]]},
    "split": lambda node: {"Fn::Split": [",", node]},
    "base64": lambda node: {"Fn::Base64": node},
    "cidr": lambda node: {"Fn::Cidr": [node, 4, 8]},
    "get_azs": lambda node: {"Fn::GetAZs": node},
    "find_in_map": lambda node: {"Fn::FindInMap": ["Map", node, "Key"]},
    "import_value": lambda node: {"Fn::ImportValue": node},
    "not_a_function": lambda node: {"Fn::Bogus": node},
    "join_without_a_list": lambda node: {"Fn::Join": node},
    "sub_of_the_wrong_shape": lambda node: {"Fn::Sub": [node]},
    "get_att_of_the_wrong_shape": lambda node: {"Fn::GetAtt": [node]},
    "ref_of_the_wrong_shape": lambda node: {"Ref": [node]},
    "if_of_the_wrong_shape": lambda node: {"Fn::If": [node]},
    "a_parameter_that_is_not_declared": lambda node: {"Ref": "NotDeclared"},
    "a_dynamic_reference": lambda node: "{{resolve:secretsmanager:prod/db:SecretString:pw}}",
    "a_dynamic_reference_in_text": lambda node: "user:{{resolve:ssm-secure:/db/pw}}@host",
    "a_dynamic_reference_around_the_value": lambda node: {
        "Fn::Join": ["", ["{{resolve:ssm:", node, "}}"]]
    },
}
# What is added as a key to a mapping that is not an intrinsic function call
ADDED_KEYS: dict[str, tuple[str, Any]] = {
    "include": ("Fn::Transform", INCLUDE),
    "macro": ("Fn::Transform", {"Name": "MyMacro"}),
    "for_each": ("Fn::ForEach::Loop", ["Name", ["a", "b"], {"Key${Name}": {"Ref": "Stage"}}]),
}
# What a template declares over all of its resources
TEMPLATE_TRANSFORMS: dict[str, Any] = {
    "macro": "MyMacro",
    "macros": ["MyMacro", "AWS::LanguageExtensions"],
    "include": INCLUDE,
    "language_extensions": "AWS::LanguageExtensions",
    "serverless": "AWS::Serverless-2016-10-31",
    "unreadable": [7],
}

PROPERTIES_SPEC = st.dictionaries(st.sampled_from(["Alpha", "Beta", "Gamma"]), SPEC, min_size=1)


def property_template(specs: list[Any], names: list[str]) -> Json:
    """A template whose resources have several properties each."""
    document = template([("text", "")] * len(specs), names)
    for name, spec in zip(names, specs):
        document["Resources"][name]["Properties"] = {
            key: render(value, names) for key, value in spec.items()
        }
    return document


# Properties as python-hcl2 gives them: plain values, with no expression in them
HCL_LEAF = st.one_of(
    st.sampled_from(["plain", "arn:aws:s3:::bucket/*", "$${escaped}", ""]),
    st.integers(min_value=0, max_value=9),
    st.booleans(),
)
HCL_VALUE = st.recursive(
    HCL_LEAF,
    lambda children: st.one_of(
        st.lists(children, max_size=3),
        st.dictionaries(st.sampled_from(["name", "ingress", "tags", "rule"]), children, max_size=3),
    ),
    max_leaves=10,
)
HCL_PROPERTIES = st.dictionaries(
    st.sampled_from(["name", "ingress", "tags", "policy"]), HCL_VALUE, min_size=1, max_size=4
)


class TestWhatCannotBeProcessedIsNeverAbsent:
    @PROPERTY
    @given(specs=st.lists(PROPERTIES_SPEC, min_size=2, max_size=3), data=st.data())
    def test_cloudformation_a_construct_put_anywhere_under_a_resource(
        self, specs: list[Any], data: Any
    ) -> None:
        names = [f"Resource{index}" for index in range(len(specs))]
        document = property_template(specs, names)
        target = data.draw(st.sampled_from(names))
        properties = document["Resources"][target]["Properties"]
        paths = attribute_paths(properties)
        before = states_of(_only(CloudFormationParser(resolve=True).parse(document), target), paths)

        site = data.draw(st.sampled_from(sites(properties)))
        node = node_at(properties, site)
        choices = [("replace", name) for name in REPLACEMENTS]
        if isinstance(node, dict) and not is_intrinsic(node):
            choices.extend(("add", name) for name in ADDED_KEYS)
        kind, name = data.draw(st.sampled_from(choices))
        if kind == "replace":
            changed = put_at(properties, site, REPLACEMENTS[name](node))
        else:
            key, value = ADDED_KEYS[name]
            changed = put_at(properties, site, {**node, key: value})
        mutated = {**document, "Resources": {**document["Resources"]}}
        mutated["Resources"][target] = {**document["Resources"][target], "Properties": changed}

        after = states_of(_only(CloudFormationParser(resolve=True).parse(mutated), target), paths)
        assert_nothing_hidden(before, after, (site, kind, name))

    @PROPERTY
    @given(
        specs=st.lists(PROPERTIES_SPEC, min_size=2, max_size=3),
        transform=st.sampled_from(sorted(TEMPLATE_TRANSFORMS)),
        where=st.sampled_from(["template", "resources", "definition", "declared"]),
        serverless=st.booleans(),
        with_globals=st.booleans(),
    )
    def test_cloudformation_a_transform_over_the_template(
        self, specs: list[Any], transform: str, where: str, serverless: bool, with_globals: bool
    ) -> None:
        names = [f"Resource{index}" for index in range(len(specs))]
        document = property_template(specs, names)
        if serverless:
            document["Resources"][names[0]]["Type"] = "AWS::Serverless::Function"
        before = {
            name: states_of(
                _only(CloudFormationParser(resolve=True).parse(document), name),
                attribute_paths(document["Resources"][name]["Properties"]),
            )
            for name in names
        }
        if where == "declared":
            document["Transform"] = TEMPLATE_TRANSFORMS[transform]
            if with_globals:
                document["Globals"] = {"Function": {"Runtime": "python3.13"}}
        elif where == "template":
            document["Fn::Transform"] = INCLUDE
        elif where == "resources":
            document["Resources"]["Fn::Transform"] = INCLUDE
        else:
            for name in names:
                document["Resources"][name]["Fn::Transform"] = INCLUDE
        parsed = CloudFormationParser(resolve=True).parse(document)
        assert [resource.address for resource in stated_resources(parsed, document)] == names
        for name in names:
            after = states_of(_only(parsed, name), list(before[name]))
            assert_nothing_hidden(before[name], after, (name, where, transform))

    @PROPERTY
    @given(specs=PLAN_SPEC, data=st.data())
    def test_terraform_a_plan_that_lacks_or_garbles_a_part(
        self, specs: list[Any], data: Any
    ) -> None:
        names = plan_names(len(specs))
        document = terraform_plan(specs, names)
        full = TerraformPlanParser(resolve=True).parse(document)
        paths = {
            resource.address: plan_paths(document, resource.address) for resource in full.resources
        }
        before = {
            resource.address: states_of(resource, paths[resource.address])
            for resource in full.resources
        }

        mutation = data.draw(st.sampled_from(sorted(PLAN_MUTATIONS)))
        index = data.draw(st.integers(min_value=0, max_value=len(document["resource_changes"]) - 1))
        block_index = data.draw(st.integers(min_value=0, max_value=len(specs) - 1))
        mutated = PLAN_MUTATIONS[mutation](document, index, block_index)
        parsed = TerraformPlanParser(resolve=True).parse(mutated)
        assert [resource.address for resource in parsed.resources] == list(before)
        for resource in parsed.resources:
            after = states_of(resource, paths[resource.address])
            assert_nothing_hidden(before[resource.address], after, (resource.address, mutation))

    @PROPERTY
    @given(properties=HCL_PROPERTIES, data=st.data())
    def test_hcl_an_expression_or_a_dynamic_block_put_anywhere(
        self, properties: Any, data: Any
    ) -> None:
        paths = attribute_paths(properties)
        before = states_of(_hcl(properties), paths)
        site = data.draw(st.sampled_from(sites(properties)))
        node = node_at(properties, site)
        choices = ["expression", "directive", "function"]
        if isinstance(node, dict):
            choices.extend(["dynamic_new", "dynamic_existing"])
        choice = data.draw(st.sampled_from(choices))
        if choice == "expression":
            changed = put_at(properties, site, "${aws_iam_role.app.arn}")
        elif choice == "directive":
            changed = put_at(properties, site, "%{ if var.on }x%{ endif }")
        elif choice == "function":
            changed = put_at(properties, site, "${jsonencode({ a = var.b })}")
        else:
            name = "generated"
            if choice == "dynamic_existing" and node:
                name = data.draw(st.sampled_from(sorted(node)))
            block_ = {name: {"for_each": "${var.items}", "content": [{"x": 1}]}}
            changed = put_at(properties, site, {**node, "dynamic": [block_]})
        if not isinstance(changed, dict):
            changed = {"only": changed}
            before = {("only", *path): state for path, state in before.items() if path}
            paths = list(before)
        after = states_of(_hcl(changed), paths)
        assert_nothing_hidden(before, after, (site, choice))


# Planned values and unknown marks that are drawn apart from each other, so that the
# marks often do not have the shape of the value they stand beside
PLANNED_KEY = st.sampled_from(["a", "b", "c"])
PLANNED_VALUE = st.recursive(
    st.one_of(st.none(), st.sampled_from(["text", ""]), st.integers(0, 3), st.booleans()),
    lambda children: st.one_of(
        st.lists(children, max_size=3), st.dictionaries(PLANNED_KEY, children, max_size=3)
    ),
    max_leaves=8,
)
MARKS = st.recursive(
    st.booleans(),
    lambda children: st.one_of(
        st.lists(children, max_size=3), st.dictionaries(PLANNED_KEY, children, max_size=3)
    ),
    max_leaves=8,
)


def marks_true(node: Any) -> bool:
    """Whether marks say "unknown" anywhere."""
    if isinstance(node, dict):
        return any(marks_true(child) for child in node.values())
    if isinstance(node, list):
        return any(marks_true(child) for child in node)
    return node is True


def without_true(node: Any) -> Any:
    """The same marks with every "unknown" taken back."""
    if isinstance(node, dict):
        return {key: without_true(child) for key, child in node.items()}
    if isinstance(node, list):
        return [without_true(child) for child in node]
    return False


def _marked_instance(values: Any, marks: Any) -> Any:
    document = plan([planned("aws_x", "y", **values)], [], changes=[change("aws_x.y", marks)])
    return _only(TerraformPlanParser(resolve=True).parse(document), "aws_x.y")


class TestNoUnknownMarkIsIgnored:
    """Whatever shape ``after_unknown`` has, a mark that says "unknown" makes it so."""

    @PROPERTY
    @given(
        values=st.dictionaries(PLANNED_KEY, PLANNED_VALUE, max_size=3),
        marks=st.dictionaries(PLANNED_KEY, MARKS, max_size=3),
    )
    def test_every_path_above_a_mark_is_unknown(self, values: Any, marks: Any) -> None:
        resource = _marked_instance(values, marks)
        for path in _value_paths(marks, ()):
            if path and marks_true(node_at(marks, path)):
                assert resource.resolution.attribute_state(path) is UNKNOWN, (path, values, marks)

    @PROPERTY
    @given(
        values=st.dictionaries(PLANNED_KEY, PLANNED_VALUE, max_size=3),
        marks=st.dictionaries(PLANNED_KEY, MARKS, max_size=3),
    )
    def test_marks_that_mark_nothing_are_no_marks(self, values: Any, marks: Any) -> None:
        # Marks of any shape in which nothing is unknown read as an empty after_unknown
        quiet = _marked_instance(values, without_true(marks))
        assert quiet.resolution.resolved == _marked_instance(values, {}).resolution.resolved

    @PROPERTY
    @given(
        values=st.dictionaries(PLANNED_KEY, PLANNED_VALUE, max_size=3),
        marks=st.dictionaries(PLANNED_KEY, MARKS, max_size=3),
    )
    def test_a_mark_never_makes_a_value_known_or_absent(self, values: Any, marks: Any) -> None:
        # Against the same values with nothing marked: marks only ever add unknowns
        paths = [path for path in _value_paths(values, ()) + _value_paths(marks, ()) if path]
        before = states_of(_marked_instance(values, {}), paths)
        after = states_of(_marked_instance(values, marks), paths)
        assert_nothing_hidden(before, after, (values, marks))


def _only(parsed: ParsedOutput, address_: str) -> Any:
    """The resource at ``address_``, or the stand-in of one that 1.0.0 skipped."""
    found = next((r for r in parsed.resources if r.address == address_), None)
    if found is not None:
        return found
    unit = parsed.resolution
    return next(s for s in (unit.stand_ins if unit is not None else ()) if s.address == address_)


def _hcl(properties: Any, limit: int | None = None) -> Any:
    parsed = TerraformHCLParser(budget_limit=limit, resolve=True).parse(
        {"resource": [{"aws_thing": {"x": properties}}]}
    )
    (resource,) = parsed.resources
    return resource


def plan_paths(document: Json, instance_address: str) -> list[AttributePath]:
    """The attribute paths a plan holds for an instance: planned values and unknown marks."""
    paths: dict[AttributePath, None] = {}
    for resource in document["planned_values"]["root_module"]["resources"]:
        if resource["address"] == instance_address:
            paths.update(dict.fromkeys(_value_paths(resource["values"], ())))
    for entry in document.get("resource_changes", ()):
        if entry["address"] == instance_address:
            paths.update(dict.fromkeys(_value_paths(entry["change"]["after_unknown"], ())))
    paths.pop((), None)
    return list(paths)


def _value_paths(node: Any, path: AttributePath) -> list[AttributePath]:
    paths = [path]
    if isinstance(node, dict):
        for key, child in node.items():
            paths.extend(_value_paths(child, (*path, key)))
    elif isinstance(node, list):
        for index, child in enumerate(node):
            paths.extend(_value_paths(child, (*path, index)))
    return paths


def _without(document: Json, *keys: str) -> Json:
    return {key: value for key, value in document.items() if key not in keys}


def _with_change(document: Json, index: int, change_: Any) -> Json:
    changes = list(document["resource_changes"])
    changes[index] = {**changes[index], "change": change_}
    return {**document, "resource_changes": changes}


def _with_marks(document: Json, index: int, garble: Any) -> Json:
    """The plan with every mark of one instance put into a shape its value does not have."""
    marks = document["resource_changes"][index]["change"]["after_unknown"]
    garbled = {key: garble(mark) for key, mark in marks.items()}
    return _with_change(document, index, {"actions": ["create"], "after_unknown": garbled})


def _far_below(mark: Any, depth: int) -> Any:
    for _ in range(depth):
        mark = {"in": mark}
    return mark


def _with_block(document: Json, index: int, **parts: Any) -> Json:
    blocks = list(document["configuration"]["root_module"]["resources"])
    blocks[index] = {**blocks[index], **parts}
    return {**document, "configuration": {"root_module": {"resources": blocks}}}


# What a plan can lack or hold in a shape the resolver cannot read. Each is given the
# plan, the index of one entry of resource_changes and the index of one block.
PLAN_MUTATIONS: dict[str, Any] = {
    "no_resource_changes": lambda doc, i, b: _without(doc, "resource_changes"),
    "resource_changes_of_the_wrong_type": lambda doc, i, b: {**doc, "resource_changes": "none"},
    "one_entry_missing": lambda doc, i, b: {
        **doc,
        "resource_changes": doc["resource_changes"][:i] + doc["resource_changes"][i + 1 :],
    },
    "no_after_unknown": lambda doc, i, b: _with_change(doc, i, {"actions": ["create"]}),
    "after_unknown_null": lambda doc, i, b: _with_change(doc, i, {"after_unknown": None}),
    "after_unknown_a_list": lambda doc, i, b: _with_change(doc, i, {"after_unknown": [True]}),
    "after_unknown_text": lambda doc, i, b: _with_change(doc, i, {"after_unknown": "true"}),
    "after_unknown_true": lambda doc, i, b: _with_change(doc, i, {"after_unknown": True}),
    "change_not_a_mapping": lambda doc, i, b: _with_change(doc, i, "create"),
    "marks_each_inside_a_list": lambda doc, i, b: _with_marks(doc, i, lambda mark: [mark]),
    "marks_each_inside_a_mapping": lambda doc, i, b: _with_marks(doc, i, lambda mark: {"in": mark}),
    "marks_each_far_below": lambda doc, i, b: _with_marks(
        doc, i, lambda mark: _far_below(mark, 120)
    ),
    "marks_each_twice": lambda doc, i, b: _with_marks(doc, i, lambda mark: [mark, mark]),
    "no_configuration": lambda doc, i, b: _without(doc, "configuration"),
    "configuration_of_the_wrong_type": lambda doc, i, b: {**doc, "configuration": []},
    "a_block_without_expressions": lambda doc, i, b: _with_block(doc, b, expressions=None),
    "expressions_that_read_a_local": lambda doc, i, b: _with_block(
        doc, b, expressions={"top0": refs("local.lost"), "nested": [{"target": refs("local.x")}]}
    ),
    "expressions_of_the_wrong_shape": lambda doc, i, b: _with_block(
        doc, b, expressions={"top0": {"references": [7, None, "a["]}, "nested": "blocks"}
    ),
    "expressions_that_read_what_is_not_there": lambda doc, i, b: _with_block(
        doc, b, expressions={"top0": refs("aws_missing.thing.arn", "module.none.out")}
    ),
}


class TestASmallBudgetNeverHides:
    """With any budget, and so with any that is too small, nothing present reads as absent."""

    @staticmethod
    def limits(document: Any) -> st.SearchStrategy[int]:
        # From nothing to more than the input needs: a unit per value is the least it costs
        return st.integers(min_value=0, max_value=3 * count_distinct_values(document) + 20)

    @PROPERTY
    @given(specs=st.lists(PROPERTIES_SPEC, min_size=1, max_size=4), data=st.data())
    def test_cloudformation(self, specs: list[Any], data: Any) -> None:
        names = [f"Resource{index}" for index in range(len(specs))]
        document = property_template(specs, names)
        full = CloudFormationParser(resolve=True).parse(document)
        limit = data.draw(self.limits(document))
        cut = CloudFormationParser(budget_limit=limit, resolve=True).parse(document)
        self.check(document, full, cut, limit)
        for name in names:
            paths = attribute_paths(document["Resources"][name]["Properties"])
            before = states_of(_only(full, name), paths)
            after = states_of(_only(cut, name), paths)
            assert_nothing_hidden(before, after, (name, limit))

    @PROPERTY
    @given(specs=PLAN_SPEC, data=st.data())
    def test_terraform(self, specs: list[Any], data: Any) -> None:
        document = terraform_plan(specs, plan_names(len(specs)))
        full = TerraformPlanParser(resolve=True).parse(document)
        limit = data.draw(self.limits(document))
        cut = TerraformPlanParser(budget_limit=limit, resolve=True).parse(document)
        self.check(document, full, cut, limit)
        for resource in full.resources:
            paths = plan_paths(document, resource.address)
            before = states_of(resource, paths)
            after = states_of(_only(cut, resource.address), paths)
            assert_nothing_hidden(before, after, (resource.address, limit))

    @PROPERTY
    @given(properties=HCL_PROPERTIES, data=st.data())
    def test_hcl(self, properties: Any, data: Any) -> None:
        document = {"resource": [{"aws_thing": {"x": properties, "y": properties}}]}
        full = TerraformHCLParser(resolve=True).parse(document)
        limit = data.draw(self.limits(document))
        cut = TerraformHCLParser(budget_limit=limit, resolve=True).parse(document)
        self.check(document, full, cut, limit)
        paths = attribute_paths(properties)
        for before, after in zip(full.resources, cut.resources):
            assert_nothing_hidden(states_of(before, paths), states_of(after, paths), limit)

    @staticmethod
    def check(document: Any, full: ParsedOutput, cut: ParsedOutput, limit: int) -> None:
        """A cut is always visible, and without one the result is the full one."""
        assert [r.address for r in cut.resources] == [r.address for r in full.resources]
        assert not any(resource.resolution.truncated for resource in full.resources)
        truncated = [
            resource.address for resource in cut.resources if resource.resolution.truncated
        ]
        if cut.resolution.truncated:
            assert truncated, limit
            graph = InfraGraph.from_parsed(cut)
            assert graph_truncated(graph)
            assert {node.id for node in truncated_nodes(graph)} == set(truncated)
        else:
            assert not truncated
            assert outcomes(cut) == outcomes(full)
        exercise(cut)
