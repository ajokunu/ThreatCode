"""What an input means once it is expanded is never contradicted by how it is read.

The two claims that reference resolution must never get wrong:

- "absent" is said only when the input positively shows that the attribute is not set;
- "known" is said only of a value that is exactly what will be deployed.

The tests here hold the parsers against a model of what the input means. For
CloudFormation the model expands a generated template the way CloudFormation and its
transforms do: it evaluates the intrinsic functions under several deployments
(parameter values, condition outcomes, physical ids), expands ``Fn::ForEach``, lets a
macro or an included snippet add to what it is handed, and applies what the serverless
transform writes (what it sets on a serverless resource, what ``Globals`` merge into
it, and what an S3 or Cognito event source writes into the bucket or user pool it
names). For a Terraform plan the model is the state after apply, from which the plan
is derived: values that are known only after apply, write-only arguments, blocks that
a ``dynamic`` block generated, a plan without ``after_unknown``. For raw ``.tf`` text
the model is what each written expression evaluates to.

Then, for every generated input:

- an attribute that is present in the expanded meaning, under any deployment, never
  reads as absent;
- an attribute that reads as known has exactly that text in the expanded meaning,
  under every deployment.

The models are written here, apart from the parsers, and are small: they know what
each construct means, not how the parsers read it.
"""

from __future__ import annotations

import itertools
import json
from pathlib import Path
from typing import Any

import pytest
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from tests.test_parsers.terraform_plans import Json, block, change, const, plan, planned, refs
from tests.values_support import stated_resources
from threatcode.ir.resolved import Scalar, ValueState
from threatcode.parsers.base import ParsedResource
from threatcode.parsers.cloudformation import CloudFormationParser
from threatcode.parsers.terraform_hcl import TerraformHCLParser
from threatcode.parsers.terraform_plan import TerraformPlanParser

MEANING = settings(
    max_examples=200,
    deadline=None,
    derandomize=True,
    database=None,
    suppress_health_check=[HealthCheck.too_slow, HealthCheck.data_too_large],
)

Path_ = tuple[Any, ...]


class Anything:
    """Stands for a value that a macro writes: any path below it may be set."""

    def __repr__(self) -> str:
        return "ANYTHING"


ANYTHING = Anything()
# The key under which a model mapping says that further keys may be set in it
MORE = object()
REMOVED = object()


def text_of(value: Any) -> str:
    """The text a plain value has in a resolved scalar."""
    if isinstance(value, bool):
        return "true" if value else "false"
    return value if isinstance(value, str) else repr(value)


def present_paths(value: Any, path: Path_ = ()) -> set[Path_]:
    """Every path at which the expanded meaning holds something, with probes below
    what a transform writes."""
    found = {path}
    if isinstance(value, Anything):
        found |= {(*path, "ProbeKey"), (*path, 0), (*path, "ProbeKey", "Deeper")}
    elif isinstance(value, dict):
        for key, child in value.items():
            if key is MORE:
                found |= {(*path, "ProbeKey"), (*path, "OtherProbe")}
            else:
                found |= present_paths(child, (*path, key))
    elif isinstance(value, list):
        for index, child in enumerate(value):
            found |= present_paths(child, (*path, index))
    return found


def at(value: Any, path: Path_) -> Any:
    """The value at a path of an expanded meaning; REMOVED when nothing is there."""
    for part in path:
        if isinstance(value, Anything):
            return ANYTHING
        if isinstance(value, dict):
            if part in value:
                value = value[part]
            elif MORE in value:
                return ANYTHING
            else:
                return REMOVED
        elif isinstance(value, list) and isinstance(part, int) and part < len(value):
            value = value[part]
        else:
            return REMOVED
    return value


def leaf_paths(node: Any, path: Path_ = ()) -> list[Path_]:
    """The paths of a stated value down to its leaves, to ask the parser about."""
    paths = [path]
    if isinstance(node, dict):
        for key, child in node.items():
            paths += leaf_paths(child, (*path, key))
    elif isinstance(node, list):
        for index, child in enumerate(node):
            paths += leaf_paths(child, (*path, index))
    return paths


def assert_never_contradicted(
    resource: ParsedResource, meanings: list[Any], asked: list[Path_], what: Any
) -> None:
    """Hold what a resource reads as against what it means under every deployment."""
    present: set[Path_] = set()
    for meaning in meanings:
        present |= present_paths(meaning)
    for path in sorted(present, key=repr):
        if path:
            state = resource.resolution.attribute_state(path)
            assert state is not ValueState.ABSENT, ("absent, and set", path, what)
    for path in asked:
        value = resource.resolution.attribute(path) if path else None
        if isinstance(value, Scalar) and value.text is not None:
            for meaning in meanings:
                meant = at(meaning, path)
                assert not isinstance(meant, (dict, list, Anything)) and meant is not REMOVED, (
                    "known, and not that",
                    path,
                    value.text,
                    meant,
                    what,
                )
                assert text_of(meant) == value.text, ("known", path, value.text, meant, what)


# -- CloudFormation: a model of what a template deploys as -------------------------------------

SERVERLESS = "AWS::Serverless-2016-10-31"
EXTENSIONS = "AWS::LanguageExtensions"
ORDINARY = ["Uploads", "BucketA", "BucketB", "Pool", "Queue"]
PARAMETERS = ["Stage"]
CONDITIONS = ["First", "Second"]
PSEUDO = ["AWS::Region", "AWS::AccountId"]


class Deployment:
    """One way a template can be deployed: the values that are decided at deploy time."""

    def __init__(self, conditions: dict[str, bool], salt: str) -> None:
        self.conditions = conditions
        self.salt = salt

    def opaque(self, what: str) -> str:
        return f"<{what} in {self.salt}>"


def evaluate(node: Any, deployment: Deployment, loop: dict[str, str]) -> Any:
    """What CloudFormation makes of a value; REMOVED where it removes it."""
    if isinstance(node, str):
        for name, value in loop.items():
            node = node.replace("${" + name + "}", value)
        if "{{resolve:" in node:
            return deployment.opaque("dynamic reference")
        return node
    if isinstance(node, list):
        members = [evaluate(member, deployment, loop) for member in node]
        return [member for member in members if member is not REMOVED]
    if not isinstance(node, dict):
        return node
    if "Fn::Transform" in node:
        return ANYTHING
    if len(node) == 1:
        ((key, argument),) = node.items()
        if key == "Ref":
            name = evaluate(argument, deployment, loop)
            if name == "AWS::NoValue":
                return REMOVED
            return deployment.opaque(f"ref {name}")
        if key == "Fn::GetAtt":
            return deployment.opaque(f"attribute {evaluate(argument, deployment, loop)}")
        if key == "Fn::If":
            name, when_true, when_false = argument
            return evaluate(
                when_true if deployment.conditions[name] else when_false, deployment, loop
            )
        if key == "Fn::Join":
            delimiter, members = argument
            texts = [evaluate(member, deployment, loop) for member in members]
            if any(not isinstance(text, (str, int)) or text is REMOVED for text in texts):
                # A member that is removed or is not text: not documented, so not modelled
                return deployment.opaque("join")
            return delimiter.join(text_of(text) for text in texts)
        if key == "Fn::Sub":
            text = argument if isinstance(argument, str) else argument[0]
            variables = {} if isinstance(argument, str) else argument[1]
            for name, value in loop.items():
                text = text.replace("${" + name + "}", value)
            out = text.replace("${!Literal}", "\\0")
            for name, value in variables.items():
                meant = evaluate(value, deployment, loop)
                if not isinstance(meant, (str, int)) or meant is REMOVED:
                    return deployment.opaque("sub")
                out = out.replace("${" + name + "}", text_of(meant))
            for name in (*ORDINARY, *PARAMETERS, *PSEUDO):
                out = out.replace("${" + name + "}", deployment.opaque(f"ref {name}"))
            out = out.replace("${Queue.Arn}", deployment.opaque("attribute Queue.Arn"))
            if "${" in out:
                return deployment.opaque("sub of a name that is built")
            return out.replace("\\0", "${Literal}")
        if key.startswith("Fn::") and not key.startswith("Fn::ForEach::"):
            return deployment.opaque(key)
    result: dict[Any, Any] = {}
    for key, child in node.items():
        if key.startswith("Fn::ForEach::"):
            name, collection, body = child
            ((key_template, generated),) = body.items()
            for member in collection:
                inner = {**loop, name: member}
                meant = evaluate(generated, deployment, inner)
                if meant is not REMOVED:
                    result[key_template.replace("${" + name + "}", member)] = meant
            continue
        meant = evaluate(child, deployment, loop)
        if meant is not REMOVED:
            result[key] = meant
    return result


def referred_bucket(event: Any, deployment: Deployment, loop: dict[str, str]) -> list[str]:
    """The buckets or pools of this template that an event source names, as SAM reads it."""
    target = event.get("Properties", {}).get("Bucket", event.get("Properties", {}).get("UserPool"))
    names: list[str] = []
    pending = [target]
    while pending:
        node = pending.pop()
        if isinstance(node, dict) and set(node) == {"Ref"} and isinstance(node["Ref"], str):
            name = node["Ref"]
            for variable, value in loop.items():
                name = name.replace("${" + variable + "}", value)
            names.append(name)
        elif isinstance(node, dict) and set(node) == {"Fn::If"}:
            pending += [node["Fn::If"][1], node["Fn::If"][2]]
    return names


def expand(template: Json, deployment: Deployment) -> dict[str, Any]:
    """The properties of every stated resource, as the template deploys under ``deployment``."""
    transforms = template.get("Transform", [])
    transforms = transforms if isinstance(transforms, list) else [transforms]
    macro = any(name not in (SERVERLESS, EXTENSIONS) for name in transforms)
    serverless = SERVERLESS in transforms
    # Every resource definition, with the loop variables it was generated under
    definitions: list[tuple[str, Any, dict[str, str], bool]] = []
    for logical_id, definition in template["Resources"].items():
        if logical_id.startswith("Fn::ForEach::"):
            name, collection, body = definition
            ((key_template, generated),) = body.items()
            for member in collection:
                definitions.append(
                    (
                        key_template.replace("${" + name + "}", member),
                        generated,
                        {name: member},
                        False,
                    )
                )
        else:
            definitions.append((logical_id, definition, {}, True))

    meanings: dict[str, Any] = {}
    for logical_id, definition, loop, stated in definitions:
        if not stated:
            continue
        if macro or "Fn::Transform" in definition:
            meanings[logical_id] = ANYTHING
            continue
        meant = evaluate(definition.get("Properties", {}), deployment, loop)
        meant = {} if meant is REMOVED else meant
        if serverless and definition["Type"].startswith("AWS::Serverless::"):
            # The transform sets what the resource does not state; Globals merge deeper
            meant = ANYTHING if template.get("Globals") else {**meant, MORE: True}
        meanings[logical_id] = meant

    if serverless and not macro:
        for _logical_id, definition, loop, _stated in definitions:
            if not definition.get("Type", "").startswith("AWS::Serverless::"):
                continue
            properties = definition.get("Properties", {})
            events = properties.get("Events", {}) if isinstance(properties, dict) else {}
            for event in events.values() if isinstance(events, dict) else ():
                for name in referred_bucket(event, deployment, loop):
                    target = meanings.get(name)
                    if not isinstance(target, dict):
                        continue
                    if event["Type"] == "S3":
                        notification = target.setdefault("NotificationConfiguration", {})
                        if isinstance(notification, dict):
                            notification.setdefault("LambdaConfigurations", []).append(
                                {"Event": "s3:ObjectCreated:*", "Function": "generated"}
                            )
                    else:
                        config = target.setdefault("LambdaConfig", {})
                        if isinstance(config, dict):
                            config["PreSignUp"] = "generated"
    return meanings


# AWS::NoValue where text stands, and as a member that a condition removes: shapes that
# a random draw seldom makes, and that have been read wrongly
DIRECTED: list[Any] = [
    {"Fn::Join": ["-", ["a", {"Ref": "AWS::NoValue"}, "b"]]},
    {"Fn::Sub": ["${A}-x", {"A": {"Ref": "AWS::NoValue"}}]},
    {"Fn::Sub": "a-${AWS::NoValue}-b"},
    ["a", {"Fn::If": ["First", "b", {"Ref": "AWS::NoValue"}]}, "d", "e"],
    [
        {"Fn::If": ["First", {"Ref": "AWS::NoValue"}, "a"]},
        {"Fn::If": ["Second", "b", {"Ref": "AWS::NoValue"}]},
        {"Key": "c"},
    ],
]

LEAVES = st.one_of(
    st.sampled_from(["text", "arn:aws:s3:::fixed/*", "", "${NotInASub}", "{{resolve:ssm:/p}}"]),
    st.integers(0, 3),
    st.booleans(),
    st.sampled_from(ORDINARY).map(lambda name: {"Ref": name}),
    st.sampled_from(PARAMETERS + PSEUDO).map(lambda name: {"Ref": name}),
    st.just({"Ref": "AWS::NoValue"}),
    st.just({"Fn::GetAtt": ["Queue", "Arn"]}),
    st.just({"Fn::ImportValue": "shared"}),
    st.just({"Fn::Sub": "${Queue}-${Stage}-${!Literal}-${Queue.Arn}"}),
    st.sampled_from(range(5)).map(lambda index: DIRECTED[index]),
)
KEYS = st.sampled_from(["Alpha", "Beta", "Tags", "NotificationConfiguration", "LambdaConfig"])


def _values(children: st.SearchStrategy[Any]) -> st.SearchStrategy[Any]:
    conditions = st.sampled_from(CONDITIONS)
    return st.one_of(
        st.lists(children, max_size=3),
        st.dictionaries(KEYS, children, max_size=3),
        st.tuples(conditions, children, children).map(lambda t: {"Fn::If": list(t)}),
        st.lists(children, min_size=1, max_size=3).map(lambda m: {"Fn::Join": ["-", m]}),
        st.tuples(children, children).map(
            lambda t: {"Fn::Sub": ["${A}:${B}:${Stage}", {"A": t[0], "B": t[1]}]}
        ),
        children.map(lambda child: {"Fn::Select": [0, [child]]}),
        st.dictionaries(KEYS, children, max_size=2).map(
            lambda d: {**d, "Fn::ForEach::Loop": ["N", ["a", "b"], {"Key${N}": "generated-${N}"}]}
        ),
        st.dictionaries(KEYS, children, max_size=2).map(
            lambda d: {**d, "Fn::Transform": {"Name": "AWS::Include"}}
        ),
    )


VALUES = st.recursive(LEAVES, _values, max_leaves=8)
PROPERTIES = st.dictionaries(KEYS, VALUES, max_size=4)
BUCKET_OF_AN_EVENT = st.sampled_from(
    [
        {"Ref": "Uploads"},
        {"Ref": "Bucket${N}"},
        {"Fn::If": ["First", {"Ref": "Uploads"}, {"Ref": "BucketA"}]},
    ]
)


@st.composite
def stated_templates(draw: st.DrawFn) -> Json:
    transform = draw(
        st.sampled_from(
            [None, EXTENSIONS, SERVERLESS, [EXTENSIONS, SERVERLESS], "Macro", [SERVERLESS, "Macro"]]
        )
    )
    resources: Json = {}
    kinds = {
        "Uploads": "AWS::S3::Bucket",
        "BucketA": "AWS::S3::Bucket",
        "BucketB": "AWS::S3::Bucket",
        "Pool": "AWS::Cognito::UserPool",
        "Queue": "AWS::SQS::Queue",
    }
    for name, kind in kinds.items():
        resources[name] = {"Type": kind}
        if draw(st.booleans()):
            resources[name]["Properties"] = draw(PROPERTIES)
        if draw(st.integers(0, 9)) == 0:
            resources[name]["Fn::Transform"] = {"Name": "Macro"}

    def function(bucket: Any) -> Json:
        events: Json = {}
        if draw(st.booleans()):
            events["Up"] = {"Type": "S3", "Properties": {"Bucket": bucket, "Events": "s3:*"}}
        if draw(st.booleans()):
            events["In"] = {"Type": "Cognito", "Properties": {"UserPool": {"Ref": "Pool"}}}
        return {
            "Type": "AWS::Serverless::Function",
            "Properties": {**draw(PROPERTIES), "Events": events},
        }

    if draw(st.booleans()):
        resources["Function"] = function(
            draw(BUCKET_OF_AN_EVENT.filter(lambda b: "${N}" not in str(b)))
        )
    if draw(st.booleans()):
        resources["Fn::ForEach::Functions"] = [
            "N",
            ["A", "B"],
            {"Fn${N}": function(draw(BUCKET_OF_AN_EVENT))},
        ]
    document: Json = {
        "Parameters": {"Stage": {"Type": "String"}},
        "Conditions": {name: {"Fn::Equals": ["a", "b"]} for name in CONDITIONS},
        "Resources": resources,
    }
    if transform is not None:
        document["Transform"] = transform
    if draw(st.booleans()):
        document["Globals"] = {"Function": {"Timeout": 3}}
    return document


DEPLOYMENTS = [
    Deployment(dict(zip(CONDITIONS, outcome)), salt)
    for outcome in itertools.product([True, False], repeat=len(CONDITIONS))
    for salt in ("one", "two")
]


class TestCloudFormation:
    @MEANING
    @given(template=stated_templates())
    def test_what_a_template_deploys_as_is_never_absent_and_known_is_exact(
        self, template: Json
    ) -> None:
        parsed = CloudFormationParser(resolve=True).parse(template)
        meanings = [expand(template, deployment) for deployment in DEPLOYMENTS]
        for resource in stated_resources(parsed, template):
            stated = template["Resources"][resource.address].get("Properties", {})
            assert_never_contradicted(
                resource,
                [meaning[resource.address] for meaning in meanings],
                leaf_paths(stated),
                (resource.address, template),
            )

    @pytest.mark.parametrize("value", DIRECTED, ids=range(len(DIRECTED)))
    @pytest.mark.parametrize("transform", [None, EXTENSIONS, SERVERLESS])
    def test_the_shapes_that_were_once_read_wrongly(self, value: Any, transform: Any) -> None:
        template: Json = {
            "Parameters": {"Stage": {"Type": "String"}},
            "Conditions": {name: {"Fn::Equals": ["a", "b"]} for name in CONDITIONS},
            "Resources": {
                "Queue": {
                    "Type": "AWS::SQS::Queue",
                    "Properties": {"Alpha": value, "Beta": [value]},
                }
            },
        }
        if transform is not None:
            template["Transform"] = transform
        (queue,) = CloudFormationParser(resolve=True).parse(template).resources
        meanings = [expand(template, deployment)["Queue"] for deployment in DEPLOYMENTS]
        assert_never_contradicted(
            queue, meanings, leaf_paths(template["Resources"]["Queue"]["Properties"]), value
        )

    @pytest.mark.parametrize(
        ("bucket", "generated"),
        [
            ({"Ref": "Uploads"}, True),
            ({"Ref": "Uploads"}, False),
            # The name is built from the loop variable, which exists only inside Fn::ForEach
            ({"Ref": "Bucket${N}"}, True),
            ({"Fn::If": ["First", {"Ref": "Uploads"}, {"Ref": "BucketA"}]}, True),
            ({"Fn::If": ["First", {"Ref": "Uploads"}, {"Ref": "BucketA"}]}, False),
        ],
        ids=["named_for_each", "named", "built_name_for_each", "condition_for_each", "condition"],
    )
    def test_what_an_event_source_writes_into_the_bucket_it_names(
        self, bucket: Any, generated: bool
    ) -> None:
        # The serverless transform adds a notification configuration to the bucket of an
        # S3 event, also for a function that Fn::ForEach generates
        function = {
            "Type": "AWS::Serverless::Function",
            "Properties": {
                "Handler": "h",
                "Events": {"Up": {"Type": "S3", "Properties": {"Bucket": bucket}}},
            },
        }
        resources: Json = {
            name: {"Type": "AWS::S3::Bucket", "Properties": {"BucketName": name.lower()}}
            for name in ("Uploads", "BucketA", "BucketB")
        }
        if generated:
            resources["Fn::ForEach::Functions"] = ["N", ["A", "B"], {"Fn${N}": function}]
        else:
            resources["Function"] = function
        template: Json = {
            "Transform": [EXTENSIONS, SERVERLESS],
            "Conditions": {name: {"Fn::Equals": ["a", "b"]} for name in CONDITIONS},
            "Resources": resources,
        }
        parsed = CloudFormationParser(resolve=True).parse(template)
        meanings = [expand(template, deployment) for deployment in DEPLOYMENTS]
        written = set()
        for resource in stated_resources(parsed, template):
            stated = template["Resources"][resource.address].get("Properties", {})
            mine = [meaning[resource.address] for meaning in meanings]
            assert_never_contradicted(resource, mine, leaf_paths(stated), resource.address)
            if any("NotificationConfiguration" in meaning for meaning in mine):
                written.add(resource.address)
        # The model does write into a bucket: the test is about something
        assert written


# -- Terraform plans: a model of the state after apply --------------------------------------------

FATES = st.sampled_from(["known", "after_apply", "unset", "write_only"])


@st.composite
def applied_resources(draw: st.DrawFn) -> tuple[Json, list[tuple[str, dict[str, Any]]]]:
    """A plan, and for each resource what its attributes hold after apply.

    Every attribute has a fate: known while planning, known only after apply, not set,
    or a write-only argument (set, and never recorded). Blocks come written out or
    generated by a dynamic block, which the configuration of the plan leaves out.
    """
    resources: list[Json] = [planned("aws_kms_key", "key")]
    blocks: list[Json] = [block("aws_kms_key", "key")]
    changes: list[Json] = []
    applied: list[tuple[str, dict[str, Any]]] = []
    for index in range(draw(st.integers(1, 3))):
        marked = draw(st.booleans())
        values: Json = {}
        marks: Json = {}
        expressions: Json = {}
        final: dict[str, Any] = {}

        def attribute(name: str, into: tuple[Json, Json, Json, dict[str, Any]]) -> None:
            planned_values, unknown, config, after = into
            fate = draw(FATES)
            if fate == "known":
                planned_values[name] = f"value-{name}"
                config[name] = const(f"value-{name}")
                after[name] = f"value-{name}"
            elif fate == "after_apply":
                # Left out of the planned values; marked, when the plan has marks
                unknown[name] = True
                config[name] = refs("aws_kms_key.key.arn", "aws_kms_key.key")
                after[name] = "arn-after-apply"
            elif fate == "unset":
                if marked:
                    planned_values[name] = None
            else:
                planned_values[f"{name}_wo"] = None
                config[f"{name}_wo"] = draw(st.sampled_from([const("secret"), refs("var.secret")]))
                after[f"{name}_wo"] = "secret"

        for name in draw(st.lists(st.sampled_from(["a", "b", "c", "d"]), unique=True, max_size=4)):
            attribute(name, (values, marks, expressions, final))
        written = draw(st.integers(0, 2))
        generated = draw(st.integers(0, 2))
        if written + generated:
            block_values: list[Json] = []
            block_marks: list[Json] = []
            block_config: list[Json] = []
            block_final: list[dict[str, Any]] = []
            for position in range(written + generated):
                one_values: Json = {"port": position}
                one_marks: Json = {}
                one_config: Json = {"port": const(position)}
                one_final: dict[str, Any] = {"port": position}
                for name in draw(st.lists(st.sampled_from(["x", "y"]), unique=True, max_size=2)):
                    attribute(name, (one_values, one_marks, one_config, one_final))
                block_values.append(one_values)
                block_marks.append(one_marks)
                block_final.append(one_final)
                if position < written:
                    block_config.append(one_config)
            order = draw(st.permutations(range(written + generated)))
            values["rule"] = [block_values[position] for position in order]
            marks["rule"] = [block_marks[position] for position in order]
            final["rule"] = [block_final[position] for position in order]
            if block_config or draw(st.booleans()):
                expressions["rule"] = block_config
        address = f"aws_x.r{index}"
        resources.append(planned("aws_x", f"r{index}", **values))
        blocks.append(block("aws_x", f"r{index}", expressions=expressions))
        if marked:
            changes.append(change(address, marks))
        applied.append((address, final))
    return plan(resources, blocks, changes=changes), applied


class TestTerraformPlans:
    @MEANING
    @given(generated=applied_resources())
    def test_what_is_set_after_apply_is_never_absent_and_known_is_exact(
        self, generated: tuple[Json, list[tuple[str, dict[str, Any]]]]
    ) -> None:
        document, applied = generated
        parsed = TerraformPlanParser(resolve=True).parse(document)
        for address, final in applied:
            resource = next(r for r in parsed.resources if r.address == address)
            assert_never_contradicted(resource, [final], leaf_paths(final), (address, document))


# -- Raw .tf text: a model of what each expression evaluates to ----------------------------------

# How an argument is written, and what it evaluates to for var.x = "one" and "two";
# None where the text is not what the file states (the argument is not a plain literal)
WRITTEN = [
    ('"plain"', ["plain", "plain"]),
    ('"with \\"quotes\\" and \\\\ and \\n"', ['with "quotes" and \\ and \n'] * 2),
    ('"$${literal} %%{literal}"', ["${literal} %{literal}"] * 2),
    ("12", [12, 12]),
    ("true", [True, True]),
    ("var.x", ["one", "two"]),
    ('"prefix-${var.x}"', ["prefix-one", "prefix-two"]),
    ('"one" == var.x ? "yes" : "no"', ["yes", "no"]),
    ('"a" == "a" ? "same" : "other"', ["same", "same"]),
    ('upper("text")', ["TEXT", "TEXT"]),
    ("1 == 1 ? 2 : 3", [2, 2]),
    ('jsonencode({ a = "b" })', ['{"a":"b"}'] * 2),
    ("<<EOT\nheredoc text\nEOT", ["heredoc text\n"] * 2),
    ('("in parentheses")', ["in parentheses"] * 2),
    # A directive: a template, whatever it evaluates to
    ('"%{ if true }first%{ endif }"', ["first", "first"]),
]


@st.composite
def written_resources(draw: st.DrawFn) -> tuple[str, list[dict[str, Any]]]:
    """The text of one resource, and what it evaluates to for two values of var.x."""
    lines = ['resource "aws_x" "y" {']
    meanings: list[dict[str, Any]] = [{}, {}]

    def arguments(indent: str, into: list[dict[str, Any]]) -> None:
        for name in draw(st.lists(st.sampled_from("abcdef"), unique=True, min_size=1, max_size=4)):
            written, values = draw(st.sampled_from(WRITTEN))
            lines.append(f"{indent}{name} = {written}")
            for meaning, value in zip(into, values):
                meaning[name] = value

    arguments("  ", meanings)
    if draw(st.booleans()):
        # An object and a list of literals and expressions
        written, values = draw(st.sampled_from(WRITTEN[:8]))
        lines.append(f'  tags = {{ fixed = "f", other = {written} }}')
        lines.append(f"  members = [{written}, 7]")
        for meaning, value in zip(meanings, values):
            meaning["tags"] = {"fixed": "f", "other": value}
            meaning["members"] = [value, 7]
    blocks: list[list[dict[str, Any]]] = [[], []]
    for _ in range(draw(st.integers(0, 2))):
        lines.append("  rule {")
        inner: list[dict[str, Any]] = [{}, {}]
        arguments("    ", inner)
        lines.append("  }")
        for found, one in zip(blocks, inner):
            found.append(one)
    if draw(st.booleans()):
        # A dynamic block generates one block for var.x = "one" and two for "two"
        lines += ['  dynamic "rule" {', "    for_each = var.rules", "    content {"]
        lines += ['      a = "generated"', "    }", "  }"]
        blocks[0].append({"a": "generated"})
        blocks[1] += [{"a": "generated"}, {"a": "generated"}]
    for meaning, found in zip(meanings, blocks):
        if found:
            meaning["rule"] = found
    lines += ["}", ""]
    return "\n".join(lines), meanings


class TestRawTerraform:
    @MEANING
    @given(generated=written_resources())
    def test_what_a_file_evaluates_to_is_never_absent_and_known_is_exact(
        self, generated: tuple[str, list[dict[str, Any]]], tmp_path_factory: Any
    ) -> None:
        text, meanings = generated
        source: Path = tmp_path_factory.mktemp("meaning") / "main.tf"
        source.write_text(text, encoding="utf-8")
        (resource,) = TerraformHCLParser(resolve=True).parse_file(source).resources
        asked = sorted({path for meaning in meanings for path in leaf_paths(meaning)}, key=repr)
        assert_never_contradicted(resource, meanings, asked, text)

    def test_the_model_of_the_written_forms_is_what_json_says(self) -> None:
        # A check on the table itself: the JSON form is the text Terraform's jsonencode writes
        assert json.dumps({"a": "b"}, separators=(",", ":")) == WRITTEN[11][1][0]
