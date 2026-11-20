"""Tests for threatcode.parsers.loading: CloudFormation tags and the plain-tree copy."""

from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Any

import pytest
import yaml

from threatcode.engine.rules.loader import load_rules_from_file
from threatcode.exceptions import (
    MalformedInputError,
    ParseError,
    RuleLoadError,
    ThreatCodeError,
    UnsupportedFormatError,
)
from threatcode.parsers.loading import (
    CFN_TAGS,
    MAX_INPUT_DEPTH,
    MIN_NODE_BUDGET,
    CloudFormationLoader,
    load_yaml,
    load_yaml_documents,
    node_budget,
    to_plain_tree,
)

# The accepted tags, written out so that a change to the allowlist shows up here: the
# intrinsic functions with a short form, and the rule-specific ones of the Rules section
EXPECTED_TAGS = {
    "!Ref": "Ref",
    "!Condition": "Condition",
    "!GetAtt": "Fn::GetAtt",
    "!Sub": "Fn::Sub",
    "!Join": "Fn::Join",
    "!Select": "Fn::Select",
    "!Split": "Fn::Split",
    "!If": "Fn::If",
    "!Equals": "Fn::Equals",
    "!And": "Fn::And",
    "!Or": "Fn::Or",
    "!Not": "Fn::Not",
    "!FindInMap": "Fn::FindInMap",
    "!ImportValue": "Fn::ImportValue",
    "!GetAZs": "Fn::GetAZs",
    "!Base64": "Fn::Base64",
    "!Cidr": "Fn::Cidr",
    "!Transform": "Fn::Transform",
    "!Length": "Fn::Length",
    "!ToJsonString": "Fn::ToJsonString",
    "!Contains": "Fn::Contains",
    "!EachMemberEquals": "Fn::EachMemberEquals",
    "!EachMemberIn": "Fn::EachMemberIn",
    "!RefAll": "Fn::RefAll",
    "!ValueOf": "Fn::ValueOf",
    "!ValueOfAll": "Fn::ValueOfAll",
}

# A budget no test input comes near, for tests that are about something else
AMPLE = 10_000_000


def _load(text: str) -> Any:
    """Load one YAML document the way detect_and_parse does."""
    docs = load_yaml_documents(text)
    assert len(docs) == 1
    return to_plain_tree(docs[0], max_nodes=node_budget(len(text)))


# Every bomb in this file is sized so that walking all of it costs a fraction of a
# second and a few megabytes. With the limit it tests in place, a test stops after
# MIN_NODE_BUDGET values. With the limit gone, the test has nothing to wait for either:
# the walk finishes, nothing is raised, and the test fails at once. Do not raise these
# sizes; a bomb three times past the budget proves as much as one a billion times past.
BOMB_WIDTH = 12
BOMB_LEVELS = 4  # twelve-fold per level: about 300,000 values in all
MERGE_BOMB_LEVELS = 17  # two-fold per level: about 260,000 pairs in all


def _billion_laughs(levels: int = BOMB_LEVELS, width: int = BOMB_WIDTH) -> str:
    """The classic alias bomb: each level is a list of ``width`` aliases to the one before."""
    lines = ["l0: &l0 [" + ", ".join(["lol"] * width) + "]"]
    for level in range(1, levels + 1):
        aliases = ", ".join([f"*l{level - 1}"] * width)
        lines.append(f"l{level}: &l{level} [{aliases}]")
    return "\n".join(lines) + "\n"


def _merge_bomb(levels: int = MERGE_BOMB_LEVELS) -> str:
    """A merge-key bomb: each level is a mapping that merges the one before it twice.

    PyYAML resolves merge keys while it loads, so level N is built with 2**N pairs, and
    all of them have the same key: the loaded result is tiny, and only the loading is not.
    """
    lines = ["m0: &m0 {k: v}"]
    for level in range(1, levels + 1):
        lines.append(f"m{level}: &m{level} {{<<: [*m{level - 1}, *m{level - 1}]}}")
    return "\n".join(lines) + "\n"


def _merged_pairs(levels: int) -> int:
    """How many pairs the merges of ``_merge_bomb(levels)`` copy: 2 + 4 + ... + 2**levels."""
    return 2 ** (levels + 1) - 2


def _nested_lists(depth: int) -> list[Any]:
    """``depth`` lists inside each other, built without recursion."""
    value: list[Any] = []
    for _ in range(depth - 1):
        value = [value]
    return value


def _count_values(value: Any) -> int:
    count = 0
    stack = [value]
    while stack:
        item = stack.pop()
        count += 1
        if isinstance(item, dict):
            stack.extend(item.values())
        elif isinstance(item, list):
            stack.extend(item)
    return count


def _depth_of(value: Any) -> int:
    depth = 0
    while isinstance(value, list):
        depth += 1
        value = value[0] if value else None
    return depth


class TestCloudFormationTags:
    def test_allowlist_is_exactly_the_documented_tags(self) -> None:
        assert dict(CFN_TAGS) == EXPECTED_TAGS

    @pytest.mark.parametrize(("tag", "key"), sorted(EXPECTED_TAGS.items()))
    def test_scalar_form(self, tag: str, key: str) -> None:
        # GetAtt has its own scalar form, tested below
        expected: Any = ["Bucket", "Arn"] if tag == "!GetAtt" else "Bucket.Arn"
        assert _load(f"Value: {tag} Bucket.Arn\n") == {"Value": {key: expected}}

    @pytest.mark.parametrize(("tag", "key"), sorted(EXPECTED_TAGS.items()))
    def test_sequence_form(self, tag: str, key: str) -> None:
        flow = _load(f"Value: {tag} [first, 2, true]\n")
        block = _load(f"Value: {tag}\n  - first\n  - 2\n  - true\n")
        assert flow == block == {"Value": {key: ["first", 2, True]}}

    @pytest.mark.parametrize(("tag", "key"), sorted(EXPECTED_TAGS.items()))
    def test_mapping_form(self, tag: str, key: str) -> None:
        flow = _load(f"Value: {tag} {{Name: x, Count: 2}}\n")
        block = _load(f"Value: {tag}\n  Name: x\n  Count: 2\n")
        assert flow == block == {"Value": {key: {"Name": "x", "Count": 2}}}

    def test_get_att_dotted_string_becomes_the_list_form(self) -> None:
        assert _load("V: !GetAtt Bucket.Arn\n") == {"V": {"Fn::GetAtt": ["Bucket", "Arn"]}}

    def test_get_att_splits_on_the_first_dot_only(self) -> None:
        loaded = _load("V: !GetAtt Database.Endpoint.Address\n")
        assert loaded == {"V": {"Fn::GetAtt": ["Database", "Endpoint.Address"]}}

    def test_get_att_list_form_is_kept(self) -> None:
        assert _load("V: !GetAtt [Bucket, Arn]\n") == {"V": {"Fn::GetAtt": ["Bucket", "Arn"]}}

    def test_get_att_without_a_dot_is_left_alone(self) -> None:
        assert _load("V: !GetAtt Bucket\n") == {"V": {"Fn::GetAtt": "Bucket"}}

    def test_tagged_scalar_is_text_even_when_it_looks_like_a_number(self) -> None:
        assert _load("V: !Ref 123\n") == {"V": {"Ref": "123"}}

    def test_empty_scalar(self) -> None:
        assert _load('V: !GetAZs ""\n') == {"V": {"Fn::GetAZs": ""}}
        assert _load("V: !GetAZs\n") == {"V": {"Fn::GetAZs": ""}}

    def test_nested_tags(self) -> None:
        text = (
            'Arn: !Join ["", [!GetAtt Bucket.Arn, "/*"]]\n'
            "Url: !Sub\n"
            '  - "https://${Domain}/in"\n'
            "  - Domain: !GetAtt Bucket.DomainName\n"
            "Zone: !Select [0, !GetAZs {Ref: Region}]\n"
        )
        assert _load(text) == {
            "Arn": {"Fn::Join": ["", [{"Fn::GetAtt": ["Bucket", "Arn"]}, "/*"]]},
            "Url": {
                "Fn::Sub": [
                    "https://${Domain}/in",
                    {"Domain": {"Fn::GetAtt": ["Bucket", "DomainName"]}},
                ]
            },
            "Zone": {"Fn::Select": [0, {"Fn::GetAZs": {"Ref": "Region"}}]},
        }

    def test_two_short_forms_in_a_row_are_invalid_yaml(self) -> None:
        # CloudFormation documents this limit: a node can carry one tag only
        with pytest.raises(UnsupportedFormatError, match="Invalid YAML"):
            load_yaml_documents("V: !GetAZs !Ref Region\n")

    @pytest.mark.parametrize(
        "text",
        [
            "V: !Frobnicate x\n",
            "V: !ref x\n",  # tags are case-sensitive
            "V: !Fn::GetAtt [a, b]\n",  # the long-form name is not a tag
            "V: !GetParam [a, b, c]\n",  # an intrinsic with no short form
            "V: !!python/object/apply:os.system ['true']\n",
            "V: !!python/name:os.system\n",
        ],
    )
    def test_unknown_tag_is_rejected(self, text: str) -> None:
        with pytest.raises(UnsupportedFormatError, match="Invalid YAML: unsupported YAML tag"):
            load_yaml_documents(text)

    def test_unknown_tag_error_names_the_tag_and_its_position(self) -> None:
        with pytest.raises(UnsupportedFormatError) as excinfo:
            load_yaml_documents("Resources:\n  Bucket:\n    Name: !Frobnicate x\n")
        message = str(excinfo.value)
        assert "'!Frobnicate'" in message
        assert "line 3, column 11" in message
        # The message says what is accepted
        assert "!Ref" in message and "!GetAtt" in message

    def test_standard_yaml_tags_still_load(self) -> None:
        assert _load('V: !!str 123\nN: !!int "7"\n') == {"V": "123", "N": 7}


class TestSafeLoaderIsUntouched:
    """The rule and config loaders share yaml.SafeLoader; it must keep rejecting the tags."""

    def test_nothing_is_registered_on_safe_loader(self) -> None:
        for tag in CFN_TAGS:
            assert tag not in yaml.SafeLoader.yaml_constructors
            assert tag in CloudFormationLoader.yaml_constructors
        assert (
            yaml.SafeLoader.yaml_constructors[None]
            is yaml.constructor.SafeConstructor.construct_undefined
        )
        assert not yaml.SafeLoader.yaml_multi_constructors

    @pytest.mark.parametrize("tag", sorted(EXPECTED_TAGS))
    def test_safe_load_rejects_every_cloudformation_tag(self, tag: str) -> None:
        with pytest.raises(yaml.constructor.ConstructorError):
            yaml.safe_load(f"value: {tag} x\n")

    def test_rule_loader_rejects_cloudformation_tags(self, tmp_path: Path) -> None:
        rule_file = tmp_path / "rules.yml"
        rule_file.write_text(
            "rules:\n"
            "  - id: TAGGED_RULE\n"
            "    title: A rule that uses a CloudFormation tag\n"
            "    description: Must not load\n"
            "    stride_category: tampering\n"
            "    severity: high\n"
            "    resource_type: aws_s3_bucket\n"
            "    condition:\n"
            "      acl:\n"
            "        equals: !Ref PublicAcl\n",
            encoding="utf-8",
        )
        with pytest.raises(RuleLoadError, match="!Ref"):
            load_rules_from_file(rule_file)

    def test_rule_loader_still_loads_a_rule_without_tags(self, tmp_path: Path) -> None:
        # The control for the test above: the same file without the tag loads
        rule_file = tmp_path / "rules.yml"
        rule_file.write_text(
            "rules:\n"
            "  - id: PLAIN_RULE\n"
            "    title: A plain rule\n"
            "    description: Loads\n"
            "    stride_category: tampering\n"
            "    severity: high\n"
            "    resource_type: aws_s3_bucket\n"
            "    condition:\n"
            "      acl:\n"
            "        equals: public-read\n",
            encoding="utf-8",
        )
        assert [rule.id for rule in load_rules_from_file(rule_file)] == ["PLAIN_RULE"]


class TestAliasBomb:
    def test_billion_laughs_is_rejected_quickly(self) -> None:
        text = _billion_laughs()
        assert len(text) < 1000
        # Loading is cheap: every alias points at the one list its anchor built
        docs = load_yaml_documents(text)

        started = time.process_time()
        with pytest.raises(ParseError, match="alias bombs") as excinfo:
            to_plain_tree(docs[0], max_nodes=node_budget(len(text)))
        cpu_seconds = time.process_time() - started

        assert isinstance(excinfo.value, ThreatCodeError)
        assert f"{MIN_NODE_BUDGET:,}" in str(excinfo.value)
        # The walk stops a tenth of the way in. CPU time, not wall time, so that a busy
        # machine cannot fail the test.
        assert cpu_seconds < 1.0

    def test_bombs_are_past_the_budget_and_cheap_to_walk_in_full(self) -> None:
        """The sizes the comment on BOMB_LEVELS promises, checked without any limit."""
        text = _billion_laughs()
        full = to_plain_tree(load_yaml_documents(text)[0], max_nodes=AMPLE)
        assert node_budget(len(text)) < _count_values(full) < 500_000
        text = _merge_bomb()
        assert node_budget(len(text)) < _merged_pairs(MERGE_BOMB_LEVELS) < 500_000

    def test_mapping_bomb_is_rejected(self) -> None:
        lines = ["l0: &l0 {a: 1, b: 2, c: 3, d: 4, e: 5, f: 6, g: 7, h: 8}"]
        for level in range(1, 6):  # eight-fold per level: about 340,000 values in all
            entries = ", ".join(f"{key}: *l{level - 1}" for key in "abcdefgh")
            lines.append(f"l{level}: &l{level} {{{entries}}}")
        text = "\n".join(lines) + "\n"
        with pytest.raises(ParseError, match="alias bombs"):
            _load(text)

    def test_bomb_built_inside_a_tagged_value_is_rejected(self) -> None:
        # The anchors live inside the !Join, which is built eagerly, not lazily
        lines = ["top: !Join", '  - ""', "  - - &l0 [" + ", ".join(["lol"] * BOMB_WIDTH) + "]"]
        for level in range(1, BOMB_LEVELS + 1):
            aliases = ", ".join([f"*l{level - 1}"] * BOMB_WIDTH)
            lines.append(f"    - &l{level} [{aliases}]")
        with pytest.raises(ParseError, match="alias bombs"):
            _load("\n".join(lines) + "\n")

    def test_merge_keys_are_resolved(self) -> None:
        loaded = _load("base: &b {a: 1, b: 2}\nderived: {<<: *b, b: 3}\n")
        assert loaded == {"base": {"a": 1, "b": 2}, "derived": {"a": 1, "b": 3}}

    def test_every_visit_to_a_shared_value_counts(self) -> None:
        shared = ["a", "b", "c"]  # 4 values: the list and its three strings
        data = {"first": shared, "second": shared}  # 1 + 4 + 4
        assert to_plain_tree(data, max_nodes=9) == {
            "first": ["a", "b", "c"],
            "second": ["a", "b", "c"],
        }
        with pytest.raises(ParseError, match="more than 8 values"):
            to_plain_tree(data, max_nodes=8)

    def test_honest_alias_reuse_is_accepted(self) -> None:
        block = ", ".join(f"k{i}: {i}" for i in range(50))
        text = f"defaults: &d {{{block}}}\n" + "".join(f"s{i}: *d\n" for i in range(30))
        loaded = _load(text)
        assert len(loaded) == 31
        assert loaded["s29"] == loaded["defaults"]
        # More values than characters: the floor of the budget is what admits this file
        assert 31 * 51 > len(text)

    def test_copy_shares_nothing(self) -> None:
        loaded = _load("a: &a [1, {b: 2}]\nc: *a\n")
        assert loaded["a"] == loaded["c"]
        assert loaded["a"] is not loaded["c"]
        assert loaded["a"][1] is not loaded["c"][1]


# Documents that use merge keys the way real files do, and the odd corners of the
# feature. The loader resolves merge keys itself; each must load as PyYAML loads it.
MERGE_DOCUMENTS = {
    "one_mapping": "base: &b {a: 1, b: 2}\nderived: {<<: *b, b: 3, c: 4}\n",
    "own_key_wins_wherever_the_merge_is": "base: &b {a: 1}\nderived: {a: 2, <<: *b}\n",
    "list_first_mapping_wins": (
        "x: &x {a: 1, b: 1}\ny: &y {b: 2, c: 2}\nz: {<<: [*x, *y], d: 4}\nw: {<<: [*y, *x]}\n"
    ),
    "chain": "a: &a {k: 1}\nb: &b {<<: *a, l: 2}\nc: &c {<<: *b, m: 3}\nd: {<<: *c, k: 0}\n",
    "inline_mapping": "d: {<<: {a: 1, b: 2}, b: 3}\n",
    "two_merge_keys": "x: &x {a: 1}\ny: &y {a: 2, b: 2}\nz: {<<: *x, <<: *y, c: 3}\n",
    "empty_merges": "e: &e {}\nd: {<<: *e, a: 1}\nf: {<<: [], a: 1}\ng: {<<: [*e, *e]}\n",
    "block_style": (
        "defaults: &defaults\n  restart: always\n  environment:\n    LOG: info\n"
        "web:\n  <<: *defaults\n  image: web\n"
        "worker:\n  <<: *defaults\n  image: worker\n  restart: never\n"
    ),
    "nested_in_a_list": "base: &b {a: 1}\nitems:\n  - {<<: *b, n: 1}\n  - {<<: *b, n: 2}\n",
    "merge_inside_a_merged_mapping": (
        "inner: &i {a: 1}\nouter: &o {<<: *i, sub: {<<: *i, b: 2}}\nuse: {<<: *o}\n"
    ),
    "value_key": "m: {=: 1, a: 2}\n",
    "quoted_merge_key_is_an_ordinary_key": 'base: &b {a: 1}\nd: {"<<": *b}\n',
    "merges_itself": "a: &a {<<: *a, k: v}\n",
    "merges_itself_twice_in_a_list": "a: &a {<<: [*a, *a], k: v}\n",
    "merge_bomb_below_the_budget": "m0: &m0 {k: v}\n"
    + "".join(f"m{n}: &m{n} {{<<: [*m{n - 1}, *m{n - 1}]}}\n" for n in range(1, 9)),
}


class TestMergeKeys:
    """Merge keys are what PyYAML expands while it loads; the loader counts them."""

    def test_merge_bomb_is_rejected_while_loading(self) -> None:
        text = _merge_bomb()
        assert len(text) < 1000

        started = time.process_time()
        with pytest.raises(ParseError, match="merge keys are resolved.*alias bombs") as excinfo:
            load_yaml_documents(text)
        cpu_seconds = time.process_time() - started

        assert isinstance(excinfo.value, ThreatCodeError)
        # Not "this is no format ThreatCode reads": the input was refused
        assert not isinstance(excinfo.value, UnsupportedFormatError)
        assert f"{MIN_NODE_BUDGET:,}" in str(excinfo.value)
        assert cpu_seconds < 1.0

    def test_merge_bomb_is_rejected_by_the_one_call_load(self) -> None:
        with pytest.raises(ParseError, match="merge keys are resolved"):
            load_yaml(_merge_bomb())

    def test_loader_used_directly_has_the_budget_too(self) -> None:
        with pytest.raises(ParseError, match="merge keys are resolved"):
            yaml.load(_merge_bomb(), Loader=CloudFormationLoader)

    def test_every_merged_pair_counts(self) -> None:
        levels = 8
        text = _merge_bomb(levels)
        pairs = _merged_pairs(levels)
        assert pairs == 510

        loaded = load_yaml_documents(text, max_nodes=pairs)
        assert loaded == [{f"m{level}": {"k": "v"} for level in range(levels + 1)}]
        with pytest.raises(ParseError, match="more than 509 values"):
            load_yaml_documents(text, max_nodes=pairs - 1)

    def test_same_alias_many_times_in_one_merge_counts_each_time(self) -> None:
        block = ", ".join(f"k{i}: {i}" for i in range(100))
        text = f"base: &b {{{block}}}\nwide: {{<<: [{', '.join(['*b'] * 50)}]}}\n"
        wide = load_yaml_documents(text, max_nodes=5000)[0]["wide"]
        assert wide == {f"k{i}": i for i in range(100)}
        with pytest.raises(ParseError, match="more than 4,999 values"):
            load_yaml_documents(text, max_nodes=4999)

    def test_budget_covers_every_document_of_the_stream(self) -> None:
        document = "base: &b {a: 1, b: 2, c: 3}\nuse: {<<: *b}\n"
        text = "---\n".join([document] * 4)  # 4 documents, 3 merged pairs each
        assert len(load_yaml_documents(text, max_nodes=12)) == 4
        with pytest.raises(ParseError, match="more than 11 values"):
            load_yaml_documents(text, max_nodes=11)

    def test_honest_merge_reuse_is_accepted(self) -> None:
        # The docker-compose idiom: many services that each merge one block of defaults
        block = "".join(f"  k{i}: {i}\n" for i in range(50))
        text = "defaults: &d\n" + block + "".join(f"s{i}:\n  <<: *d\n" for i in range(300))
        loaded = _load(text)
        assert len(loaded) == 301
        assert loaded["s299"] == loaded["defaults"]

    @pytest.mark.parametrize("name", sorted(MERGE_DOCUMENTS))
    def test_merges_load_as_pyyaml_loads_them(self, name: str) -> None:
        text = MERGE_DOCUMENTS[name]
        expected = yaml.safe_load(text)
        assert load_yaml_documents(text) == [expected]
        # Key order is part of the result: it decides the order of everything downstream
        assert _key_orders(load_yaml_documents(text)[0]) == _key_orders(expected)

    @pytest.mark.parametrize(
        ("text", "found"),
        [
            (
                "d: {<<: 5}\n",
                "expected a mapping or list of mappings for merging, but found a scalar",
            ),
            ("d: {<<: [1]}\n", "expected a mapping for merging, but found a scalar"),
            ("d: {<<: [[1]]}\n", "expected a mapping for merging, but found a sequence"),
        ],
        ids=["scalar", "list_of_scalars", "list_of_lists"],
    )
    def test_merge_of_something_that_is_no_mapping_is_invalid_yaml(
        self, text: str, found: str
    ) -> None:
        with pytest.raises(yaml.constructor.ConstructorError):
            yaml.safe_load(text)
        with pytest.raises(MalformedInputError, match=f"(?s)Invalid YAML: .*{found}"):
            load_yaml_documents(text)

    def test_mapping_that_merges_its_parent_is_rejected_as_a_cycle(self) -> None:
        docs = load_yaml_documents("a: &a\n  k: v\n  sub: {<<: *a}\n")
        with pytest.raises(ParseError, match="contains itself"):
            to_plain_tree(docs[0], max_nodes=AMPLE)


def _key_orders(value: Any) -> Any:
    """The key order of every mapping in loaded data, in place of the mappings."""
    if isinstance(value, dict):
        return [(key, _key_orders(item)) for key, item in value.items()]
    if isinstance(value, list):
        return [_key_orders(item) for item in value]
    return None


class TestLoadYaml:
    """load_yaml is the load and the plain-tree copy in one call."""

    def test_returns_every_document_as_a_plain_tree(self) -> None:
        loaded = load_yaml("a: &a [1, 2012-10-17]\nb: *a\n---\n---\nc: !Ref X\n")
        assert loaded == [
            {"a": [1, "2012-10-17"], "b": [1, "2012-10-17"]},
            {"c": {"Ref": "X"}},
        ]
        assert loaded[0]["a"] is not loaded[0]["b"]

    def test_empty_stream(self) -> None:
        assert load_yaml("") == []
        assert load_yaml("# only a comment\n") == []

    def test_alias_bomb_is_rejected(self) -> None:
        with pytest.raises(ParseError, match="aliases are followed.*alias bombs"):
            load_yaml(_billion_laughs())

    def test_budget_is_shared_by_the_documents(self) -> None:
        # Each document alone is well inside the floor of the budget; together they are not
        block = "x: &x [" + ", ".join(["v"] * 100) + "]\n"
        document = block + "".join(f"k{i}: *x\n" for i in range(150))  # about 15,000 values
        assert len(load_yaml("---\n".join([document] * 6))) == 6
        with pytest.raises(ParseError, match="alias bombs"):
            load_yaml("---\n".join([document] * 8))

    def test_each_document_may_be_as_deep_as_one_alone(self) -> None:
        at_cap = "[" * MAX_INPUT_DEPTH + "]" * MAX_INPUT_DEPTH
        assert len(load_yaml(f"--- {at_cap}\n--- {at_cap}\n")) == 2
        with pytest.raises(ParseError, match=f"more than {MAX_INPUT_DEPTH} levels deep"):
            load_yaml(f"--- {at_cap}\n--- [{at_cap}]\n")

    def test_self_reference_is_rejected(self) -> None:
        with pytest.raises(ParseError, match="contains itself"):
            load_yaml("a: &a [*a]\n")


class TestSourceNames:
    """An error says which file it is about, not PyYAML's "<unicode string>"."""

    @pytest.mark.parametrize(
        ("text", "position"),
        [
            # An unknown tag: found when the value is constructed
            ("Resources:\n  Bucket:\n    Name: !Frobnicate x\n", "line 3, column 11"),
            # A tab where YAML wants spaces: found by the scanner
            ("Resources:\n\tBucket: 1\n", "line 2, column 1"),
            # An unclosed bracket: found by the parser
            ("key: [unclosed\n", "line 2, column 1"),
            # A merge of something that is not a mapping: found by the loader's own code
            ("a:\n  b: {<<: 5}\n", "line 2, column 11"),
        ],
        ids=["tag", "tab", "syntax", "merge"],
    )
    def test_error_names_the_source(self, text: str, position: str) -> None:
        with pytest.raises(MalformedInputError) as excinfo:
            load_yaml(text, source_name="template.yml")
        message = str(excinfo.value)
        assert f'in "template.yml", {position}' in message
        assert "<unicode string>" not in message

    def test_character_yaml_does_not_allow_names_the_source(self) -> None:
        # The reader refuses the text before the loader exists
        with pytest.raises(MalformedInputError) as excinfo:
            load_yaml("key: \x07bell\n", source_name="template.yml")
        message = str(excinfo.value)
        assert 'in "template.yml", position 5' in message
        assert "<unicode string>" not in message

    def test_without_a_name_the_error_still_gives_the_position(self) -> None:
        with pytest.raises(MalformedInputError, match="line 1, column 4"):
            load_yaml("V: !Frobnicate x\n")

    def test_invalid_yaml_is_still_an_unsupported_format_error(self) -> None:
        # What callers caught before MalformedInputError existed keeps working
        with pytest.raises(UnsupportedFormatError, match="Invalid YAML") as excinfo:
            load_yaml("key: [unclosed\n")
        assert isinstance(excinfo.value, MalformedInputError)
        assert excinfo.value.looks_like is None


class TestNodeBudget:
    def test_floor_and_one_value_per_character(self) -> None:
        assert node_budget(0) == MIN_NODE_BUDGET
        assert node_budget(MIN_NODE_BUDGET) == MIN_NODE_BUDGET
        assert node_budget(MIN_NODE_BUDGET + 1) == MIN_NODE_BUDGET + 1
        assert node_budget(50_000_000) == 50_000_000

    @pytest.mark.parametrize(
        ("kind", "text"),
        [
            # The densest ways to write values without an alias
            ("json", "[" + ",".join(["1"] * 2000) + "]"),
            ("json", "[" + ",".join(["[]"] * 2000) + "]"),
            ("json", "[" * 150 + "]" * 150),
            ("json", "{" + ",".join(f'"{i}":0' for i in range(2000)) + "}"),
            ("yaml", "[" + ",".join(["1"] * 2000) + "]"),
            ("yaml", "-\n" * 2000),
            ("yaml", "- " * 150 + "x\n"),
            ("yaml", "{" + ",".join(str(i) for i in range(2000)) + "}"),
            ("yaml", "[" + ",".join(["!GetAtt a.b"] * 2000) + "]"),
            ("yaml", "---\n" * 500 + "".join("--- 1\n" for _ in range(500))),
        ],
        ids=[
            "json_numbers",
            "json_empty_lists",
            "json_nested_lists",
            "json_object",
            "yaml_flow_numbers",
            "yaml_block_nulls",
            "yaml_nested_block_lists",
            "yaml_flow_set_like_mapping",
            "yaml_tagged_scalars",
            "yaml_many_documents",
        ],
    )
    def test_input_without_aliases_holds_fewer_values_than_characters(
        self, kind: str, text: str
    ) -> None:
        """The property the budget rests on: it can never reject a file for its size."""
        data = json.loads(text) if kind == "json" else load_yaml_documents(text)
        # One value per character, without the floor
        plain = to_plain_tree(data, max_nodes=len(text))
        assert _count_values(plain) <= len(text)

    def test_large_input_without_aliases_fits_its_budget(self) -> None:
        text = "[" + ",".join(["1"] * 150_000) + "]"
        assert len(text) > MIN_NODE_BUDGET
        plain = to_plain_tree(json.loads(text), max_nodes=node_budget(len(text)))
        assert len(plain) == 150_000


class TestCycles:
    @pytest.mark.parametrize(
        "text",
        [
            "a: &a [*a]\n",
            "a: &a {self: *a}\n",
            "a: &a {b: &b {back: [*a]}}\n",
            "a: &a\n  - x\n  - b: &b\n      - *b\n",
        ],
        ids=["list_in_itself", "mapping_in_itself", "indirect", "below_the_top"],
    )
    def test_self_referential_alias_is_rejected(self, text: str) -> None:
        docs = load_yaml_documents(text)
        with pytest.raises(ParseError, match="contains itself") as excinfo:
            to_plain_tree(docs[0], max_nodes=AMPLE)
        assert isinstance(excinfo.value, ThreatCodeError)

    def test_self_reference_through_a_tag_is_rejected_at_load(self) -> None:
        with pytest.raises(UnsupportedFormatError, match="recursive"):
            load_yaml_documents("a: &a !Join [*a]\n")

    def test_cycle_is_found_by_identity_not_equality(self) -> None:
        # Two equal lists are not a cycle; a list that holds itself is
        assert to_plain_tree([[1], [1]], max_nodes=AMPLE) == [[1], [1]]
        loop: list[Any] = [1]
        loop.append(loop)
        with pytest.raises(ParseError, match="contains itself"):
            to_plain_tree(loop, max_nodes=AMPLE)

    def test_shared_value_that_is_not_a_cycle_is_accepted(self) -> None:
        loaded = _load("base: &b {x: 1}\nleft: {v: *b}\nright: {v: *b}\nboth: [*b, *b]\n")
        assert loaded["both"] == [{"x": 1}, {"x": 1}]
        assert loaded["left"] == loaded["right"] == {"v": {"x": 1}}


class TestDepth:
    def test_cap_is_inclusive(self) -> None:
        at_cap = to_plain_tree(_nested_lists(MAX_INPUT_DEPTH), max_nodes=AMPLE)
        assert _depth_of(at_cap) == MAX_INPUT_DEPTH
        with pytest.raises(ParseError, match=f"more than {MAX_INPUT_DEPTH} levels"):
            to_plain_tree(_nested_lists(MAX_INPUT_DEPTH + 1), max_nodes=AMPLE)

    def test_mappings_and_lists_both_count(self) -> None:
        value: Any = "leaf"
        for level in range(MAX_INPUT_DEPTH + 1):
            value = {"k": value} if level % 2 else [value]
        with pytest.raises(ParseError, match="levels deep"):
            to_plain_tree(value, max_nodes=AMPLE)

    def test_walk_does_not_recurse(self) -> None:
        # Far beyond the interpreter's recursion limit; a recursive copy would crash
        depth = 50_000
        copied = to_plain_tree(_nested_lists(depth), max_nodes=AMPLE, max_depth=depth)
        assert _depth_of(copied) == depth

    def test_yaml_too_deep_to_load_is_a_parse_error(self) -> None:
        with pytest.raises(ParseError, match="nested too deeply"):
            load_yaml_documents("[" * 1000 + "]" * 1000)


class TestPlainValues:
    def test_date_becomes_iso_text(self) -> None:
        assert _load("Version: 2012-10-17\n") == {"Version": "2012-10-17"}

    def test_quoted_date_is_unchanged(self) -> None:
        assert _load('Version: "2012-10-17"\n') == {"Version": "2012-10-17"}

    def test_timestamp_becomes_iso_text(self) -> None:
        loaded = _load("naive: 2001-12-14 21:59:43\nzoned: 2001-12-14T21:59:43.5-05:00\n")
        assert loaded == {
            "naive": "2001-12-14T21:59:43",
            "zoned": "2001-12-14T21:59:43.500000-05:00",
        }

    def test_date_inside_lists_and_as_a_key(self) -> None:
        loaded = _load("days: [2024-01-31, 2024-02-01]\n2024-03-01: x\n")
        assert loaded == {"days": ["2024-01-31", "2024-02-01"], "2024-03-01": "x"}

    def test_invalid_date_is_invalid_yaml_not_a_crash(self) -> None:
        with pytest.raises(UnsupportedFormatError, match="Invalid YAML"):
            load_yaml_documents("Version: 2012-13-45\n")

    def test_integers_are_left_as_they_are(self) -> None:
        loaded = _load("Port: 443\nMode: 0755\nBig: 123456789012345678901234567890\n")
        assert loaded == {"Port": 443, "Mode": 0o755, "Big": 123456789012345678901234567890}
        assert all(type(value) is int for value in loaded.values())

    def test_other_scalars_are_unchanged(self) -> None:
        loaded = _load("t: true\nf: false\nn: null\nx: 1.5\ns: text\ne: ''\n")
        assert loaded == {"t": True, "f": False, "n": None, "x": 1.5, "s": "text", "e": ""}
        assert type(loaded["t"]) is bool and type(loaded["x"]) is float

    def test_keys_become_the_text_json_would_use(self) -> None:
        loaded = _load("7: int\n2.5: float\ntrue: yes\nfalse: no\nnull: nothing\nname: text\n")
        assert loaded == {
            "7": "int",
            "2.5": "float",
            "true": True,
            "false": False,
            "null": "nothing",
            "name": "text",
        }

    def test_binary_and_set_and_pairs(self) -> None:
        loaded = _load(
            "blob: !!binary aGVsbG8=\nmembers: !!set {b, a, c}\npairs: !!pairs [a: 1, b: 2]\n"
        )
        assert loaded == {
            "blob": "aGVsbG8=",
            "members": ["a", "b", "c"],
            "pairs": [["a", 1], ["b", 2]],
        }

    def test_yaml_and_json_twins_are_equal(self) -> None:
        document = {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Effect": "Allow",
                    "Action": ["s3:GetObject"],
                    "Resource": {"Fn::Join": ["", [{"Fn::GetAtt": ["Bucket", "Arn"]}, "/*"]]},
                    "Condition": {"NumericLessThan": {"s3:max-keys": 10}},
                }
            ],
        }
        as_yaml = (
            "Version: 2012-10-17\n"
            "Statement:\n"
            "  - Effect: Allow\n"
            "    Action: [s3:GetObject]\n"
            '    Resource: !Join ["", [!GetAtt Bucket.Arn, "/*"]]\n'
            "    Condition:\n"
            "      NumericLessThan:\n"
            "        s3:max-keys: 10\n"
        )
        from_json = to_plain_tree(json.loads(json.dumps(document)), max_nodes=AMPLE)
        assert _load(as_yaml) == from_json == document

    def test_result_holds_only_plain_types(self) -> None:
        text = (
            "date: 2012-10-17\nblob: !!binary aGVsbG8=\nset: !!set {a}\n1: [1.5, true, null]\n"
            "ref: !Ref X\n"
        )
        plain = (dict, list, str, int, float, bool, type(None))
        stack = [_load(text)]
        while stack:
            value = stack.pop()
            assert type(value) in plain
            if isinstance(value, dict):
                assert all(type(key) is str for key in value)
                stack.extend(value.values())
            elif isinstance(value, list):
                stack.extend(value)

    def test_unknown_type_is_rejected(self) -> None:
        with pytest.raises(ParseError, match="unsupported type complex"):
            to_plain_tree({"value": 1j}, max_nodes=AMPLE)

    def test_empty_documents_are_dropped(self) -> None:
        assert load_yaml_documents("---\n---\na: 1\n---\n") == [{"a": 1}]
        assert load_yaml_documents("") == []
