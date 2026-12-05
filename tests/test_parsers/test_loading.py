"""Tests for the YAML loader's input guards and for threatcode.parsers.loading.

The YAML loader is ``threatcode.parsers._yaml``: merge keys resolved under a budget, text
keys, ``!!set`` as a sorted list, a limit on the length of an integer and on a ``%TAG``
prefix, and no surrogate code points. ``threatcode.parsers.loading`` keeps the plain-tree
copy, its node budget and depth cap, and the decoding of JSON text inside the input.
"""

from __future__ import annotations

import json
import sys
import time
import tracemalloc
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
import yaml
from packaging.requirements import Requirement
from packaging.version import Version

from tests.helpers.work import cpu_seconds
from threatcode.config import load_config
from threatcode.engine.rules.loader import load_rules_from_file
from threatcode.exceptions import ConfigError, ParseError, RuleLoadError, ThreatCodeError
from threatcode.parsers._yaml import (
    MAX_INTEGER_LENGTH,
    MAX_TAG_PREFIX_LENGTH,
    CfnSafeLoader,
    MergeBudgetLoader,
    load_yaml_documents,
)
from threatcode.parsers.loading import (
    MAX_INPUT_DEPTH,
    MIN_NODE_BUDGET,
    node_budget,
    to_plain_tree,
)

if sys.version_info >= (3, 11):
    import tomllib
else:
    import tomli as tomllib

REPO = Path(__file__).resolve().parents[2]

# A budget no test input comes near, for tests that are about something else
AMPLE = 10_000_000


def _load(text: str) -> Any:
    """Load one YAML document the way detect_and_parse does, as a plain tree."""
    docs = load_yaml_documents(text)
    assert len(docs) == 1
    return to_plain_tree(docs[0], max_nodes=node_budget(len(text)))


def _load_with_budget(text: str, max_merged_pairs: int) -> list[Any]:
    """Load every document with a merge budget of ``max_merged_pairs`` pairs."""
    loader = CfnSafeLoader(text, max_merged_pairs=max_merged_pairs)
    try:
        documents: list[Any] = []
        while loader.check_node():
            documents.append(loader.construct_document(loader.get_node()))
        return documents
    finally:
        loader.dispose()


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
# feature. The loader resolves merge keys itself; MERGE_RESULTS says what each loads as.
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
    # The same shapes with keys of more than one character. PyYAML 6.0.4 tells merged
    # keys apart by the identity of their text, which CPython shares for one character
    # and for nothing longer, so it loads these differently from the ones above.
    "list_first_mapping_wins_long_keys": (
        "x: &x {port: 1, host: 1}\ny: &y {host: 2, path: 2}\n"
        "z: {<<: [*x, *y], name: 4}\nw: {<<: [*y, *x]}\n"
    ),
    "inline_list_long_keys": "z: {<<: [{mode: strict, level: 1}, {mode: lax, level: 2, top: 3}]}\n",
    "two_merge_keys_long_keys": "x: &x {mode: 1}\ny: &y {mode: 2, top: 2}\nz: {<<: *x, <<: *y}\n",
    "quoted_and_plain_key_are_one_key": "x: &x {'mode': 1}\ny: &y {mode: 2}\nz: {<<: [*x, *y]}\n",
}

# What each document loads as, with its keys in the order they must have. Written out,
# not taken from the PyYAML that is installed: PyYAML 6.0.4 resolves merges differently
# from 6.0.3 and from the merge key specification (https://yaml.org/type/merge.html),
# and what a scanned file means must not depend on that.
MERGE_RESULTS: dict[str, dict[str, Any]] = {
    "one_mapping": {"base": {"a": 1, "b": 2}, "derived": {"a": 1, "b": 3, "c": 4}},
    "own_key_wins_wherever_the_merge_is": {"base": {"a": 1}, "derived": {"a": 2}},
    "list_first_mapping_wins": {
        "x": {"a": 1, "b": 1},
        "y": {"b": 2, "c": 2},
        "z": {"b": 1, "c": 2, "a": 1, "d": 4},
        "w": {"a": 1, "b": 2, "c": 2},
    },
    "chain": {
        "a": {"k": 1},
        "b": {"k": 1, "l": 2},
        "c": {"k": 1, "l": 2, "m": 3},
        "d": {"k": 0, "l": 2, "m": 3},
    },
    "inline_mapping": {"d": {"a": 1, "b": 3}},
    "two_merge_keys": {"x": {"a": 1}, "y": {"a": 2, "b": 2}, "z": {"a": 2, "b": 2, "c": 3}},
    "empty_merges": {"e": {}, "d": {"a": 1}, "f": {"a": 1}, "g": {}},
    "block_style": {
        "defaults": {"restart": "always", "environment": {"LOG": "info"}},
        "web": {"restart": "always", "environment": {"LOG": "info"}, "image": "web"},
        "worker": {"restart": "never", "environment": {"LOG": "info"}, "image": "worker"},
    },
    "nested_in_a_list": {"base": {"a": 1}, "items": [{"a": 1, "n": 1}, {"a": 1, "n": 2}]},
    "merge_inside_a_merged_mapping": {
        "inner": {"a": 1},
        "outer": {"a": 1, "sub": {"a": 1, "b": 2}},
        "use": {"a": 1, "sub": {"a": 1, "b": 2}},
    },
    "value_key": {"m": {"=": 1, "a": 2}},
    "quoted_merge_key_is_an_ordinary_key": {"base": {"a": 1}, "d": {"<<": {"a": 1}}},
    "merges_itself": {"a": {"k": "v"}},
    "merges_itself_twice_in_a_list": {"a": {"k": "v"}},
    "merge_bomb_below_the_budget": {f"m{n}": {"k": "v"} for n in range(9)},
    "list_first_mapping_wins_long_keys": {
        "x": {"port": 1, "host": 1},
        "y": {"host": 2, "path": 2},
        "z": {"host": 1, "path": 2, "port": 1, "name": 4},
        "w": {"port": 1, "host": 2, "path": 2},
    },
    "inline_list_long_keys": {"z": {"mode": "strict", "level": 1, "top": 3}},
    "two_merge_keys_long_keys": {
        "x": {"mode": 1},
        "y": {"mode": 2, "top": 2},
        "z": {"mode": 2, "top": 2},
    },
    "quoted_and_plain_key_are_one_key": {"x": {"mode": 1}, "y": {"mode": 2}, "z": {"mode": 1}},
}

# The last PyYAML release whose own merges follow the merge key specification
LAST_PYYAML_WITH_SPECIFIED_MERGES = Version("6.0.3")


class TestMergeKeys:
    """Merge keys are what PyYAML expands while it loads; the loader counts them."""

    def test_merge_bomb_is_rejected_while_loading(self) -> None:
        text = _merge_bomb()
        assert len(text) < 1000

        started = time.process_time()
        with pytest.raises(ParseError, match="merge keys copy more than.*merge bombs") as excinfo:
            load_yaml_documents(text, source="bomb.yml")
        cpu_seconds = time.process_time() - started

        assert isinstance(excinfo.value, ThreatCodeError)
        assert f"{MIN_NODE_BUDGET:,}" in str(excinfo.value)
        assert str(excinfo.value).startswith("Invalid YAML in bomb.yml, line ")
        assert cpu_seconds < 1.0

    def test_loader_used_directly_has_the_budget_too(self) -> None:
        with pytest.raises(yaml.YAMLError, match="merge keys copy more than"):
            yaml.load(_merge_bomb(), Loader=CfnSafeLoader)

    def test_every_merged_pair_counts(self) -> None:
        levels = 8
        text = _merge_bomb(levels)
        pairs = _merged_pairs(levels)
        assert pairs == 510

        loaded = _load_with_budget(text, pairs)
        assert loaded == [{f"m{level}": {"k": "v"} for level in range(levels + 1)}]
        with pytest.raises(yaml.YAMLError, match="more than 509 key-value pairs"):
            _load_with_budget(text, pairs - 1)

    def test_same_alias_many_times_in_one_merge_counts_each_time(self) -> None:
        block = ", ".join(f"k{i}: {i}" for i in range(100))
        text = f"base: &b {{{block}}}\nwide: {{<<: [{', '.join(['*b'] * 50)}]}}\n"
        wide = _load_with_budget(text, 5000)[0]["wide"]
        assert wide == {f"k{i}": i for i in range(100)}
        with pytest.raises(yaml.YAMLError, match="more than 4,999 key-value pairs"):
            _load_with_budget(text, 4999)

    def test_budget_covers_every_document_of_the_stream(self) -> None:
        document = "base: &b {a: 1, b: 2, c: 3}\nuse: {<<: *b}\n"
        text = "---\n".join([document] * 4)  # 4 documents, 3 merged pairs each
        assert len(_load_with_budget(text, 12)) == 4
        with pytest.raises(yaml.YAMLError, match="more than 11 key-value pairs"):
            _load_with_budget(text, 11)

    def test_the_budget_is_the_node_budget_for_the_length_of_the_text(self) -> None:
        text = _merge_bomb(MERGE_BOMB_LEVELS)
        loader = CfnSafeLoader(text)
        try:
            assert loader._max_merged_pairs == node_budget(len(text)) == MIN_NODE_BUDGET
        finally:
            loader.dispose()

    def test_honest_merge_reuse_is_accepted(self) -> None:
        # The docker-compose idiom: many services that each merge one block of defaults
        block = "".join(f"  k{i}: {i}\n" for i in range(50))
        text = "defaults: &d\n" + block + "".join(f"s{i}:\n  <<: *d\n" for i in range(300))
        loaded = _load(text)
        assert len(loaded) == 301
        assert loaded["s299"] == loaded["defaults"]

    def test_the_merge_loader_alone_builds_what_safe_load_builds(self) -> None:
        """``MergeBudgetLoader`` changes only merges: the input guards are not on it."""
        text = "day: 2012-10-17\n1: [x, {y: 1.5}]\ns: !!set {a}\nn: ~\n"
        assert yaml.load(text, Loader=MergeBudgetLoader) == yaml.safe_load(text)
        with pytest.raises(yaml.constructor.ConstructorError, match="!Ref"):
            yaml.load("v: !Ref x\n", Loader=MergeBudgetLoader)
        merged = "z: {<<: [{mode: strict}, {mode: lax}]}\n"
        assert yaml.load(merged, Loader=MergeBudgetLoader) == {"z": {"mode": "strict"}}
        with pytest.raises(yaml.YAMLError, match="merge keys copy more than"):
            yaml.load(_merge_bomb(), Loader=MergeBudgetLoader)

    def test_every_merge_document_has_a_written_out_result(self) -> None:
        assert sorted(MERGE_RESULTS) == sorted(MERGE_DOCUMENTS)

    @pytest.mark.parametrize("name", sorted(MERGE_DOCUMENTS))
    def test_merges_load_as_written_out(self, name: str) -> None:
        text = MERGE_DOCUMENTS[name]
        expected = MERGE_RESULTS[name]
        assert load_yaml_documents(text) == [expected]
        # Key order is part of the result: it decides the order of everything downstream
        assert _key_orders(load_yaml_documents(text)[0]) == _key_orders(expected)

    @pytest.mark.skipif(
        Version(yaml.__version__) > LAST_PYYAML_WITH_SPECIFIED_MERGES,
        reason="PyYAML after 6.0.3 resolves merge keys differently; the loader does not follow",
    )
    @pytest.mark.parametrize("name", sorted(MERGE_DOCUMENTS))
    def test_merges_load_as_pyyaml_up_to_6_0_3_loads_them(self, name: str) -> None:
        text = MERGE_DOCUMENTS[name]
        expected = yaml.safe_load(text)
        assert load_yaml_documents(text) == [expected]
        assert _key_orders(load_yaml_documents(text)[0]) == _key_orders(expected)

    def test_merges_never_go_through_pyyaml(self, monkeypatch: pytest.MonkeyPatch) -> None:
        # PyYAML's own method is what changed in 6.0.4. With it gone, every document
        # still loads to the same result, so no PyYAML release can change one.
        def refuse(self: object, node: object) -> None:
            raise AssertionError("PyYAML resolved a merge key")

        monkeypatch.setattr(yaml.constructor.SafeConstructor, "flatten_mapping", refuse)
        for name, text in MERGE_DOCUMENTS.items():
            assert load_yaml_documents(text) == [MERGE_RESULTS[name]], name
        assert load_yaml_documents("s: !!set {b, a}\n") == [{"s": ["a", "b"]}]

    def test_first_listed_mapping_wins_whatever_the_length_of_the_key(self) -> None:
        # The case PyYAML 6.0.4 gets wrong: it gives "lax", the value of the mapping
        # listed last, for this key and "strict" for a key of one character
        for key in ("m", "mode"):
            text = f"z: {{<<: [{{{key}: strict}}, {{{key}: lax}}]}}\n"
            assert load_yaml_documents(text) == [{"z": {key: "strict"}}]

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
        with pytest.raises(ParseError, match=f"Invalid YAML in <input>, line 1: {found}"):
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


class TestRuleAndConfigFiles:
    """Merge keys in the configuration file and in rule files.

    The configuration file is read by ``yaml.safe_load``, whose merges PyYAML 6.0.4 changed
    and PyYAML up to 6.0.3 expands without a limit: a ``.threatcode.yml`` of 673 bytes in a
    scanned directory took 8 seconds and 600 MB on PyYAML 6.0.1. Rule files refuse merge
    keys outright, so a merge bomb in one costs nothing.
    """

    def test_rule_file_merge_bomb_is_refused_at_once(self, tmp_path: Path) -> None:
        rule_file = tmp_path / "rules.yml"
        rule_file.write_text(_merge_bomb() + "rules: []\n", encoding="utf-8")
        started = time.process_time()
        with pytest.raises(RuleLoadError, match="tag:yaml.org,2002:merge"):
            load_rules_from_file(rule_file)
        assert time.process_time() - started < 1.0

    def test_config_file_merge_means_the_same_on_every_pyyaml(self, tmp_path: Path) -> None:
        config_file = tmp_path / "config.yml"
        config_file.write_text(
            "llm:\n  <<: [{max_tokens: 1000}, {max_tokens: 2000, temperature: 0.5}]\n",
            encoding="utf-8",
        )
        config = load_config(config_file)
        # The first mapping listed wins; what only the second one has is still merged
        assert (config.llm.max_tokens, config.llm.temperature) == (1000, 0.5)

    def test_config_file_merge_bomb_is_refused(self, tmp_path: Path) -> None:
        config_file = tmp_path / "config.yml"
        config_file.write_text(_merge_bomb() + "no_llm: true\n", encoding="utf-8")
        with pytest.raises(ConfigError, match="merge keys copy more than"):
            load_config(config_file)

    def test_discovered_config_file_merge_bomb_is_refused(self, tmp_path: Path) -> None:
        # The file a scanned checkout can bring along, read without being asked for
        (tmp_path / ".threatcode.yml").write_text(
            _merge_bomb() + "no_llm: true\n", encoding="utf-8"
        )
        started = time.process_time()
        with pytest.raises(ConfigError, match="merge keys copy more than"):
            load_config(None, search_dirs=[tmp_path])
        assert time.process_time() - started < 1.0


class TestSupportedPyYamlReleases:
    """CI runs the suite on both ends of the PyYAML range that pyproject.toml allows."""

    def test_ci_pins_the_bounds_of_pyproject(self) -> None:
        project = tomllib.loads((REPO / "pyproject.toml").read_text(encoding="utf-8"))
        (allowed,) = (
            requirement
            for requirement in map(Requirement, project["project"]["dependencies"])
            if requirement.name.lower() == "pyyaml"
        )
        bounds = {spec.operator: spec.version for spec in allowed.specifier}
        assert sorted(bounds) == ["<", ">="], "the test reads a range of the form >=low,<high"

        workflow = yaml.safe_load((REPO / ".github/workflows/ci.yml").read_text(encoding="utf-8"))
        job = workflow["jobs"]["pyyaml-bounds"]
        pins = {
            row["bound"]: Requirement(row["pyyaml"]) for row in job["strategy"]["matrix"]["include"]
        }
        assert sorted(pins) == ["lowest", "newest"]
        assert all(pin.name.lower() == "pyyaml" for pin in pins.values())
        assert str(pins["lowest"].specifier) == f"=={bounds['>=']}"
        assert str(pins["newest"].specifier) == f"<{bounds['<']}"

        commands = [step["run"] for step in job["steps"] if "run" in step]
        assert any("pip install" in command and "matrix.pyyaml" in command for command in commands)
        # The whole suite, which holds this file: no path that would leave the loader out
        assert 'pytest -n auto --dist loadfile -m "not wall_clock" -q' in commands
        assert "pytest -m wall_clock -q" in commands
        assert any("yaml.__version__" in command for command in commands)

    def test_installed_pyyaml_is_one_that_pyproject_allows(self) -> None:
        project = tomllib.loads((REPO / "pyproject.toml").read_text(encoding="utf-8"))
        (allowed,) = (
            requirement
            for requirement in map(Requirement, project["project"]["dependencies"])
            if requirement.name.lower() == "pyyaml"
        )
        assert allowed.specifier.contains(yaml.__version__)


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
        with pytest.raises(ParseError, match="recursive"):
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
        with pytest.raises(ParseError, match="flow collections nest deeper than 256 levels"):
            load_yaml_documents("[" * 1000 + "]" * 1000)


class TestPlainValues:
    def test_date_is_the_text_that_was_written(self) -> None:
        assert _load("Version: 2012-10-17\n") == {"Version": "2012-10-17"}

    def test_quoted_date_is_unchanged(self) -> None:
        assert _load('Version: "2012-10-17"\n') == {"Version": "2012-10-17"}

    def test_timestamp_is_the_text_that_was_written(self) -> None:
        loaded = _load("naive: 2001-12-14 21:59:43\nzoned: 2001-12-14T21:59:43.5-05:00\n")
        assert loaded == {"naive": "2001-12-14 21:59:43", "zoned": "2001-12-14T21:59:43.5-05:00"}

    def test_date_inside_lists_and_as_a_key(self) -> None:
        loaded = _load("days: [2024-01-31, 2024-02-01]\n2024-03-01: x\n")
        assert loaded == {"days": ["2024-01-31", "2024-02-01"], "2024-03-01": "x"}

    def test_invalid_date_is_text_not_a_crash(self) -> None:
        assert load_yaml_documents("Version: 2012-13-45\n") == [{"Version": "2012-13-45"}]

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


# -- Work that must stay linear in the size of the text ----------------------------------
#
# Three things PyYAML does grow with the square of the size of what is written: filling
# a dict whose keys share one hash value and converting a long integer, in time, and
# joining the prefix of a %TAG directive to the tag of every node that uses it, in
# memory. The scaling tests below run each at two sizes and compare the CPU time, or the
# memory. They are sized like the bombs above: with the fix gone, the larger run takes
# about a second, or 20 MB, and the test fails; it has nothing to wait for. Do not raise
# the sizes.

# A scaling test runs at a size and at SCALE times that size. Linear work then takes
# SCALE times as long and quadratic work SCALE squared; MAX_GROWTH lies between the two.
SCALE = 4
MAX_GROWTH = 8

COLLIDING_KEYS = 3_000
BASE_60_PARTS = 10_000

MAP_TAG = "tag:yaml.org,2002:map"
SET_TAG = "tag:yaml.org,2002:set"
INT_TAG = "tag:yaml.org,2002:int"
NULL_TAG = "tag:yaml.org,2002:null"
STR_TAG = "tag:yaml.org,2002:str"


def least_cpu_seconds(run: Callable[[], object], repeats: int = 3) -> float:
    """The least CPU time ``run`` takes in a few samples (``cpu_seconds``).

    CPU time, not wall time, and the best of several, so that a busy machine cannot
    fail the test. Each sample holds enough steps of the clock to be measured, also on
    Windows, where the clock advances in steps of 15.6 ms.
    """
    return min(cpu_seconds(run, collect=False) for _ in range(repeats))


def calls_made(run: Callable[[], object]) -> int:
    """How many functions ``run`` calls, Python functions and built-in ones alike.

    A count of what the interpreter does and not of how long it takes, so the load on
    the machine cannot change it. It sees work that is done in calls; work inside one
    built-in call, such as arithmetic on a long integer, it does not see.
    """
    count = 0

    def profile(frame: object, event: str, arg: object) -> None:
        nonlocal count
        if event in ("call", "c_call"):
            count += 1

    previous = sys.getprofile()
    sys.setprofile(profile)
    try:
        run()
    finally:
        sys.setprofile(previous)
    return count


def _one_hash_value(count: int) -> list[int]:
    """``count`` different integers that Python gives one hash value.

    The hash of an integer is the integer modulo ``sys.hash_info.modulus``, so every
    multiple of the modulus hashes to 0.
    """
    return [multiple * sys.hash_info.modulus for multiple in range(1, count + 1)]


def _own_hash_values(count: int) -> list[int]:
    """As many integers of the same length, each with a hash value of its own."""
    return [key + index for index, key in enumerate(_one_hash_value(count), start=1)]


def _integer_keyed_node(tag: str, keys: list[int]) -> yaml.MappingNode:
    """The node the composer builds for a mapping, or a ``!!set``, with these keys.

    Built directly: scanning the text is linear but slow, and it is the constructor
    that the scaling tests time.
    """
    pairs = [(yaml.ScalarNode(INT_TAG, str(key)), yaml.ScalarNode(NULL_TAG, "")) for key in keys]
    return yaml.MappingNode(tag, pairs)


def _construct(node: yaml.Node) -> Any:
    """What the loader builds for a node."""
    loader = CfnSafeLoader("")
    try:
        return loader.construct_document(node)
    finally:
        loader.dispose()


def _base_60(parts: int) -> str:
    """An integer in base 60 with ``parts`` parts after the first: ``1:1:1`` is 3661."""
    return "1" + ":1" * parts


TAG_PREFIX_LENGTH = 5_000
TAGGED_NODES = 250


def _long_tag_prefix(scale: int) -> str:
    """A %TAG directive with a long prefix, and many nodes whose tag uses its handle."""
    prefix = "a" * (TAG_PREFIX_LENGTH * scale)
    return f"%TAG !e! {prefix}\n---\n" + "- !e!x a\n" * (TAGGED_NODES * scale)


def _peak_memory(run: Callable[[], object]) -> int:
    """The most memory ``run`` holds at one time, in bytes, above what was held before."""
    started_here = not tracemalloc.is_tracing()
    if started_here:
        tracemalloc.start()
    try:
        tracemalloc.reset_peak()
        before = tracemalloc.get_traced_memory()[0]
        run()
        return tracemalloc.get_traced_memory()[1] - before
    finally:
        if started_here:
            tracemalloc.stop()


class TestMappingKeysAreText:
    """The loader keys a mapping by text, so the input cannot choose the hash of a key."""

    def test_loader_builds_text_keys(self) -> None:
        text = "7: int\n2.5: float\ntrue: yes\nnull: nothing\n2024-03-01: date\nname: text\n"
        (loaded,) = load_yaml_documents(text)
        assert loaded == {
            "7": "int",
            "2.5": "float",
            "true": True,
            "null": "nothing",
            "2024-03-01": "date",
            "name": "text",
        }
        assert list(loaded) == ["7", "2.5", "true", "null", "2024-03-01", "name"]
        # The plain tree is the same as it was when the copy made the keys text
        assert _load(text) == loaded

    def test_keys_of_nested_and_tagged_mappings_are_text(self) -> None:
        text = "outer:\n  1: {2: a}\n  list: [{3: b}]\n  tagged: !Transform {4: {5: c}}\n"
        assert load_yaml_documents(text) == [
            {
                "outer": {
                    "1": {"2": "a"},
                    "list": [{"3": "b"}],
                    "tagged": {"Fn::Transform": {"4": {"5": "c"}}},
                }
            }
        ]

    def test_keys_that_come_through_a_merge_are_text(self) -> None:
        text = "base: &b {1: a, 2: b}\nderived: {<<: *b, 2: c, 3: d}\n"
        assert load_yaml_documents(text)[0]["derived"] == {"1": "a", "2": "c", "3": "d"}

    def test_text_keyed_documents_load_as_pyyaml_loads_them(self) -> None:
        text = (
            "Resources:\n  Bucket:\n    Type: AWS::S3::Bucket\n    Properties:\n"
            "      Tags: [{Key: a, Value: 1}]\n      Ports: ['8080:80']\n"
        )
        expected = yaml.safe_load(text)
        assert load_yaml_documents(text) == [expected]
        assert _key_orders(load_yaml_documents(text)[0]) == _key_orders(expected)

    def test_repeated_key_keeps_its_place_and_the_last_value(self) -> None:
        loaded = _load("a: 1\nb: 2\na: 3\n1: x\n'1': y\n1: z\n")
        assert loaded == {"a": 3, "b": 2, "1": "z"}
        assert list(loaded) == ["a", "b", "1"]

    def test_keys_are_told_apart_by_their_text(self) -> None:
        """Python holds 1, 1.0 and True to be one dict key; YAML and JSON do not."""
        assert _load("1: int\n1.0: float\ntrue: bool\n") == {
            "1": "int",
            "1.0": "float",
            "true": "bool",
        }

    @pytest.mark.parametrize("key", ["[1, 2]", "{a: 1}", "!Ref x"], ids=["list", "map", "tag"])
    def test_key_that_is_a_container_is_invalid_yaml(self, key: str) -> None:
        with pytest.raises(
            ParseError, match="Invalid YAML in <input>, line 1: found unhashable key"
        ):
            load_yaml_documents(f"? {key}\n: value\n")

    def test_map_tag_on_something_else_is_invalid_yaml(self) -> None:
        with pytest.raises(ParseError, match="expected a mapping node, but found a scalar"):
            load_yaml_documents("a: !!map text\n")

    def test_keys_with_one_hash_value_all_load(self) -> None:
        keys = _one_hash_value(500)
        assert len({hash(key) for key in keys}) == 1
        text = "".join(f"{key}: {index}\n" for index, key in enumerate(keys))
        assert _load(text) == {str(key): index for index, key in enumerate(keys)}


class TestSets:
    """A ``!!set`` is built as a sorted list, so the input cannot choose a member's hash."""

    def test_loader_builds_a_sorted_list(self) -> None:
        assert load_yaml_documents("s: !!set {b, a, c}\n") == [{"s": ["a", "b", "c"]}]

    def test_members_keep_their_types_and_the_order_of_the_plain_tree(self) -> None:
        text = "s: !!set {b, 30, a, 4, 2.5, 2024-01-31, true, null}\n"
        # Sorted by type name, then by text; a date is the text that was written
        expected = {"s": [None, True, 2.5, 30, 4, "2024-01-31", "a", "b"]}
        assert _load(text) == expected
        assert [type(member) for member in _load(text)["s"]] == [
            type(None),
            bool,
            float,
            int,
            int,
            str,
            str,
            str,
        ]
        # The members PyYAML's set holds, in the order the plain tree gives a set
        members = to_plain_tree(yaml.safe_load(text), max_nodes=AMPLE)["s"]
        assert sorted(map(str, members)) == sorted(map(str, expected["s"]))

    def test_repeated_member_is_listed_once(self) -> None:
        assert _load("s: !!set {a, b, a, 1, 1}\n") == {"s": [1, "a", "b"]}

    def test_block_form_and_merged_members(self) -> None:
        assert _load("s: !!set\n  ? a\n  ? b\n") == {"s": ["a", "b"]}
        assert _load("base: &b {x: 1}\ns: !!set {<<: *b, y: }\n")["s"] == ["x", "y"]

    def test_member_that_is_a_container_is_invalid_yaml(self) -> None:
        with pytest.raises(
            ParseError, match="Invalid YAML in <input>, line 2: found unhashable key"
        ):
            load_yaml_documents("s: !!set\n  ? [1, 2]\n")

    def test_set_tag_on_a_sequence_is_invalid_yaml(self) -> None:
        with pytest.raises(ParseError, match="expected a mapping node, but found a sequence"):
            load_yaml_documents("s: !!set [a, b]\n")

    def test_the_value_of_a_member_is_built(self) -> None:
        """It is dropped, but what is wrong with it is still an error."""
        with pytest.raises(ParseError, match="an integer written with"):
            load_yaml_documents("s: !!set {a: " + "1" * (MAX_INTEGER_LENGTH + 1) + "}\n")

    def test_members_with_one_hash_value_all_load(self) -> None:
        keys = _one_hash_value(500)
        text = "s: !!set\n" + "".join(f"  ? {key}\n" for key in keys)
        assert _load(text) == {"s": sorted(keys, key=str)}


# Numbers as real files write them, with what they load as. An unquoted number with a
# colon is an integer in base 60 when every part after the first is below 60.
ORDINARY_NUMBERS = {
    "443": 443,
    "-17": -17,
    "+17": 17,
    "0": 0,
    "0755": 0o755,
    "0x1F": 31,
    "0b101": 5,
    "1_000": 1000,
    "123456789012345678901234567890": 123456789012345678901234567890,
    "12:30:00": 45000,
    "22:22": 1342,
    "1:30": 90,
    "-1:30": -90,
    "+12:30": 750,
    "8080:80": "8080:80",
    "5432:5432": "5432:5432",
    "0o17": "0o17",
    "190:20:30.15": 685230.15,
    "1.5": 1.5,
    "1e3": "1e3",
    "6.02e+23": 6.02e23,
    ".inf": float("inf"),
}


class TestIntegers:
    """An integer written with more than MAX_INTEGER_LENGTH characters is refused."""

    @pytest.mark.parametrize("text", sorted(ORDINARY_NUMBERS))
    def test_ordinary_number_loads_as_before(self, text: str) -> None:
        expected = ORDINARY_NUMBERS[text]
        loaded = _load(f"k: {text}\n")["k"]
        assert loaded == expected and type(loaded) is type(expected)
        # What PyYAML makes of it, in a list and as a mapping key as well
        assert loaded == yaml.safe_load(f"k: {text}\n")["k"]
        assert _load(f"- {text}\n") == [expected]
        assert _load(f"? {text}\n: v\n") == to_plain_tree(
            yaml.safe_load(f"? {text}\n: v\n"), max_nodes=AMPLE
        )

    def test_quoted_port_mapping_and_time_are_text(self) -> None:
        assert _load("ports: ['8080:80', \"12:30:00\"]\n") == {"ports": ["8080:80", "12:30:00"]}

    @pytest.mark.parametrize(
        "text",
        [
            "9" * MAX_INTEGER_LENGTH,
            "-" + "9" * (MAX_INTEGER_LENGTH - 1),
            "10" + ":1" * ((MAX_INTEGER_LENGTH - 2) // 2),
            "0x" + "f" * (MAX_INTEGER_LENGTH - 2),
            "0" + "7" * (MAX_INTEGER_LENGTH - 1),
            "0b" + "1" * (MAX_INTEGER_LENGTH - 2),
            "1" + "_" * (MAX_INTEGER_LENGTH - 2) + "0",
        ],
        ids=["decimal", "negative", "base_60", "hexadecimal", "octal", "binary", "underscores"],
    )
    def test_integer_at_the_limit_loads_and_can_be_printed(self, text: str) -> None:
        assert len(text) == MAX_INTEGER_LENGTH
        loaded = _load(f"k: {text}\n")["k"]
        assert type(loaded) is int
        assert loaded == yaml.safe_load(f"k: {text}\n")["k"]
        # Python refuses to print an integer of more than 4,300 digits
        assert json.loads(json.dumps({"k": loaded})) == {"k": loaded}

    def test_base_60_integer_has_the_value_of_its_parts(self) -> None:
        parts = [7, 59, 0, 13] * 50
        value = 0
        for part in parts:
            value = value * 60 + part
        assert _load("k: " + ":".join(str(part) for part in parts) + "\n") == {"k": value}

    @pytest.mark.parametrize(
        "text",
        [
            "9" * (MAX_INTEGER_LENGTH + 1),
            "-" + "9" * MAX_INTEGER_LENGTH,
            _base_60(MAX_INTEGER_LENGTH // 2),
            "0x" + "f" * (MAX_INTEGER_LENGTH - 1),
            "0" + "7" * MAX_INTEGER_LENGTH,
            "0b" + "1" * (MAX_INTEGER_LENGTH - 1),
            "1" + "_" * (MAX_INTEGER_LENGTH - 1) + "0",
        ],
        ids=["decimal", "negative", "base_60", "hexadecimal", "octal", "binary", "underscores"],
    )
    def test_integer_past_the_limit_is_refused(self, text: str) -> None:
        assert len(text) == MAX_INTEGER_LENGTH + 1
        with pytest.raises(ParseError) as excinfo:
            load_yaml_documents(f"a: 1\nk: {text}\n", source="stack.yml")
        assert str(excinfo.value) == (
            f"Invalid YAML in stack.yml, line 2: an integer written with "
            f"{MAX_INTEGER_LENGTH + 1:,} characters; the loader accepts integers of up to "
            f"{MAX_INTEGER_LENGTH:,} characters"
        )

    @pytest.mark.parametrize(
        "document",
        ["- {}\n", "? {}\n: v\n", "k: !!int {}\n", "k: !!int '{}'\n", "s: !!set\n  ? {}\n"],
        ids=["in_a_list", "as_a_key", "tagged", "tagged_and_quoted", "in_a_set"],
    )
    def test_integer_past_the_limit_is_refused_wherever_it_is(self, document: str) -> None:
        with pytest.raises(ParseError, match="an integer written with"):
            load_yaml_documents(document.format(_base_60(MAX_INTEGER_LENGTH)))

    def test_long_text_that_is_no_integer_is_not_limited(self) -> None:
        digits = "9" * (MAX_INTEGER_LENGTH * 3)
        colons = _base_60(MAX_INTEGER_LENGTH * 3)
        loaded = _load(f"quoted: '{digits}'\nword: {colons}x\ntagged: !!str {digits}\n")
        assert loaded == {"quoted": digits, "word": colons + "x", "tagged": digits}
        assert _load(f"k: 1.{digits}\n") == {"k": float(f"1.{digits}")}

    def test_base_60_number_that_fits_a_float_loads_as_pyyaml_loads_it(self) -> None:
        """One too large for a float raises PyYAML's OverflowError; ``threatcode scan``
        reports it as an input error (test_input_hardening.py)."""
        fits = "k: " + _base_60(100) + ".5\n"
        assert _load(fits) == yaml.safe_load(fits)


class TestTagDirectives:
    """A %TAG prefix of more than MAX_TAG_PREFIX_LENGTH characters is refused."""

    @pytest.mark.parametrize(
        ("text", "expected"),
        [
            ("%TAG !e! tag:yaml.org,2002:\n---\n- !e!str 12\n- !e!int '12'\n", ["12", 12]),
            ("%TAG ! tag:yaml.org,2002:\n---\n!seq [!str 1]\n", ["1"]),
            ("%TAG !cfn! !\n---\nName: !cfn!Ref Bucket\n", {"Name": {"Ref": "Bucket"}}),
            ("%YAML 1.1\n%TAG !e! tag:example.com,2000:app/\n---\na: 1\n", {"a": 1}),
            ("--- !!str 12\n", "12"),
        ],
        ids=["secondary", "primary", "cloudformation", "unused", "no_directive"],
    )
    def test_ordinary_directive_loads_as_before(self, text: str, expected: Any) -> None:
        assert _load(text) == expected
        if "!cfn!" not in text:
            assert expected == yaml.safe_load(text)

    def test_prefix_at_the_limit_loads(self) -> None:
        prefix = "tag:example.com,2000:".ljust(MAX_TAG_PREFIX_LENGTH, "a")
        assert _load(f"%TAG !e! {prefix}\n---\na: 1\n") == {"a": 1}

    def test_no_standard_tag_the_loader_accepts_is_longer_than_the_limit(self) -> None:
        """So a long prefix can only make a tag that is refused, or a local one: the name
        of a CloudFormation function, none of which comes near the limit."""
        accepted = [tag for tag in CfnSafeLoader.yaml_constructors if tag is not None]
        assert max(len(tag) for tag in accepted) == len("tag:yaml.org,2002:timestamp")
        assert max(len(tag) for tag in accepted) <= MAX_TAG_PREFIX_LENGTH

    @pytest.mark.parametrize("handle", ["!e!", "!", "!!"], ids=["named", "primary", "secondary"])
    def test_prefix_past_the_limit_is_refused(self, handle: str) -> None:
        prefix = "a" * (MAX_TAG_PREFIX_LENGTH + 1)
        text = f"%YAML 1.1\n%TAG {handle} {prefix}\n---\na: 1\n"
        with pytest.raises(ParseError) as excinfo:
            load_yaml_documents(text, source="stack.yml")
        assert str(excinfo.value) == (
            f"Invalid YAML in stack.yml, line 2: a %TAG prefix of {MAX_TAG_PREFIX_LENGTH + 1} "
            f"characters; the loader accepts prefixes of up to {MAX_TAG_PREFIX_LENGTH} characters"
        )

    def test_prefix_past_the_limit_is_refused_in_a_later_document(self) -> None:
        text = "a: 1\n...\n%TAG !e! " + "a" * (MAX_TAG_PREFIX_LENGTH + 1) + "\n---\nb: 2\n"
        with pytest.raises(ParseError, match="line 3: a %TAG prefix of"):
            load_yaml_documents(text)

    # Every line break the YAML reader accepts, in libyaml and in PyYAML's own reader. A
    # directive is read after each of them, and each starts a new line in the reader's count.
    LINE_BREAKS = (
        ("lf", "\n"),
        ("cr", "\r"),
        ("crlf", "\r\n"),
        ("nel", "\x85"),
        ("ls", " "),
        ("ps", " "),
    )

    @pytest.mark.parametrize(
        "line_break", [b for _n, b in LINE_BREAKS], ids=[n for n, _b in LINE_BREAKS]
    )
    def test_prefix_past_the_limit_is_refused_after_every_line_break(self, line_break: str) -> None:
        """Without the fix the directive after CR, NEL, LS or PS is read but not checked:
        a 130 KB file then took 394 MB in ``threatcode scan``, against 49 MB after LF."""
        prefix = "a" * (MAX_TAG_PREFIX_LENGTH + 1)
        text = line_break.join(["a: 1", "...", f"%TAG !e! {prefix}", "---", "b: 2", ""])
        with pytest.raises(ParseError) as excinfo:
            load_yaml_documents(text, source="stack.yml")
        assert str(excinfo.value) == (
            f"Invalid YAML in stack.yml, line 3: a %TAG prefix of {MAX_TAG_PREFIX_LENGTH + 1} "
            f"characters; the loader accepts prefixes of up to {MAX_TAG_PREFIX_LENGTH} characters"
        )

    @pytest.mark.parametrize(
        "line_break", [b for _n, b in LINE_BREAKS], ids=[n for n, _b in LINE_BREAKS]
    )
    def test_ordinary_directive_after_every_line_break_loads(self, line_break: str) -> None:
        text = line_break.join(
            ["a: 1", "...", "%TAG !e! tag:yaml.org,2002:", "---", "- !e!str 12", ""]
        )
        assert load_yaml_documents(text) == [{"a": 1}, ["12"]]
        assert list(yaml.safe_load_all(text)) == [{"a": 1}, ["12"]]

    def test_prefix_past_the_limit_is_refused_after_a_byte_order_mark(self) -> None:
        """The reader skips a byte order mark at the start of the text, then reads the
        directive; one anywhere else makes the text invalid."""
        prefix = "a" * (MAX_TAG_PREFIX_LENGTH + 1)
        with pytest.raises(ParseError) as excinfo:
            load_yaml_documents(f"﻿%TAG !e! {prefix}\n---\na: 1\n", source="stack.yml")
        assert str(excinfo.value) == (
            f"Invalid YAML in stack.yml, line 1: a %TAG prefix of {MAX_TAG_PREFIX_LENGTH + 1} "
            f"characters; the loader accepts prefixes of up to {MAX_TAG_PREFIX_LENGTH} characters"
        )
        text = "﻿%TAG !e! tag:yaml.org,2002:\n---\n- !e!str 12\n"
        assert load_yaml_documents(text) == [["12"]] == list(yaml.safe_load_all(text))

    @pytest.mark.parametrize(
        "line_break", [b for _n, b in LINE_BREAKS], ids=[n for n, _b in LINE_BREAKS]
    )
    @pytest.mark.parametrize(
        "template",
        [
            "a: |{br}  %TAG !e! {prefix}{br}",
            'a: "x %TAG !e! {prefix}"{br}',
            'a: "x\t%TAG !e! {prefix}"{br}',
        ],
        ids=["block_scalar", "quoted_mid_line", "after_a_tab"],
    )
    def test_directive_text_off_a_line_start_is_not_refused(
        self, line_break: str, template: str
    ) -> None:
        """Text that reads like a directive but does not start a line is scalar content."""
        text = template.format(br=line_break, prefix="a" * (MAX_TAG_PREFIX_LENGTH * 2))
        assert load_yaml_documents(text) == list(yaml.safe_load_all(text))

    def test_long_tag_written_in_full_is_not_limited_by_the_prefix_limit(self) -> None:
        """Such a tag costs what it takes to write it, once."""
        tag = "a" * (MAX_TAG_PREFIX_LENGTH * 3)
        with pytest.raises(ParseError, match="could not determine a constructor"):
            load_yaml_documents(f"k: !<{tag}> x\n")
        # A local tag is the short form of a CloudFormation function, whatever its name
        assert load_yaml_documents(f"k: !{tag} x\n") == [{"k": {f"Fn::{tag}": "x"}}]

    def test_a_quoted_line_that_reads_like_a_directive_counts_only_when_its_prefix_is_long(
        self,
    ) -> None:
        """The only place a line can start with %TAG and not be a directive."""
        text = 'a: "x\n%TAG !e! tag:example.com,2000:"\n'
        assert load_yaml_documents(text) == [{"a": "x %TAG !e! tag:example.com,2000:"}]
        long = text.replace("tag:example.com", "a" * MAX_TAG_PREFIX_LENGTH)
        with pytest.raises(ParseError, match="a %TAG prefix of"):
            load_yaml_documents(long)

    def test_long_prefix_takes_memory_in_proportion_to_the_text(self) -> None:
        """Without the limit: the tags of the larger input take 20 MB, 16 times the smaller.

        Nothing is raised at the directive then, and the test fails there.
        """

        def refuse(text: str) -> Callable[[], None]:
            def load() -> None:
                with pytest.raises(ParseError, match="a %TAG prefix of"):
                    load_yaml_documents(text)

            return load

        small, large = _long_tag_prefix(1), _long_tag_prefix(SCALE)
        refuse(small)()  # Whatever the first call sets up is not part of the measure
        small_bytes = _peak_memory(refuse(small))
        large_bytes = _peak_memory(refuse(large))

        assert large_bytes < MAX_GROWTH * small_bytes
        # A few copies of the text, not one of the prefix for each node
        assert large_bytes < 20 * len(large)


class TestLoadTimeIsLinear:
    """The two quadratic loads, each at a size and at four times that size."""

    @pytest.mark.parametrize("tag", [MAP_TAG, SET_TAG], ids=["mapping", "set"])
    def test_keys_with_one_hash_value_take_linear_time(self, tag: str) -> None:
        """Without the fix: 0.07 s for the small node, 1.1 s for the large one."""
        small = _integer_keyed_node(tag, _one_hash_value(COLLIDING_KEYS))
        large = _integer_keyed_node(tag, _one_hash_value(COLLIDING_KEYS * SCALE))
        control = _integer_keyed_node(tag, _own_hash_values(COLLIDING_KEYS * SCALE))

        assert len(_construct(small)) == COLLIDING_KEYS
        assert len(_construct(large)) == COLLIDING_KEYS * SCALE
        small_seconds = least_cpu_seconds(lambda: _construct(small))
        large_seconds = least_cpu_seconds(lambda: _construct(large))
        control_seconds = least_cpu_seconds(lambda: _construct(control))

        assert large_seconds < MAX_GROWTH * small_seconds
        # Keys that share a hash value cost about what keys with their own cost
        assert large_seconds < 3 * control_seconds

    def test_long_base_60_integer_is_refused_in_linear_time(self) -> None:
        """Without the fix: nothing is raised, after 0.05 s, and the test fails there.

        The refusal takes five milliseconds at the small size, too little for a clock
        on a busy machine, so the work is counted in function calls and not in seconds.
        """

        def refuse(parts: int) -> Callable[[], None]:
            text = "k: " + _base_60(parts) + "\n"

            def load() -> None:
                with pytest.raises(ParseError, match="an integer written with"):
                    load_yaml_documents(text)

            return load

        refuse(BASE_60_PARTS)()  # Whatever the first call sets up is not part of the measure
        small_calls = calls_made(refuse(BASE_60_PARTS))
        large_calls = calls_made(refuse(BASE_60_PARTS * SCALE))

        # libyaml scans in C, where no call is counted; the pure Python scanner works on
        # every part
        assert small_calls > (0 if yaml.__with_libyaml__ else BASE_60_PARTS)
        assert large_calls < MAX_GROWTH * small_calls
        # the count is the same every time, which a time is not
        assert calls_made(refuse(BASE_60_PARTS)) == small_calls


class TestSurrogates:
    """Text that is not Unicode is refused, so no surrogate code point reaches a parser.

    libyaml refuses the escape of one in its reader; the pure Python loader would build it
    into the text, and the loader refuses it there. A resource address that holds one ends
    a scan in a crash when it is hashed (test_input_hardening.py).
    """

    @pytest.mark.parametrize(
        "escape",
        ["\\ud800", "\\udfff", "\\udc00\\ud800", "\\ud835\\udc00", "\\U0000d800"],
        ids=["high", "low", "reversed_pair", "pair", "long_escape"],
    )
    def test_an_escape_of_a_surrogate_is_refused_in_a_value_and_a_key(self, escape: str) -> None:
        with pytest.raises(ParseError, match=r"Invalid YAML in <input>, line 1: .*Unicode"):
            load_yaml_documents(f'k: "a{escape}"\n')
        with pytest.raises(ParseError, match=r"Invalid YAML in <input>, line 1: .*Unicode"):
            load_yaml_documents(f'"k{escape}": v\n')

    @pytest.mark.parametrize("text", ["a\ud800", "\udc00", "\ud835\udc00"])
    def test_the_loader_refuses_a_surrogate_in_the_text_it_builds(self, text: str) -> None:
        node = yaml.MappingNode(
            "tag:yaml.org,2002:map",
            [
                (
                    yaml.ScalarNode(STR_TAG, "k"),
                    yaml.ScalarNode(STR_TAG, text),
                )
            ],
        )
        with pytest.raises(yaml.YAMLError, match=r"not valid Unicode: a surrogate code point"):
            _construct(node)

    def test_other_text_beyond_ascii_loads(self) -> None:
        loaded = load_yaml_documents('k: "caf\\u00e9 \\U0001d400"\nl: "\\u4e2d"\n')
        assert loaded == [{"k": "caf\u00e9 \U0001d400", "l": "\u4e2d"}]
