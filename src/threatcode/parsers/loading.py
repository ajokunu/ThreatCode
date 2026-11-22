"""Hardened loading of YAML and JSON input.

Every YAML and JSON input is read through this module: ``detect_and_parse`` for the file
it is given, and the parsers for any YAML they load themselves (rendered Helm templates,
``pubspec.lock``). The parsers and everything behind them (the graph, the rules, the
formatters) therefore only ever see a plain tree: ``dict`` with ``str`` keys, ``list``,
``str``, ``int``, ``float``, ``bool`` and ``None``, with no object shared between two
places. ``load_yaml`` is the one call that does all of it for YAML text, and
``load_json_text`` for JSON that the input holds as a string (a policy document, a
``jsonencode`` result in a plan), which is decoded after the file was loaded.

Rule files and the configuration file are not input in that sense: they are read by
``safe_load_yaml``, which builds what ``yaml.safe_load`` builds and resolves merge keys
the way input does.

Four properties of YAML make that necessary:

- CloudFormation templates use short-form intrinsic function tags such as ``!Ref`` and
  ``!GetAtt``, which a plain safe loader rejects. ``CloudFormationLoader`` maps an exact
  allowlist of them to their long form and rejects every other tag.
- A few hundred bytes of YAML can describe billions of values ("billion laughs"), or a
  value that contains itself. The input is cut off after work proportional to its size
  by one limit, the node budget, applied in the two places where the values multiply:

  - Aliases. PyYAML makes every alias point at the one object its anchor built, so
    loading is cheap and the cost lands on the first code that walks the result.
    ``to_plain_tree`` is that first walk, and it runs under the node budget, a depth
    cap and cycle detection.
  - Merge keys (``<<``). These PyYAML does expand while it loads: it copies the pairs
    of every merged mapping into the mapping that merges them, so a chain of mappings
    that each merge the previous one twice doubles at every level before
    ``to_plain_tree`` is ever called. ``CloudFormationLoader.flatten_mapping`` charges
    every copied pair against the node budget and stops the load when it is spent.

  Merge keys are the only place where PyYAML's safe constructor builds more than the
  text spells out; everything else it constructs once per node and shares. They are
  also the one place where PyYAML releases within the supported range disagree on what
  a document means (6.0.4 changed which merged mapping wins), so the loader resolves
  them itself and gives every document one meaning; see ``MergeBudgetLoader``.
- A ``%TAG`` directive gives a tag handle a prefix, and PyYAML's parser writes that
  prefix out in front of every tag that uses the handle, a new string for each node. One
  long prefix and many short tagged nodes cost the length of the one times the number
  of the other, in memory held until the document is built, which is before a
  constructor can refuse the tag. The loader refuses a prefix longer than
  ``MAX_TAG_PREFIX_LENGTH`` when it scans the directive.
- PyYAML turns unquoted numbers into ``int`` and ``float``, as mapping keys too, and two
  things it does with them take time quadratic in the size of the text, so that a file
  of a megabyte keeps a scan busy for minutes. The loader is linear in both:

  - Mapping keys. Python finds a ``dict`` key through its hash, and the hash of an
    integer is the integer modulo ``2**61 - 1``, so the text can spell out any number of
    keys with one and the same hash, and every one of them is then compared with all
    those before it. ``CloudFormationLoader.construct_mapping`` turns a key that is not
    a string into its text before the key goes into the ``dict``, and a ``!!set``
    is built the same way. The hash of a string is keyed per process, so the text
    cannot choose it. The plain tree has text keys in any case.
  - Long integers. An integer of many digits takes Python quadratic time to convert,
    and so does one in base 60 (``1:30:00`` is 5400), which PyYAML adds up part by
    part. The loader refuses an integer whose text is longer than
    ``MAX_INTEGER_LENGTH``.
"""

from __future__ import annotations

import base64
import datetime
import json
from collections.abc import Callable, Hashable, Iterable, Iterator
from types import MappingProxyType
from typing import Any, Final

import yaml

from threatcode.exceptions import MalformedInputError, ParseError

# -- Limits ------------------------------------------------------------------------------

# The node budget: the most values (containers and scalars, counted every time the walk
# reaches one) that an input may hold once its aliases are followed. It is one value per
# character of input, and never less than MIN_NODE_BUDGET. The loader applies the same
# number to merge keys: the most key-value pairs that merges may copy into mappings.
#
# One per character, because no input without aliases can hold that many: every value
# takes at least one character of its own and one to separate it from the next, in JSON
# and in YAML. So the budget never rejects a file for being large, whatever the file size
# limit admits. It only limits how far aliases may multiply what was written. The
# fixtures in this repository hold one value per 12 to 50 characters, so honest reuse
# through aliases has room to expand a document more than tenfold, and an alias bomb,
# which expands by a factor of millions, is cut off after work proportional to its size.
#
# The floor is for small files, where one value per character would be too strict: thirty
# short lines that each reuse a fifty-value block through an alias are legitimate and
# hold more values than characters. 100,000 is far more than honest reuse reaches in a
# file that small, and the walk counts that far in a small fraction of a second, so a
# bomb of a few hundred bytes is rejected almost at once.
MIN_NODE_BUDGET: Final = 100_000


def node_budget(input_length: int) -> int:
    """The most values an input of ``input_length`` characters may hold."""
    return max(MIN_NODE_BUDGET, input_length)


# The deepest nesting of containers an input may have; the top-level value is level 1.
#
# The loaders admit far more than recursive code can follow: json.loads returns about
# 1,000 levels on Python 3.10 and about 10,000 from 3.12 on, and PyYAML about 490, while
# code that walks properties recursively has the interpreter's 1,000 frames to do it in.
# 200 is below what every loader admits, so the limit is the same on every Python
# version, and it leaves a recursive walker five frames per level. Real input is far
# shallower: the deepest fixture in this repository has 15 levels, and a Terraform plan
# adds two levels per nested module, so even the 50 nested modules the plan parser
# follows fit.
MAX_INPUT_DEPTH: Final = 200

# The longest text of an integer that the loader converts, sign, prefix and underscores
# included.
#
# The conversion is quadratic in the length of the text for an integer written in
# decimal, which Python converts, and for one written in base 60, which PyYAML adds up
# one part at a time: a single number of 600,000 characters took most of a minute.
# Python has refused to convert more than 4,300 digits since 3.11 (and the security
# releases of 3.10), but only for decimal text, only where that limit is switched on,
# and with the effect that an integer written in hexadecimal can load and then cannot be
# printed by the formatters.
#
# At 1,000 characters a conversion costs less than reading the text did, so integers,
# however many, add time in proportion to the size of the input, and every integer that
# loads has at most 1,202 digits (998 hexadecimal ones) and can be printed. Real input
# is far below it: a 64-bit integer takes 20 characters, an AWS account id 12, and a
# 2048-bit number 617.
MAX_INTEGER_LENGTH: Final = 1_000

# The longest prefix that a %TAG directive may give a tag handle.
#
# The tag of a node that uses a handle is the prefix of the handle followed by what the
# node writes after it, and PyYAML builds that text anew for every such node. With a
# prefix of 200,000 characters and 8,000 nodes tagged ``!e!x``, a file of 270 KB took
# 1.7 GB of memory, and four times as much for every doubling of its size.
#
# No tag the loader accepts is longer than this limit (the longest is
# ``tag:yaml.org,2002:timestamp``, with 27 characters), so a longer prefix can only make
# tags that the loader refuses anyway, and the prefixes real documents declare, such as
# ``tag:example.com,2000:app/``, are well below it. At 64 characters a tag adds less to
# a node than the node itself takes.
MAX_TAG_PREFIX_LENGTH: Final = 64

# -- CloudFormation short-form tags --------------------------------------------------------

_FN_NAMES: Final = (
    "And",
    "Base64",
    "Cidr",
    "Equals",
    "FindInMap",
    "GetAtt",
    "GetAZs",
    "If",
    "ImportValue",
    "Join",
    "Length",
    "Not",
    "Or",
    "Select",
    "Split",
    "Sub",
    "ToJsonString",
    "Transform",
    # The rule-specific intrinsic functions, used in the Rules section of a template
    "Contains",
    "EachMemberEquals",
    "EachMemberIn",
    "RefAll",
    "ValueOf",
    "ValueOfAll",
)

# Every tag the loader accepts, mapped to the key of its long form: ``!Ref x`` loads as
# ``{"Ref": "x"}`` and ``!Sub x`` as ``{"Fn::Sub": "x"}``. The list is exact on purpose;
# a tag that is not in it is an error, never a guess.
CFN_TAGS: Final = MappingProxyType(
    {
        "!Ref": "Ref",
        "!Condition": "Condition",
        **{f"!{name}": f"Fn::{name}" for name in _FN_NAMES},
    }
)


_MERGE_TAG: Final = "tag:yaml.org,2002:merge"
_VALUE_TAG: Final = "tag:yaml.org,2002:value"
_STR_TAG: Final = "tag:yaml.org,2002:str"
_INT_TAG: Final = "tag:yaml.org,2002:int"
_SET_TAG: Final = "tag:yaml.org,2002:set"

_BUDGET_REASON: Final = "which is the limit that guards against alias bombs"


class MergeBudgetLoader(yaml.SafeLoader):
    """``yaml.SafeLoader`` with merge keys (``<<``) resolved here, under the node budget.

    Merge keys are the one thing this loader does differently from ``yaml.SafeLoader``,
    for two reasons:

    - The budget. PyYAML up to 6.0.3 copies the pairs of every merged mapping without a
      limit, so a merge bomb costs time and memory that double with every level.
    - One meaning on every PyYAML. PyYAML 6.0.4 changed how its own
      ``SafeConstructor.flatten_mapping`` resolves merges: it drops a merged pair whose
      key is the same string object as one merged before, and it no longer puts the
      first mapping of a list last. With ``<<: [*x, *y]`` a key that both mappings have
      now takes its value from ``y`` (from ``x`` when the key is a single character,
      because CPython shares those strings), where the YAML merge key specification and
      PyYAML up to 6.0.3 take it from ``x``. ``flatten_mapping`` below replaces PyYAML's
      method, so what a file means never depends on the PyYAML release that is installed:
      a mapping's own keys win over merged ones, the first mapping of a list wins over
      the ones after it, and of two merge keys in one mapping the later one wins.

    ``CloudFormationLoader`` adds everything else that input needs. This class on its own
    reads the files ThreatCode is configured with; see ``safe_load_yaml``.

    Args:
        stream: The YAML text.
        max_nodes: The most key-value pairs that merge keys may copy into mappings over
            the whole stream. The default is the node budget for the length of the text.
        source_name: What error messages call the input, in place of PyYAML's
            ``<unicode string>``; normally the file name.
    """

    def __init__(
        self,
        stream: str,
        *,
        max_nodes: int | None = None,
        source_name: str | None = None,
    ) -> None:
        super().__init__(stream)
        if source_name:
            # Every mark the scanner makes from here on carries this name
            self.name = source_name
        self._max_merged_pairs = node_budget(len(stream)) if max_nodes is None else max_nodes
        self._merged_pairs = 0

    def flatten_mapping(self, node: yaml.MappingNode) -> None:
        """Resolve the merge keys (``<<``) of a mapping node, under the node budget.

        A merge copies the pairs of the merged mappings in front of the mapping's own
        pairs, so its own keys win and, between merged mappings, the first one listed
        wins. The result is the same as ``SafeConstructor.flatten_mapping``, which this
        replaces, gave up to PyYAML 6.0.3 (6.0.4 resolves merges differently; see the
        class docstring), with two differences in how it gets there:

        - Every pair a merge copies is charged against the budget before it is copied.
          A mapping that merges an alias twice is twice as long as its target, so
          without the charge the pair lists double at every level of a chain of such
          mappings, in time and memory, before anything can count the result.
        - The merge keys are taken out in one pass. PyYAML deletes each one from the
          middle of the pair list, which is quadratic in the number of merge keys.
        """
        merges: list[yaml.Node] = []
        own: list[tuple[yaml.Node, yaml.Node]] = []
        for key_node, value_node in node.value:
            if key_node.tag == _MERGE_TAG:
                merges.append(value_node)
            else:
                if key_node.tag == _VALUE_TAG:
                    key_node.tag = _STR_TAG
                own.append((key_node, value_node))
        if not merges:
            return
        # The merge keys are gone before any merged mapping is looked at, so a mapping
        # that merges itself, directly or through another, finds nothing left to resolve
        node.value = own

        merged: list[tuple[yaml.Node, yaml.Node]] = []
        for value_node in merges:
            if isinstance(value_node, yaml.MappingNode):
                merged.extend(self._pairs_to_merge(value_node))
            elif isinstance(value_node, yaml.SequenceNode):
                groups: list[list[tuple[yaml.Node, yaml.Node]]] = []
                for subnode in value_node.value:
                    if not isinstance(subnode, yaml.MappingNode):
                        raise yaml.constructor.ConstructorError(
                            "while constructing a mapping",
                            node.start_mark,
                            f"expected a mapping for merging, but found {_node_kind(subnode)}",
                            subnode.start_mark,
                        )
                    groups.append(self._pairs_to_merge(subnode))
                # Later pairs win when the mapping is built, so the first mapping
                # listed goes last
                for group in reversed(groups):
                    merged.extend(group)
            else:
                raise yaml.constructor.ConstructorError(
                    "while constructing a mapping",
                    node.start_mark,
                    "expected a mapping or list of mappings for merging, "
                    f"but found {_node_kind(value_node)}",
                    value_node.start_mark,
                )
        node.value = merged + node.value

    def _pairs_to_merge(self, source: yaml.MappingNode) -> list[tuple[yaml.Node, yaml.Node]]:
        """Return the pairs of a merged mapping, charged against the budget."""
        self.flatten_mapping(source)
        pairs: list[tuple[yaml.Node, yaml.Node]] = source.value
        self._merged_pairs += len(pairs)
        if self._merged_pairs > self._max_merged_pairs:
            raise ParseError(
                f"input holds more than {self._max_merged_pairs:,} values once YAML merge "
                f"keys are resolved, {_BUDGET_REASON}"
            )
        return pairs


class CloudFormationLoader(MergeBudgetLoader):
    """``MergeBudgetLoader`` plus the CloudFormation short-form tags and the input limits.

    The format of an input is detected from its parsed content, so every YAML input is
    read with this loader, not only CloudFormation templates.

    It differs from ``yaml.SafeLoader`` in what it builds in two ways, both described in
    the module docstring: the keys of a mapping are text, and a ``!!set`` is the sorted
    list of its members. It refuses a tag that is not allowlisted, an integer written
    with more than ``MAX_INTEGER_LENGTH`` characters, a ``%TAG`` prefix of more than
    ``MAX_TAG_PREFIX_LENGTH`` characters, and merges past the budget.

    The constructors are registered on this class alone. PyYAML copies the constructor
    table of the parent class the first time a subclass registers one, so
    ``yaml.SafeLoader`` and ``MergeBudgetLoader``, which reads rule files and the
    configuration file, keep rejecting these tags like any other unknown tag.

    The arguments are those of ``MergeBudgetLoader``.
    """

    def scan_tag_directive_prefix(self, start_mark: yaml.Mark) -> str:
        """Scan the prefix of a ``%TAG`` directive, and refuse one that is too long.

        This wraps the method of PyYAML's scanner. Refused here, at the directive, the
        prefix is never joined to the tag of a node; see ``MAX_TAG_PREFIX_LENGTH``.
        """
        prefix: str = super().scan_tag_directive_prefix(start_mark)
        if len(prefix) > MAX_TAG_PREFIX_LENGTH:
            raise yaml.scanner.ScannerError(
                "while scanning a directive",
                start_mark,
                f"a %TAG prefix of {len(prefix):,} characters; the loader accepts prefixes "
                f"of up to {MAX_TAG_PREFIX_LENGTH:,} characters",
                self.get_mark(),
            )
        return prefix

    def construct_mapping(self, node: yaml.MappingNode, deep: bool = False) -> dict[Hashable, Any]:
        """Build a mapping whose keys are text.

        This replaces ``SafeConstructor.construct_mapping``, which puts each key into
        the ``dict`` as the value PyYAML built for it. A key that is not a string goes
        in as the text ``to_plain_tree`` would give it later (``1`` as ``"1"``, ``true``
        as ``"true"``, a date as its ISO 8601 text). Done here, no number that the input
        chose is ever hashed, so keys written to share one hash value cost no more than
        any others.

        Keys are the same key when their text is the same, and the last one written
        wins, in the place of the first. That is what the plain tree had already, with
        two exceptions that only keys Python holds to be equal can show: ``1``, ``1.0``
        and ``true`` in one mapping are three keys now, where PyYAML kept one, and
        ``1``, ``"1"``, ``1`` leaves the value of the third, where the copy kept that of
        the second.
        """
        _require_mapping(node)
        self.flatten_mapping(node)
        mapping: dict[Hashable, Any] = {}
        for key_node, value_node in node.value:
            key = self.construct_object(key_node, deep=deep)
            if key.__class__ is not str:
                key = _plain_key(_hashable(key, node, key_node))
            mapping[key] = self.construct_object(value_node, deep=deep)
        return mapping


def _node_kind(node: yaml.Node) -> str:
    """Name what was found where a merge needs a mapping."""
    return "a sequence" if isinstance(node, yaml.SequenceNode) else "a scalar"


def _require_mapping(node: yaml.Node) -> yaml.MappingNode:
    """Return a mapping node, or refuse the node as PyYAML does when it is another kind.

    A ``!!map`` or ``!!set`` tag can be put on a scalar or a sequence.
    """
    if not isinstance(node, yaml.MappingNode):
        kind = "sequence" if isinstance(node, yaml.SequenceNode) else "scalar"
        raise yaml.constructor.ConstructorError(
            None, None, f"expected a mapping node, but found {kind}", node.start_mark
        )
    return node


def _hashable(key: object, node: yaml.Node, key_node: yaml.Node) -> object:
    """Return a mapping key or set member, or refuse it as PyYAML does when it is a container."""
    if not isinstance(key, Hashable):
        raise yaml.constructor.ConstructorError(
            "while constructing a mapping",
            node.start_mark,
            "found unhashable key",
            key_node.start_mark,
        )
    return key


def _construct_set(loader: CloudFormationLoader, node: yaml.Node) -> list[Any]:
    """Build a ``!!set`` as the list of its members, in the order of ``_set_order``.

    PyYAML builds a ``set``, which hashes its members like a ``dict`` hashes its keys,
    so members written to share one hash value would cost quadratic time here as well.
    The members are told apart by their type and text instead, which is also the order
    ``to_plain_tree`` gives the members of a set, so the plain tree is the same.
    """
    mapping_node = _require_mapping(node)
    loader.flatten_mapping(mapping_node)
    members: dict[tuple[str, str], Any] = {}
    for key_node, value_node in mapping_node.value:
        member = _hashable(loader.construct_object(key_node), node, key_node)
        # The value of a set entry is null and is dropped, but it is built, so that
        # what is wrong with it is still an error
        loader.construct_object(value_node)
        members.setdefault(_set_order(member), member)
    return [members[order] for order in sorted(members)]


def _construct_int(loader: yaml.SafeLoader, node: yaml.ScalarNode) -> int:
    """Build an integer, unless its text is longer than ``MAX_INTEGER_LENGTH``."""
    if isinstance(node, yaml.ScalarNode) and len(node.value) > MAX_INTEGER_LENGTH:
        raise yaml.constructor.ConstructorError(
            None,
            None,
            f"an integer written with {len(node.value):,} characters; the loader accepts "
            f"integers of up to {MAX_INTEGER_LENGTH:,} characters",
            node.start_mark,
        )
    return loader.construct_yaml_int(node)


def _construct_intrinsic(loader: yaml.SafeLoader, node: yaml.Node) -> dict[str, Any]:
    """Build the long form of a short-form intrinsic: a one-key mapping."""
    key = CFN_TAGS[node.tag]
    value: Any
    if isinstance(node, yaml.ScalarNode):
        # An explicitly tagged scalar is not resolved further, so this is always a str
        value = loader.construct_scalar(node)
        if key == "Fn::GetAtt":
            value = _split_get_att(value)
    elif isinstance(node, yaml.SequenceNode):
        value = loader.construct_sequence(node, deep=True)
    elif isinstance(node, yaml.MappingNode):
        value = loader.construct_mapping(node, deep=True)
    else:
        # PyYAML has no fourth kind of node; refuse one instead of guessing
        raise yaml.constructor.ConstructorError(
            None, None, f"unexpected kind of node for the tag {node.tag!r}", node.start_mark
        )
    return {key: value}


def _split_get_att(value: Any) -> Any:
    """Turn ``Resource.Attribute`` into ``["Resource", "Attribute"]``.

    Only the first dot separates the two: an attribute name may hold dots itself, as in
    ``Database.Endpoint.Address``. A value without a dot is left as it is.
    """
    if isinstance(value, str) and "." in value:
        resource, attribute = value.split(".", 1)
        return [resource, attribute]
    return value


def _reject_unknown_tag(loader: yaml.SafeLoader, node: yaml.Node) -> Any:
    accepted = ", ".join(sorted(CFN_TAGS))
    raise yaml.constructor.ConstructorError(
        None,
        None,
        f"unsupported YAML tag {node.tag!r}; the only tags accepted are the CloudFormation "
        f"intrinsic function tags ({accepted})",
        node.start_mark,
    )


for _tag in CFN_TAGS:
    CloudFormationLoader.add_constructor(_tag, _construct_intrinsic)
# PyYAML looks a constructor up by tag, not by method name, so these two replace the
# ones SafeLoader registered; construct_mapping above is reached as a method
CloudFormationLoader.add_constructor(_INT_TAG, _construct_int)
CloudFormationLoader.add_constructor(_SET_TAG, _construct_set)
# The constructor registered under None is the fallback for a tag with no constructor
CloudFormationLoader.add_constructor(None, _reject_unknown_tag)


def safe_load_yaml(content: str, *, source_name: str | None = None) -> Any:
    """Load the one document of a YAML text as ``yaml.safe_load`` does, merges aside.

    This is how ThreatCode reads the files it is configured with: rule files and
    ``.threatcode.yml``. The result is what ``yaml.safe_load`` builds, with the types
    PyYAML gives it, and no tag beyond the standard ones is accepted. Merge keys are
    resolved by ``MergeBudgetLoader``, so they mean the same on every supported PyYAML
    and a merge bomb is refused instead of expanded.

    It is not the way to read input that is scanned; that is ``load_yaml``, which also
    bounds aliases, nesting, integers and tag prefixes.

    Args:
        content: The YAML text.
        source_name: What error messages call the text; normally the file name.

    Raises:
        yaml.YAMLError: The text is not valid YAML, uses a tag ``yaml.safe_load``
            refuses, or holds more than one document.
        ParseError: Its merge keys copy more pairs than the node budget for its length.
    """
    loader = MergeBudgetLoader(content, source_name=source_name)
    try:
        return loader.get_single_data()
    finally:
        loader.dispose()


def load_yaml(content: str, *, source_name: str | None = None) -> list[Any]:
    """Load every document of a YAML stream as a plain tree, without the empty ones.

    This is the hardened way to read YAML input: the text is loaded by
    ``CloudFormationLoader`` and copied by ``to_plain_tree``, both under the node
    budget for its length.

    Args:
        content: The YAML text.
        source_name: What error messages call the input; normally the file name.

    Raises:
        MalformedInputError: The text is not valid YAML, uses a tag that is not an
            allowlisted CloudFormation tag, holds an integer written with more than
            ``MAX_INTEGER_LENGTH`` characters, or declares a ``%TAG`` prefix of more
            than ``MAX_TAG_PREFIX_LENGTH`` characters.
        ParseError: The text holds more values than its node budget allows once aliases
            and merge keys are followed, is nested too deeply, or contains itself.
    """
    budget = node_budget(len(content))
    documents = load_yaml_documents(content, max_nodes=budget, source_name=source_name)
    # One budget for the whole stream; each document is a top-level value of its own
    return _copy_plain(documents, max_nodes=budget, max_depth=MAX_INPUT_DEPTH)


def load_yaml_documents(
    content: str,
    *,
    max_nodes: int | None = None,
    source_name: str | None = None,
) -> list[Any]:
    """Load every document of a YAML stream, without the empty ones.

    The result is what the loader built: its mappings have text keys already, but it
    can still share objects between aliases, hold dates and so on. Pass it through
    ``to_plain_tree`` before walking it, or call ``load_yaml``, which does both.

    Args:
        content: The YAML text.
        max_nodes: The budget for merge keys; see ``CloudFormationLoader``.
        source_name: What error messages call the input; normally the file name.

    Raises:
        MalformedInputError: The text is not valid YAML, uses a tag that is not an
            allowlisted CloudFormation tag, holds an integer written with more than
            ``MAX_INTEGER_LENGTH`` characters, or declares a ``%TAG`` prefix of more
            than ``MAX_TAG_PREFIX_LENGTH`` characters.
        ParseError: The text is nested too deeply to load, or its merge keys copy more
            pairs than the budget allows.
    """
    try:
        # The reader checks the whole text for characters YAML does not allow as soon
        # as the loader is made, so that belongs inside this try block as well
        loader = CloudFormationLoader(content, max_nodes=max_nodes, source_name=source_name)
        try:
            documents: list[Any] = []
            # types-PyYAML leaves check_data without annotations
            while loader.check_data():  # type: ignore[no-untyped-call]
                document = loader.get_data()
                if document is not None:
                    documents.append(document)
            return documents
        finally:
            loader.dispose()
    except RecursionError as e:
        raise ParseError("YAML input is nested too deeply to load") from e
    except yaml.reader.ReaderError as e:
        if source_name:
            # Raised before the loader could be given its name
            e.name = source_name
        raise MalformedInputError(f"Invalid YAML: {e}") from e
    except (yaml.YAMLError, ValueError, OverflowError) as e:
        # PyYAML lets a ValueError through for a scalar that looks like a timestamp or
        # an integer but is not a valid one, such as 2012-13-45, and an OverflowError
        # for a number in base 60 with a fraction that is too large for a float
        raise MalformedInputError(f"Invalid YAML: {e}") from e


# -- JSON text inside the input ------------------------------------------------------------


def load_json_text(
    text: str,
    *,
    object_pairs_hook: Callable[[list[tuple[str, Any]]], Any] | None = None,
) -> Any:
    """Decode JSON text that the input holds as a string, as a plain tree.

    A policy document given as a string, the ``jsonencode`` result a Terraform plan
    records, and an MCP client config are JSON inside the input, read only after the
    file itself was loaded. Their escapes are decoded here, so this is where a ``\\u``
    escape can first become a lone surrogate. The result goes through ``to_plain_tree``
    under the node budget for the length of ``text``, as a file does: every check of
    the first load applies to the second.

    Args:
        text: The JSON text.
        object_pairs_hook: Passed to ``json.loads``; an exception it raises propagates
            unchanged.

    Raises:
        MalformedInputError: The text is not valid JSON, or holds an integer too long
            for Python to convert.
        ParseError: The text is nested too deeply, holds more values than its node
            budget allows, or holds a lone surrogate.
    """
    try:
        data = json.loads(text, object_pairs_hook=object_pairs_hook)
    except RecursionError as e:
        raise ParseError("JSON text is nested too deeply to load") from e
    except ValueError as e:
        # json.JSONDecodeError, or an integer literal too long for Python to convert
        raise MalformedInputError(f"Invalid JSON: {e}") from e
    return to_plain_tree(data, max_nodes=node_budget(len(text)))


# -- Plain tree ----------------------------------------------------------------------------


def to_plain_tree(
    data: object,
    *,
    max_nodes: int,
    max_depth: int = MAX_INPUT_DEPTH,
) -> Any:
    """Copy loaded YAML or JSON data into a plain tree.

    The copy holds only ``dict`` (with ``str`` keys), ``list``, ``str``, ``int``,
    ``float``, ``bool`` and ``None``, and no container appears in it twice, so code that
    walks it needs no limits of its own. What JSON cannot express is written the way a
    JSON twin of the document would hold it:

    - a date or timestamp becomes its ISO 8601 text (PyYAML turns an unquoted
      ``2012-10-17`` into a ``datetime.date``);
    - a mapping key that is not a string becomes the text JSON would use for it;
    - a ``!!binary`` value becomes its base64 text, and a ``!!set`` a sorted list.

    Integers are left as they are.

    A surrogate pair that YAML escapes write as two halves is joined into its one
    character, as the JSON decoder does it. Text that is not Unicode is refused: a lone
    surrogate (``\\ud800``), which a JSON escape or a YAML escape can write and no UTF-8
    file can hold. Python carries it in a
    ``str`` and fails on it the first time the text is encoded, wherever that is, so it
    is refused here, in a key or in a value, before anything reads it. Replacing it
    would make two names that differ only in it one name, and the later would hide the
    earlier.

    The walk is iterative, so its depth is not bounded by the interpreter's recursion
    limit, and it counts every value it reaches, including each further visit to the
    target of an alias. That is what stops an alias bomb: its values are few in memory
    and many only when walked.

    Raises:
        ParseError: The data holds more than ``max_nodes`` values, is nested more than
            ``max_depth`` levels deep, contains itself, holds a value of a type that
            neither loader produces, or holds text with a lone surrogate.
    """
    return _copy_plain((data,), max_nodes=max_nodes, max_depth=max_depth)[0]


def _copy_plain(values: Iterable[object], *, max_nodes: int, max_depth: int) -> list[Any]:
    """Copy each of ``values`` as ``to_plain_tree`` describes, under one node budget.

    Each value is a top-level value: the list that is returned costs the input neither
    a value of its budget nor a level of nesting.
    """
    result: list[Any] = []
    # One frame per container being copied: what is left of the source container, the
    # copy being filled, and the source's id(). The first frame holds the top-level values.
    stack: list[tuple[Iterator[Any], Any, int]] = [(iter(values), result, 0)]
    # id() of every source container between the top-level value and the current one. A
    # container that turns up again while it is still open contains itself. Sharing
    # without a cycle is fine, and each visit gets its own copy.
    open_ids: set[int] = set()
    nodes = 0

    while stack:
        children, copy, source_id = stack[-1]
        is_mapping = copy.__class__ is dict
        for child in children:
            if is_mapping:
                key, value = child
                if key.__class__ is not str:
                    key = _plain_key(key)
                key = _require_unicode(key)
            else:
                value = child

            nodes += 1
            if nodes > max_nodes:
                raise ParseError(
                    f"input holds more than {max_nodes:,} values once YAML aliases are "
                    f"followed, {_BUDGET_REASON}"
                )

            kind = value.__class__
            descend = False
            plain: Any
            if kind is str:
                plain = _require_unicode(value)
            elif kind is int or kind is bool or kind is float or value is None:
                plain = value
            else:
                opened = _open_container(value)
                if opened is None:
                    plain = _plain_scalar(value)
                else:
                    if len(stack) > max_depth:
                        raise ParseError(f"input is nested more than {max_depth} levels deep")
                    value_id = id(value)
                    if value_id in open_ids:
                        raise ParseError(
                            "input contains itself: a YAML alias refers to a value it is part of"
                        )
                    open_ids.add(value_id)
                    grandchildren, plain = opened
                    stack.append((grandchildren, plain, value_id))
                    descend = True

            if is_mapping:
                copy[key] = plain
            else:
                copy.append(plain)
            if descend:
                # Copy the content of the container just opened before the rest of this one
                break
        else:
            stack.pop()
            open_ids.discard(source_id)

    return result


def _require_unicode(text: str) -> str:
    """Return ``text`` with its surrogate pairs joined; refuse a lone surrogate.

    A surrogate pair is two code points that UTF-16 uses to write one character outside
    the Basic Multilingual Plane, and both JSON and YAML can write it as two ``\\u``
    escapes (``\\ud835\\udc00`` is U+1D400). Python's JSON decoder joins such a pair
    into the one character; PyYAML keeps the two halves. YAML 1.2 is a superset of JSON
    and a CloudFormation template written as JSON may be read through the YAML loader,
    so the pair is joined here and the same text gives the same tree on both paths.

    A high surrogate that no low one follows, a low one that no high one precedes, and
    a pair in the wrong order are lone surrogates; see ``to_plain_tree``.
    """
    if text.isascii():
        return text
    try:
        text.encode("utf-8")
        return text
    except UnicodeEncodeError:
        pass
    try:
        # UTF-16 writes a pair as the two halves, so decoding them back joins every
        # valid pair and fails on any surrogate that is not half of one
        return text.encode("utf-16-le", "surrogatepass").decode("utf-16-le")
    except UnicodeDecodeError as e:
        position = _first_lone_surrogate(text)
        raise ParseError(
            f"input holds text that is not valid Unicode: a lone surrogate "
            f"(U+{ord(text[position]):04X}) in {text[:position][-40:]!r}..."
        ) from e


def _first_lone_surrogate(text: str) -> int:
    """The index of the first surrogate in ``text`` that is not half of a valid pair."""
    position = 0
    length = len(text)
    while position < length:
        code = ord(text[position])
        if 0xD800 <= code <= 0xDBFF and position + 1 < length:
            if 0xDC00 <= ord(text[position + 1]) <= 0xDFFF:
                position += 2
                continue
        if 0xD800 <= code <= 0xDFFF:
            return position
        position += 1
    raise AssertionError("text has no lone surrogate")


def _open_container(value: object) -> tuple[Iterator[Any], dict[str, Any] | list[Any]] | None:
    """Return an iterator over a container's content and an empty copy to fill.

    Returns None for a value that is not a container.
    """
    if isinstance(value, dict):
        return iter(value.items()), {}
    if isinstance(value, (list, tuple)):
        # PyYAML builds tuples for the pairs of !!omap and !!pairs
        return iter(value), []
    if isinstance(value, (set, frozenset)):
        # A !!set has no order; sort it so that two runs give the same list
        return iter(sorted(value, key=_set_order)), []
    return None


def _set_order(member: object) -> tuple[str, str]:
    return type(member).__name__, str(member)


def _plain_scalar(value: object) -> str:
    """Return the text for a scalar that JSON cannot express."""
    # datetime is a subclass of date, and both print ISO 8601 text
    if isinstance(value, datetime.date):
        return value.isoformat()
    if isinstance(value, bytes):
        return base64.b64encode(value).decode("ascii")
    raise ParseError(f"input holds a value of unsupported type {type(value).__name__}")


def _plain_key(key: object) -> str:
    """Return the text JSON would use for a mapping key that is not a string.

    Two keys that end up with the same text, such as ``1`` and ``"1"``, leave one entry;
    the later one wins, as it does for a key that YAML input repeats.
    """
    if key is None:
        return "null"
    if key is True:
        return "true"
    if key is False:
        return "false"
    if isinstance(key, (int, float)):
        return repr(key)
    return _plain_scalar(key)
