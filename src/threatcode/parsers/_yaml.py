"""YAML loading shared by the parsers.

``CfnSafeLoader`` is a safe loader: it never constructs Python objects, so a
``!!python/object`` tag is rejected like it is by ``yaml.safe_load``. On top of that it
reads the CloudFormation short-form intrinsics (``!Ref``, ``!GetAtt``, ``!Sub`` and the
rest) and returns the long form a JSON template spells out, so every later stage sees one
shape. The extra tags are harmless for other YAML because they only apply to local tags,
which plain Kubernetes manifests do not use.

``load_yaml_documents`` can also return, for every document, an index from JSON pointer to
the line where that mapping key or sequence item starts, for source locations.

The loader keeps the cost of a load in proportion to the size of the text. Four things in
YAML cost more than that in PyYAML, and each has a guard here:

- Merge keys (``<<``). PyYAML copies the pairs of every merged mapping while it loads, so a
  chain of mappings that each merge the one before twice doubles at every level: up to
  PyYAML 6.0.3, which ``pyproject.toml`` admits, 876 bytes took 9 seconds and 940 MB.
  ``CfnSafeLoader.flatten_mapping`` resolves merges itself and charges every copied pair
  against the node budget for the length of the text. It also gives a merge one meaning on
  every PyYAML: 6.0.4 changed which of two merged mappings wins a key they share, and this
  keeps the YAML merge key specification (the first one listed wins).
- Mapping keys and ``!!set`` members that are not text. The hash of an integer is the
  integer modulo ``2**61 - 1``, so the text can spell out any number of keys with one hash,
  and building the ``dict`` compares each with all before it: 2.2 MB of such keys took 24
  seconds. ``CfnSafeLoader.construct_mapping`` puts such a key in as the text JSON would
  use for it, the way the JSON every one of these formats becomes (a CloudFormation
  template, a Kubernetes object, Helm values) holds it, and a ``!!set`` loads as the sorted
  list of its members.
- Long integers. Python converts the text of an integer in time quadratic in its length,
  and PyYAML adds a base-60 integer (``1:30:00`` is 5400) up part by part: 200 KB took 5
  seconds. An integer written with more than ``MAX_INTEGER_LENGTH`` characters is refused.
- ``%TAG`` prefixes. The parser writes a handle's prefix out again in the tag of every node
  that uses the handle, so one long prefix and many short tagged nodes cost their product
  in memory: 188 KB took 940 MB. A prefix longer than ``MAX_TAG_PREFIX_LENGTH`` is refused
  before the text reaches the parser.

Text that is not Unicode is refused too: a surrogate code point, which only an escape can
write. libyaml refuses such an escape already; the pure Python loader would build it into a
``str`` that fails the first time it is encoded (a resource address is hashed as UTF-8).
"""

from __future__ import annotations

import re
from collections.abc import Hashable
from typing import TYPE_CHECKING, Any, Final, Literal, overload

import yaml
from yaml.constructor import ConstructorError

from threatcode.exceptions import ParseError
from threatcode.parsers.loading import node_budget, plain_key, set_order

if TYPE_CHECKING:
    _LoaderBase = yaml.SafeLoader
else:
    # libyaml is several times faster than the pure Python loader when it is installed.
    _LoaderBase = getattr(yaml, "CSafeLoader", yaml.SafeLoader)


def _long_form_key(tag_suffix: str) -> str:
    """Return the long-form key for a short-form tag name (``Ref`` stays ``Ref``)."""
    if tag_suffix in ("Ref", "Condition"):
        return tag_suffix
    return f"Fn::{tag_suffix}"


def _construct_by_kind(loader: Any, node: yaml.Node) -> Any:
    """Construct a tagged node's value from its kind, building nested tags as well."""
    if isinstance(node, yaml.ScalarNode):
        return loader.construct_scalar(node)
    if isinstance(node, yaml.SequenceNode):
        return loader.construct_sequence(node, deep=True)
    if isinstance(node, yaml.MappingNode):
        return loader.construct_mapping(node, deep=True)
    kind = type(node).__name__
    raise ConstructorError(None, None, f"unexpected YAML node {kind}", node.start_mark)


def _construct_cfn_tag(loader: Any, tag_suffix: str, node: yaml.Node) -> Any:
    """Turn ``!Name value`` into ``{"Fn::Name": value}`` (``!Ref`` and ``!Condition`` bare)."""
    value = _construct_by_kind(loader, node)
    if tag_suffix == "GetAtt" and isinstance(value, str):
        # '!GetAtt Resource.Attribute' splits on the first dot only: the attribute itself
        # may contain dots (Endpoint.Address), the logical id cannot.
        value = value.split(".", 1)
    return {_long_form_key(tag_suffix): value}


def _construct_timestamp_as_str(loader: Any, node: yaml.ScalarNode) -> str:
    """Keep YAML 1.1 timestamps as the text that was written.

    ``AWSTemplateFormatVersion: 2010-09-09`` and an unquoted IAM ``Version: 2012-10-17``
    would otherwise load as ``datetime.date``, which JSON output cannot serialize and no
    rule can compare with a string.
    """
    return str(loader.construct_scalar(node))


# The longest text of an integer that the loader converts, sign, prefix and underscores
# included. At 1,000 characters a conversion costs less than reading the text did, so
# integers, however many, add time in proportion to the size of the input. Real input is
# far below it: a 64-bit integer takes 20 characters, an AWS account id 12.
MAX_INTEGER_LENGTH: Final = 1_000

# The longest prefix that a %TAG directive may give a tag handle. No standard tag the loader
# accepts is longer (the longest, ``tag:yaml.org,2002:timestamp``, has 27 characters), and a
# local tag is the short form of a CloudFormation function, whose names are far shorter. So
# a longer prefix only makes tags that are refused or that name no function, and the
# prefixes real documents declare, such as ``tag:example.com,2000:app/``, are well below it.
MAX_TAG_PREFIX_LENGTH: Final = 64

_MERGE_TAG: Final = "tag:yaml.org,2002:merge"
_VALUE_TAG: Final = "tag:yaml.org,2002:value"
_STR_TAG: Final = "tag:yaml.org,2002:str"
_SURROGATE: Final = re.compile("[\ud800-\udfff]")


class MergeBudgetLoader(_LoaderBase):
    """Safe YAML loader that resolves merge keys (``<<``) itself, under a budget.

    This is the one thing it does differently from ``yaml.SafeLoader``; see the module
    docstring. ``CfnSafeLoader`` builds on it for input, and a file ThreatCode is
    configured with can be read with it to get the same merges without the input rules.

    Args:
        stream: The YAML text.
        max_merged_pairs: The most key-value pairs that merge keys may copy into mappings
            over the whole stream. The default is the node budget for the length of the text.
    """

    def __init__(self, stream: str, *, max_merged_pairs: int | None = None) -> None:
        super().__init__(stream)
        self._max_merged_pairs = (
            node_budget(len(stream)) if max_merged_pairs is None else max_merged_pairs
        )
        self._merged_pairs = 0

    def flatten_mapping(self, node: yaml.MappingNode) -> None:
        """Resolve the merge keys (``<<``) of a mapping node, under the budget.

        A merge copies the pairs of the merged mappings in front of the mapping's own
        pairs, so its own keys win and, between merged mappings, the first one listed
        wins; of two merge keys in one mapping the later one wins. That is what
        ``SafeConstructor.flatten_mapping``, which this replaces, gave up to PyYAML 6.0.3,
        with two differences in how it gets there: every pair a merge copies is charged
        against the budget before it is copied, and the merge keys are taken out in one
        pass instead of being deleted one by one from the middle of the pair list.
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
            if isinstance(value_node, yaml.SequenceNode):
                groups = [self._pairs_to_merge(node, sub, "a mapping") for sub in value_node.value]
                # Later pairs win when the mapping is built, so the first mapping listed
                # goes last
                for group in reversed(groups):
                    merged.extend(group)
            else:
                merged.extend(
                    self._pairs_to_merge(node, value_node, "a mapping or list of mappings")
                )
        node.value = merged + node.value

    def _pairs_to_merge(
        self, node: yaml.MappingNode, source: yaml.Node, expected: str
    ) -> list[tuple[yaml.Node, yaml.Node]]:
        """Return the pairs of a merged mapping, charged against the budget.

        ``expected`` names what the merge key needs where ``source`` is, for the error
        when ``source`` is not a mapping.
        """
        if not isinstance(source, yaml.MappingNode):
            raise ConstructorError(
                "while constructing a mapping",
                node.start_mark,
                f"expected {expected} for merging, but found {_node_kind(source)}",
                source.start_mark,
            )
        self.flatten_mapping(source)
        pairs: list[tuple[yaml.Node, yaml.Node]] = source.value
        self._merged_pairs += len(pairs)
        if self._merged_pairs > self._max_merged_pairs:
            raise ConstructorError(
                None,
                None,
                f"merge keys copy more than {self._max_merged_pairs:,} key-value pairs, "
                "the limit that guards against merge bombs",
                source.start_mark,
            )
        return pairs


class CfnSafeLoader(MergeBudgetLoader):
    """Safe YAML loader for input: CloudFormation short-form intrinsics, and the guards.

    On top of ``MergeBudgetLoader`` it reads the short-form intrinsics, builds text keys,
    and refuses long integers and surrogates; see the module docstring. The constructors
    are registered on this class alone, so ``MergeBudgetLoader`` keeps those of
    ``yaml.SafeLoader``.
    """

    def construct_mapping(self, node: yaml.Node, deep: bool = False) -> dict[Hashable, Any]:
        """Build a mapping whose keys are text.

        A key that is not a string goes in as the text JSON would use for it (``1`` as
        ``"1"``, ``true`` as ``"true"``), so no number the input chose is ever hashed.
        Keys with the same text are one key, and the last one written wins.
        """
        if not isinstance(node, yaml.MappingNode):
            raise ConstructorError(
                None,
                None,
                f"expected a mapping node, but found {_node_kind(node)}",
                node.start_mark,
            )
        self.flatten_mapping(node)
        mapping: dict[Hashable, Any] = {}
        for key_node, value_node in node.value:
            key = self.construct_object(key_node, deep=deep)
            if key.__class__ is not str:
                key = plain_key(_hashable(key, node, key_node))
            mapping[key] = self.construct_object(value_node, deep=deep)
        return mapping

    def construct_scalar(self, node: yaml.ScalarNode | yaml.MappingNode) -> Any:
        """Build a scalar's text, and refuse text that holds a surrogate code point."""
        value = super().construct_scalar(node)
        if isinstance(value, str) and not value.isascii():
            found = _SURROGATE.search(value)
            if found is not None:
                raise ConstructorError(
                    None,
                    None,
                    "text that is not valid Unicode: a surrogate code point "
                    f"(U+{ord(found.group()):04X})",
                    node.start_mark,
                )
        return value


def _node_kind(node: yaml.Node) -> str:
    """Name the kind of a node that was found where another kind is needed."""
    if isinstance(node, yaml.ScalarNode):
        return "a scalar"
    return "a sequence" if isinstance(node, yaml.SequenceNode) else "a mapping"


def _hashable(key: object, node: yaml.Node, key_node: yaml.Node) -> object:
    """Return a mapping key or set member, or refuse it as PyYAML does when it is a container."""
    if not isinstance(key, Hashable):
        raise ConstructorError(
            "while constructing a mapping",
            node.start_mark,
            "found unhashable key",
            key_node.start_mark,
        )
    return key


def _construct_set(loader: CfnSafeLoader, node: yaml.Node) -> list[Any]:
    """Build a ``!!set`` as the sorted list of its members.

    PyYAML builds a ``set``, which hashes its members like a ``dict`` hashes its keys, so
    members written to share one hash value would cost quadratic time. The members are told
    apart by their type and text instead, and sorted by them, so two loads give one list.
    """
    if not isinstance(node, yaml.MappingNode):
        raise ConstructorError(
            None, None, f"expected a mapping node, but found {_node_kind(node)}", node.start_mark
        )
    loader.flatten_mapping(node)
    members: dict[tuple[str, str], Any] = {}
    for key_node, value_node in node.value:
        member = _hashable(loader.construct_object(key_node), node, key_node)
        # The value of a set entry is null and is dropped, but it is built, so that what
        # is wrong with it is still an error
        loader.construct_object(value_node)
        members.setdefault(set_order(member), member)
    return [members[order] for order in sorted(members)]


def _construct_int(loader: CfnSafeLoader, node: yaml.Node) -> int:
    """Build an integer, unless its text is longer than ``MAX_INTEGER_LENGTH``."""
    if not isinstance(node, yaml.ScalarNode):
        raise ConstructorError(
            None, None, f"expected a scalar node, but found {_node_kind(node)}", node.start_mark
        )
    if len(node.value) > MAX_INTEGER_LENGTH:
        raise ConstructorError(
            None,
            None,
            f"an integer written with {len(node.value):,} characters; the loader accepts "
            f"integers of up to {MAX_INTEGER_LENGTH:,} characters",
            node.start_mark,
        )
    value: int = loader.construct_yaml_int(node)
    return value


CfnSafeLoader.add_multi_constructor("!", _construct_cfn_tag)
CfnSafeLoader.add_constructor("tag:yaml.org,2002:timestamp", _construct_timestamp_as_str)
CfnSafeLoader.add_constructor("tag:yaml.org,2002:int", _construct_int)
CfnSafeLoader.add_constructor("tag:yaml.org,2002:set", _construct_set)


def _describe_yaml_error(exc: yaml.YAMLError, source: str) -> str:
    """Build a one-line message with the file, the line and the problem."""
    mark = getattr(exc, "problem_mark", None)
    problem = getattr(exc, "problem", None) or str(exc)
    problem = str(problem).strip().splitlines()[0] if str(problem).strip() else "syntax error"
    if mark is not None:
        return f"Invalid YAML in {source}, line {mark.line + 1}: {problem}"
    return f"Invalid YAML in {source}: {problem}"


def _pointer_token(token: str) -> str:
    """Escape a key for a JSON pointer (RFC 6901)."""
    return token.replace("~", "~0").replace("/", "~1")


def _wrapper_key(tag: str) -> str | None:
    """Return the long-form key a short-form tagged collection was wrapped under."""
    if tag.startswith("!") and not tag.startswith("!!") and len(tag) > 1:
        return _long_form_key(tag[1:])
    return None


def _build_line_index(root: yaml.Node) -> dict[str, int]:
    """Map JSON pointers to 1-based line numbers for every key and item under ``root``.

    The pointers follow the constructed value, so a short-form tagged collection such as
    ``!Join [",", [a, b]]`` is indexed under ``/Fn::Join/0``. A node reached through an
    alias keeps the line of its first occurrence, which also bounds the walk.
    """
    index: dict[str, int] = {"": root.start_mark.line + 1}
    seen: set[int] = set()
    stack: list[tuple[yaml.Node, str]] = [(root, "")]
    while stack:
        node, pointer = stack.pop()
        if id(node) in seen:
            continue
        seen.add(id(node))
        if isinstance(node, yaml.ScalarNode):
            continue
        wrapper = _wrapper_key(node.tag)
        if wrapper is not None:
            pointer = f"{pointer}/{_pointer_token(wrapper)}"
            index.setdefault(pointer, node.start_mark.line + 1)
        children: list[tuple[yaml.Node, str]] = []
        if isinstance(node, yaml.SequenceNode):
            for position, item in enumerate(node.value):
                child_pointer = f"{pointer}/{position}"
                index.setdefault(child_pointer, item.start_mark.line + 1)
                children.append((item, child_pointer))
        elif isinstance(node, yaml.MappingNode):
            for key_node, value_node in node.value:
                if not isinstance(key_node, yaml.ScalarNode):
                    continue
                child_pointer = f"{pointer}/{_pointer_token(str(key_node.value))}"
                index[child_pointer] = key_node.start_mark.line + 1
                children.append((value_node, child_pointer))
        # Push in reverse so nodes are visited in document order and the first
        # occurrence of an aliased node is the one that is recorded.
        stack.extend(reversed(children))
    return index


# libyaml composes flow collections recursively in C, so a document like "[[[[...]]]]"
# a few thousand levels deep overflows the native stack and kills the process before Python
# can raise RecursionError. Real manifests and templates nest flow collections a handful of
# levels, so anything past this depth is rejected before the text reaches the loader.
MAX_FLOW_DEPTH = 256


def _check_flow_depth(text: str, source: str) -> None:
    """Raise ParseError when brackets nest deeper than ``MAX_FLOW_DEPTH``.

    Every bracket counts, including those inside quoted scalars and comments. Skipping quoted
    text would let a stray apostrophe in a plain scalar hide the nesting that follows it, and
    no real document puts hundreds of unclosed brackets inside a string.
    """
    if text.count("[") + text.count("{") <= MAX_FLOW_DEPTH:
        return
    depth = 0
    for ch in text:
        if ch in "[{":
            depth += 1
            if depth > MAX_FLOW_DEPTH:
                raise ParseError(
                    f"Invalid YAML in {source}: flow collections nest deeper than "
                    f"{MAX_FLOW_DEPTH} levels"
                )
        elif ch in "]}" and depth:
            depth -= 1


# Block collections recurse in the composer the same way flow collections do, one native call
# per level. On Windows the main thread's stack is small enough that a few thousand levels of
# indentation overflow it before Python can raise RecursionError, so block nesting gets the
# same ceiling. Real manifests nest block collections a few dozen levels at most.
MAX_BLOCK_DEPTH = 256


def _check_block_depth(text: str, source: str) -> None:
    """Raise ParseError when indentation nests block collections deeper than ``MAX_BLOCK_DEPTH``.

    Each line that is not blank or a comment closes every open level indented at least as far
    and opens one level at its own indent; every ``- `` that starts a compact nested sequence
    on the line opens one more. A literal block scalar keeps one indent for its body, so it
    adds a single level however long it is.
    """
    indents: list[int] = []
    for line in text.splitlines():
        content = line.lstrip(" ")
        if not content or content.startswith("#"):
            continue
        indent = len(line) - len(content)
        while indents and indents[-1] >= indent:
            indents.pop()
        indents.append(indent)
        dashes = 0
        while content.startswith("- ") or content == "-":
            dashes += 1
            content = content[2:].lstrip(" ")
        if len(indents) + max(dashes - 1, 0) > MAX_BLOCK_DEPTH:
            raise ParseError(
                f"Invalid YAML in {source}: block collections nest deeper than "
                f"{MAX_BLOCK_DEPTH} levels"
            )


# The line breaks of the YAML reader, libyaml's and PyYAML's alike: CR LF is one break, and a
# lone CR, LF, NEL, LS or PS is one each. A directive is read after any of them, or at the
# start of the text, where the reader skips a byte order mark first. ``\S`` stops at each.
_LINE_BREAK = re.compile(r"\r\n?|[\n\x85\u2028\u2029]")
_TAG_DIRECTIVE = re.compile(r"(?:\A\ufeff?|(?<=[\r\n\x85\u2028\u2029]))%TAG[ \t]+\S+[ \t]+(\S+)")


def _check_tag_prefixes(text: str, source: str) -> None:
    """Raise ParseError when a ``%TAG`` directive gives a prefix of more than 64 characters.

    This reads the text, not the parser's events, because libyaml joins the prefix to the
    tags of the nodes inside the parser, where no Python code runs. A directive is a line
    that starts with ``%TAG``. The other lines that can start so continue a quoted or a
    plain scalar; they are counted too, and refused only if they also have a prefix that
    long. A line of a block scalar is indented, or else it ends the scalar and the reader
    takes it for a directive itself.
    """
    if "%TAG" not in text:
        return
    for found in _TAG_DIRECTIVE.finditer(text):
        prefix = found.group(1)
        if len(prefix) > MAX_TAG_PREFIX_LENGTH:
            line = len(_LINE_BREAK.findall(text, 0, found.start())) + 1
            raise ParseError(
                f"Invalid YAML in {source}, line {line}: a %TAG prefix of {len(prefix):,} "
                f"characters; the loader accepts prefixes of up to {MAX_TAG_PREFIX_LENGTH} "
                "characters"
            )


@overload
def load_yaml_documents(
    text: str, with_lines: Literal[False] = False, *, source: str = ...
) -> list[Any]: ...


@overload
def load_yaml_documents(
    text: str, with_lines: Literal[True], *, source: str = ...
) -> tuple[list[Any], list[dict[str, int]]]: ...


def load_yaml_documents(
    text: str, with_lines: bool = False, *, source: str = "<input>"
) -> list[Any] | tuple[list[Any], list[dict[str, int]]]:
    """Load every non-empty YAML document in ``text``.

    Args:
        text: YAML text, possibly with several ``---`` separated documents.
        with_lines: Also return one ``{json-pointer: start line}`` index per document,
            covering every mapping key and sequence item.
        source: File name to put in error messages.

    Returns:
        The documents, or ``(documents, line_indexes)`` when ``with_lines`` is set. An
        empty document (``---`` followed by nothing) is dropped from both lists.

    Raises:
        ParseError: The text is not valid YAML or uses a tag that is not allowed. The
            message names the source, the line and the problem.
    """
    _check_flow_depth(text, source)
    _check_block_depth(text, source)
    _check_tag_prefixes(text, source)
    documents: list[Any] = []
    indexes: list[dict[str, int]] = []
    loader = CfnSafeLoader(text)
    try:
        while loader.check_node():
            node = loader.get_node()
            if node is None:
                break
            document = loader.construct_document(node)
            if document is None:
                continue
            documents.append(document)
            if with_lines:
                indexes.append(_build_line_index(node))
    except yaml.YAMLError as exc:
        raise ParseError(_describe_yaml_error(exc, source)) from exc
    except RecursionError as exc:
        raise ParseError(f"Invalid YAML in {source}: nesting is too deep") from exc
    finally:
        loader.dispose()
    if with_lines:
        return documents, indexes
    return documents
