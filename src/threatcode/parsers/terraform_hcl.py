"""Terraform HCL fallback parser for raw .tf files.

HCL expressions are not evaluated. A value is known only when the file shows that it is
a plain literal; everything else is unknown in the resolved properties of the resource,
with the reason "raw .tf files are not evaluated, scan the plan JSON instead". That
covers every reference (``aws_iam_role.app.arn``), function call (``jsonencode(...)``),
operator, conditional, heredoc and string with an interpolation in it, and so every IAM
policy that is not one quoted string. No reference between resources is followed, so
``references`` and ``dependencies`` stay empty; a plan JSON carries both.

How a literal is told from an expression. The dict that python-hcl2 returns does not
show it. Its transformer (``hcl2.transformer.DictTransformer``, read for 4.3.5) writes
an expression as text and then takes the first and the last character off whatever
starts and ends with a quote, so ``acl = "prod" == var.env ? "private" : "public-read"``
arrives as the string ``prod" == var.env ? "private" : "public-read``, a heredoc
arrives as its body without the line end that Terraform keeps, and a quoted string
keeps its backslash escapes as written (``\"`` stays two characters). The parse tree
does show it: a quoted string is one token of the type ``STRING_LIT``, and it reaches
the transformer as that token, while every other expression has become ordinary text
by then. ``parse_file`` therefore transforms the tree a second time with a transformer
that keeps what the tokens prove (``_proving_transformer``), and a value is known only
when

- it is a ``STRING_LIT`` token, also in parentheses, with no interpolation or directive
  in it and with no other backslash escape than HCL defines. Its text is the token
  with the escapes decoded as HCL decodes them, and with the two escaped openers
  written out;
- it is a number literal or ``true`` or ``false``, which the transformer returns as
  ``int``, ``float`` and ``bool`` and makes from nothing else;
- it is a list or an object constructor of such values. An object with a key that is
  an expression (``(var.key) = 1``), which the dict shows as if it were the name
  ``var.key``, is unknown as a whole.

``null`` is "not set", as Terraform reads it. ``parse``, which is given only the dict,
has no proof for any string: every string is then unknown. If python-hcl2 changes so
that the tree cannot be read this way, the same holds: nothing is known by default.

A ``dynamic "name"`` block generates ``name`` blocks from an expression, so how many
there are and what they hold is not in the file. The attribute ``name`` is then an open
list: the blocks written out are its items, and what the dynamic block adds is unknown.
``dynamic`` itself is not an attribute of the resource.

When the resolution budget runs out, what was not resolved is unknown with the reason
"budget", never absent, and the resource has ``truncated`` set.

A resource whose body is not a mapping, which python-hcl2 does not produce, cannot be
read: it is unknown as a whole with the reason "malformed_input", never a resource that
sets nothing, and ``metadata["resolution_gaps"]`` says so.
"""

from __future__ import annotations

import functools
import logging
from collections.abc import Mapping
from pathlib import Path
from typing import Any, Final

from threatcode.agentcore.normalize import (  # stream NORMALIZE
    Dialect,
    link_facts,
    normalize,
    resolved_without_facts,
)
from threatcode.exceptions import ParseError
from threatcode.ir._build import (
    MAX_VALUE_DEPTH,
    Complete,
    Proof,
    ResolutionBudget,
    Unknowns,
    absent,
    budget_for,
    closed_list,
    closed_map,
    known_scalar,
    open_list,
    open_map,
)
from threatcode.ir.values import (
    Gap,
    GapReason,
    ListValue,
    MapValue,
    Scalar,
    UnknownReason,
    Value,
)
from threatcode.parsers.base import BaseParser, ParsedOutput, ParsedResource

logger = logging.getLogger(__name__)

# An interpolation starts with a dollar sign and an opening brace, a template directive
# with a percent sign and an opening brace; doubling the first character escapes either
# one, and the escape stands for the two characters
_OPENERS: Final = ("$", "%")
# The backslash escapes of a quoted HCL string that stand for one character
_ESCAPES: Final = {"n": "\n", "r": "\r", "t": "\t", '"': '"', "\\": "\\"}
# \uNNNN and \UNNNNNNNN, by the number of hexadecimal digits that follow
_UNICODE_ESCAPES: Final = {"u": 4, "U": 8}
_COMPUTED_KEYS: Final = "an object with a key that is an expression"
_UNREADABLE_BODY: Final = "the body of the resource is not a mapping"
# The key under which python-hcl2 lists the dynamic blocks of a body, each as a mapping
# from the name of the blocks it generates to its for_each and content
_DYNAMIC: Final = "dynamic"


class LiteralString(str):
    """The content of one quoted string token, as the file writes it between the quotes.

    Only ``_proving_transformer`` makes one. A plain ``str`` in what python-hcl2 returns
    is text the transformer put together from an expression; see the module docstring.
    """

    __slots__ = ()


class ComputedKey(str):
    """A key of an object constructor that is an expression, as python-hcl2 writes it."""

    __slots__ = ()


class _Name(str):
    """An identifier, until it is used as an expression."""

    __slots__ = ()


class TerraformHCLParser(BaseParser):
    """Parse raw .tf files via python-hcl2 (fallback when plan JSON unavailable).

    ``parse_file`` reads the file with its parse tree, which shows which values are
    plain literals. ``parse`` takes the dict python-hcl2 returns, which does not: no
    string in it is known. See the module docstring.

    ``budget_limit`` replaces the resolution budget that is sized by the file, in units;
    see ``threatcode.ir.values``.
    """

    def __init__(self, budget_limit: int | None = None) -> None:
        self._budget_limit = budget_limit

    def parse(self, data: Any, source_path: str = "") -> ParsedOutput:
        if not isinstance(data, dict):
            raise ParseError("HCL parse result must be a dict")
        return self._extract_resources(data, None, source_path)

    def parse_file(self, path: Path) -> ParsedOutput:
        try:
            import hcl2
        except ImportError as e:
            raise ParseError("python-hcl2 required: pip install python-hcl2") from e

        try:
            # utf-8-sig drops a byte order mark, which some editors, mostly on Windows,
            # put in front of UTF-8 text. It is not part of the file, and HCL has no
            # token for it.
            with open(path, encoding="utf-8-sig") as f:
                text = f.read()
            data, proven = _load_with_proof(hcl2, text)
        except Exception as e:
            raise ParseError(f"Failed to parse HCL file {path}: {e}") from e

        return self._extract_resources(data, proven, str(path))

    def _extract_resources(
        self, data: dict[str, Any], proven: object, source_path: str
    ) -> ParsedOutput:
        """Build the resources of ``data``, the dict python-hcl2 returns.

        ``proven`` is the same file transformed so that it shows its literals; None
        when there is no such proof.
        """
        resources: list[ParsedResource] = []
        malformed: list[str] = []
        budget = budget_for(data, self._budget_limit)
        proven_blocks = proven.get("resource") if isinstance(proven, Mapping) else None

        for index, block in enumerate(data.get("resource", [])):
            if not isinstance(block, dict):
                continue
            proven_block = _member(proven_blocks, index)
            for rtype, instances in block.items():
                if not isinstance(instances, dict):
                    continue
                proven_instances = _member(proven_block, rtype)
                for name, config in instances.items():
                    unknowns = Unknowns(f"{rtype}.{name}")
                    if isinstance(config, dict):
                        props = config
                        shown = _member(proven_instances, name)
                        # Without the proof nothing is a literal: the dict is resolved
                        # as it is, where every string is plain text
                        resolved = resolve_hcl_properties(
                            shown if isinstance(shown, Mapping) else props, budget, unknowns
                        )
                    else:
                        props = {}
                        resolved = unknowns.whole(UnknownReason.MALFORMED_INPUT, _UNREADABLE_BODY)
                        malformed.append(f"{rtype}.{name}")
                    # stream NORMALIZE: the derived facts of an AgentCore resource; every
                    # other resource passes through unchanged. A _tc of the input is no
                    # attribute, so nothing resolved from it is kept
                    resolved = resolved_without_facts(resolved)
                    normalized = normalize(Dialect.TERRAFORM, rtype, props, resolved)
                    resources.append(
                        ParsedResource(
                            resource_type=normalized.resource_type or rtype,
                            address=f"{rtype}.{name}",
                            name=name,
                            provider=_infer_provider(rtype),
                            properties=normalized.properties,
                            source_location=source_path,
                            resolved=resolved,
                            truncated=budget.exhausted,
                        )
                    )

        metadata: dict[str, Any] = dict(budget.as_metadata())
        # stream NORMALIZE: the facts that need other resources of the file
        gaps: list[Gap] = link_facts(resources)
        if malformed:
            logger.warning(
                "%s: the bodies of %d resource(s) are not a mapping (the first is %s); they "
                "are reported as unknown and as not evaluable",
                source_path or "The Terraform file",
                len(malformed),
                malformed[0],
            )
            gaps.append(
                Gap(
                    GapReason.PROPERTIES_NOT_READABLE,
                    f"the bodies of {len(malformed)} of {len(resources)} resources are not a "
                    f"mapping (the first is {malformed[0]}): they cannot be read, so these "
                    "resources are reported as unknown, not as resources that set nothing",
                    detail=malformed[0],
                    count=len(malformed),
                )
            )
        if gaps:
            metadata["resolution_gaps"] = [gap.sentence for gap in gaps]
        if budget.exhausted:
            metadata["resolution_truncated"] = True
        return ParsedOutput(
            resources=resources,
            source_path=source_path,
            format_type="terraform_hcl",
            metadata=metadata,
            gaps=gaps,
        )


def _member(container: object, key: object) -> object:
    """``container[key]`` of what the proving transformer returned; None if it is not there."""
    if isinstance(container, Mapping):
        return container.get(key)
    if isinstance(container, list) and isinstance(key, int) and key < len(container):
        return container[key]
    return None


def _load_with_proof(hcl2: Any, text: str) -> tuple[dict[str, Any], object]:
    """Read HCL text as ``hcl2.loads`` does, and a second time so that literals show.

    The first result is exactly what ``hcl2.loads`` returns. The second is None when
    this version of python-hcl2 cannot be read for what its tokens prove, in which case
    no string is known.
    """
    try:
        from hcl2.parser import hcl2 as parser
        from hcl2.transformer import DictTransformer

        proving = _proving_transformer()
    except Exception:
        data = hcl2.loads(text)
        return (data if isinstance(data, dict) else {}), None
    # As hcl2.loads does it: the grammar needs a line end after the last block
    tree = parser.parse(text + "\n")
    data = DictTransformer().transform(tree)
    try:
        proven: object = proving().transform(tree)
    except Exception:
        logger.debug("The literals of an HCL file could not be told from its expressions")
        proven = None
    return (data if isinstance(data, dict) else {}), proven


@functools.lru_cache(maxsize=1)
def _proving_transformer() -> Any:
    """python-hcl2's transformer, changed to keep what the tokens prove about literals.

    The result has the shape ``hcl2.loads`` gives. A value that is one quoted string
    token is a ``LiteralString``, and a key of an object constructor that is an
    expression is a ``ComputedKey``. Every other string is a plain ``str``, which is
    how python-hcl2 writes an expression. See the module docstring for why the dict of
    ``hcl2.loads`` cannot be used for this.
    """
    from hcl2.transformer import DictTransformer
    from lark import Token

    def is_string_token(value: object) -> bool:
        return isinstance(value, Token) and value.type == "STRING_LIT"

    class ProvingTransformer(DictTransformer):
        def identifier(self, value: Any) -> Any:
            return _Name(str(value[0]))

        def expr_term(self, args: list[Any]) -> Any:
            # A name that is used as an expression is a reference, also in parentheses:
            # only a name that never was an expression is a bare name (the key of an
            # object constructor)
            result = super().expr_term(args)
            return str(result) if type(result) is _Name else result

        def to_string_dollar(self, value: Any) -> Any:
            # Where python-hcl2 takes the quotes off a value. Only a token is a quoted
            # string; text that merely starts and ends with a quote is an expression
            if is_string_token(value):
                return LiteralString(str(value)[1:-1])
            return super().to_string_dollar(value)

        def object_elem(self, args: list[Any]) -> dict[str, Any]:
            key = args[0]
            name: str
            if type(key) is _Name:
                name = str(key)
            elif is_string_token(key) and (text := _literal_text(str(key)[1:-1])) is not None:
                name = text
            else:
                name = ComputedKey(str(self.strip_quotes(key)))
            return {name: self.to_string_dollar(args[1])}

    return ProvingTransformer


def _literal_text(written: str) -> str | None:
    """The text of a quoted HCL string from what stands between its quotes.

    None when the string is a template (it holds an interpolation or a directive), or
    holds something HCL does not define: another backslash escape, a line end, or a
    ``\\u`` escape of a surrogate, which is not a character, and which Python text
    carries until the first time it is encoded, where it fails.
    """
    parts: list[str] = []
    position = 0
    length = len(written)
    while position < length:
        char = written[position]
        if char == "\\":
            escape = written[position + 1 : position + 2]
            if escape in _ESCAPES:
                parts.append(_ESCAPES[escape])
                position += 2
                continue
            digits = _UNICODE_ESCAPES.get(escape)
            code = written[position + 2 : position + 2 + (digits or 0)]
            if digits is None or len(code) != digits:
                return None
            try:
                character = chr(int(code, 16))
            except (ValueError, OverflowError):
                return None
            if "\ud800" <= character <= "\udfff":
                return None
            parts.append(character)
            position += 2 + digits
        elif char in _OPENERS and written.startswith(char + "{", position + 1):
            # "$${" and "%%{" stand for the opener itself
            parts.append(char + "{")
            position += 3
        elif (char in _OPENERS and written.startswith("{", position + 1)) or char in "\n\r":
            return None
        else:
            parts.append(char)
            position += 1
    return "".join(parts)


def _number_text(value: int | float) -> str | None:
    """The text of a number literal; None when its text cannot be told for certain.

    Terraform has one number type and writes a whole number without a fraction, so
    ``1.0`` is ``1``. A float that Python writes with an exponent, or that is not
    finite, is left unknown.
    """
    if isinstance(value, int):
        return str(value)
    if value != value or value in (float("inf"), float("-inf")):
        return None
    if value.is_integer():
        return str(int(value)) if abs(value) < 2**53 else None
    text = repr(value)
    return None if "e" in text or "E" in text else text


def resolve_hcl_properties(
    properties: Mapping[str, Any], budget: ResolutionBudget, unknowns: Unknowns
) -> MapValue:
    """The properties of an HCL resource, with every expression marked as not evaluated.

    A string is known only when it is a ``LiteralString``; see the module docstring.
    Properties that were not reached because the budget ran out are unknown as a whole.
    """
    if budget.exhausted:
        return unknowns.whole(UnknownReason.BUDGET)
    value = _resolve(properties, budget, unknowns, 0)
    if isinstance(value, MapValue):
        return value
    if isinstance(value, Scalar):
        return open_map((), value)
    return unknowns.whole(UnknownReason.BUDGET)


def _resolve(
    node: object, budget: ResolutionBudget, unknowns: Unknowns, depth: int
) -> Value | None:
    # One unit per value that is looked at, a null included
    if not budget.spend():
        return unknowns.over_budget()
    if node is None:
        # null is how Terraform writes "not set"
        return absent(Complete.NO_VALUE)
    if isinstance(node, str):
        if isinstance(node, LiteralString):
            text = _literal_text(node)
            if text is not None:
                return known_scalar(text, Proof.STATED)
        # An expression, or text that is not shown to be a literal
        return unknowns.scalar(UnknownReason.HCL_NOT_EVALUATED)
    if isinstance(node, bool):
        return known_scalar(node, Proof.STATED)
    if isinstance(node, (int, float)):
        number = _number_text(node)
        if number is None:
            return unknowns.scalar(UnknownReason.HCL_NOT_EVALUATED)
        return known_scalar(number, Proof.STATED)
    if depth >= MAX_VALUE_DEPTH:
        return unknowns.too_deep()
    if isinstance(node, Mapping):
        if any(isinstance(key, ComputedKey) for key in node):
            # Which keys the object has is decided when the expression is evaluated
            return unknowns.scalar(UnknownReason.HCL_NOT_EVALUATED, _COMPUTED_KEYS)
        generated = _dynamic_blocks(node, budget)
        entries: list[tuple[str, Value]] = []
        for key, child in node.items():
            if budget.exhausted:
                # The keys that were not reached are unknown, not missing
                return open_map(entries, unknowns.over_budget())
            if generated and key == _DYNAMIC:
                continue
            value = _resolve(child, budget, unknowns, depth + 1)
            if key in generated:
                generated.remove(key)
                value = _with_generated(value, _generated_blocks(key, unknowns))
            if value is not None:
                entries.append((str(key), value))
        # Blocks that only a dynamic block makes
        for name in generated:
            if not budget.spend():
                return open_map(entries, unknowns.over_budget())
            entries.append((name, open_list((), _generated_blocks(name, unknowns))))
        # A body or an object lists what it sets; the blocks that a dynamic block
        # generates were opened above, under their name
        return closed_map(entries, Complete.READ_WHOLE)
    if isinstance(node, (list, tuple)):
        items: list[Value] = []
        for child in node:
            if budget.exhausted:
                return open_list(items, unknowns.over_budget())
            value = _resolve(child, budget, unknowns, depth + 1)
            if value is None:
                # null keeps its place in a list, and it is no text
                value = unknowns.scalar(UnknownReason.HCL_NOT_EVALUATED, "null in a list")
            items.append(value)
        return closed_list(items, Complete.READ_WHOLE)
    # A type python-hcl2 does not produce
    return unknowns.scalar(UnknownReason.HCL_NOT_EVALUATED)


def _dynamic_blocks(body: Mapping[Any, Any], budget: ResolutionBudget) -> list[str]:
    """The names of the blocks that the dynamic blocks of a body generate.

    A ``dynamic`` key that does not have the shape python-hcl2 gives dynamic blocks is an
    ordinary attribute, and nothing is returned for it. One unit per dynamic block that
    is looked at; if the budget runs out here, the body is cut short by its caller.
    """
    listed = body.get(_DYNAMIC)
    if not isinstance(listed, list) or not listed:
        return []
    names: dict[str, None] = {}
    for entry in listed:
        if not budget.spend():
            break
        if not isinstance(entry, Mapping) or not all(isinstance(name, str) for name in entry):
            return []
        for name in entry:
            names.setdefault(name)
    return list(names)


def _generated_blocks(name: str, unknowns: Unknowns) -> Scalar:
    """The unknown value that stands for the blocks a dynamic block of that name generates."""
    return unknowns.scalar(
        UnknownReason.HCL_NOT_EVALUATED, f'the blocks a dynamic "{name}" block generates'
    )


def _with_generated(written: Value | None, generated: Scalar) -> Value:
    """The blocks written out under a name, followed by what a dynamic block adds."""
    if isinstance(written, ListValue):
        return written if written.rest is not None else open_list(written.items, generated)
    # Not a list of blocks: what the name holds as a whole depends on the dynamic block
    return generated


def _infer_provider(resource_type: str) -> str:
    prefix = resource_type.split("_")[0]
    return {
        "aws": "hashicorp/aws",
        "azurerm": "hashicorp/azurerm",
        "google": "hashicorp/google",
    }.get(prefix, prefix)
