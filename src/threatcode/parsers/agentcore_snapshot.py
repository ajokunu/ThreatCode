"""The snapshot the AgentCore collector writes, read as a plan over the deployed account.

A ``threatcode.agentcore.snapshot`` file holds the kept answers of read calls to one
AWS account and one Region (``threatcode.agentcore.collector.snapshot``). This parser
loads it with ``load_snapshot`` (bounded in size and nesting, duplicate keys refused,
every call checked against the allowlist), turns it in memory into a no-op Terraform
plan (``threatcode.agentcore.collector.convert``), drops every reserved key of the input
from it (``normalize.is_reserved``: no input states a fact), hands that plan to
``TerraformPlanParser`` with its resolution on, and then:

- sets ``format_type`` to ``agentcore_snapshot``, which every analysis reads in the
  plan dialect, and the evidence of every resource to ``deployed``: a property the
  snapshot does not hold is unknown to every rule (``values.missing_is_unknown``);
- adds the gaps of what the snapshot does not hold (a read that was denied, throttled,
  failed or cut short) to the unit's resolution, so that the report lists each with
  ``NotEvaluableReason.NOT_COLLECTED`` and the scan ends as incomplete, with exit code
  2. A snapshot in which every listing was denied holds no resource and is scanned all
  the same: its gaps are what is reported;
- gives each value the converter wrote as unknown because it was not collected
  (``convert.NotCollectedValue``: a read that was denied, throttled, failed, cut short
  or not made, or a value redaction withheld) the reason
  ``UnknownReason.NOT_COLLECTED``, with what it is and why, in place of the plan
  parser's "known only after apply": the value is unknown because the collector did
  not collect it, not because a plan leaves it to the provider. Each goes with a
  not-collected gap, so the scan is incomplete. Every other unknown value, one the
  snapshot does not hold by design, gets the same reason (``no_plan_reasons``), so that
  no unknown value of a snapshot carries a plan's reason;
- opens the resolved properties of every resource and every block in them
  (``open_every_map``): an attribute the converter wrote is known, or known not set
  where AWS answered none (``MapValue.unset``), at any depth, and every other attribute
  was not collected, unknown for the reason NOT_COLLECTED, never "not set", so that no
  rule, a custom one included, reads one the collector does not keep as absent; a list
  of which the snapshot keeps only that it has members is open past them. The derived
  facts under ``_tc`` are no attribute and are decided by their own value
  (``engine.rules.matcher``);
- takes out of the resources every document attached to another resource
  (``ATTACHED_DOCUMENTS``) whose read did not return, and records it among the unit's
  blocks left out (``UnitResolution.left_out``) with a conditional existence
  (``documents_of_unknown_existence``): whether the resource has the document at all is
  not known, so the access analysis takes it as one that may be there (a document that
  may be there may deny a request, and the paths through it are conditional), and no
  rule and no trust boundary of 1.0.0 sees it, as it sees no other resource that may not
  exist. A document whose read returned and whose value the collector withheld is there
  (AWS answered it) and stays a resource;
- records under ``metadata["agentcore_snapshot"]`` what was collected: the Region, the
  partition, the collection time and whether account ids were replaced.

It is given the text of the file, not a tree another loader made, so that the
snapshot's own decoder decides (duplicate keys are refused, which a loader would have
merged). No message of an error raised here holds a value of the file.

The rules read 1.0.0's properties of the plan: a value the converter wrote as unknown
is a ``values.Unknown`` there, so 1.0.0's matcher decides a condition on it as unknown.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import replace
from types import MappingProxyType
from typing import Any, Final

from threatcode.agentcore.collector.convert import (
    WITHHELD,
    ConvertError,
    NotCollectedValue,
    convert,
    extent_at,
)
from threatcode.agentcore.collector.snapshot import SnapshotError, load_snapshot
from threatcode.agentcore.normalize import is_reserved
from threatcode.exceptions import ParseError
from threatcode.ir._build import Complete, opened_list, opened_map
from threatcode.ir.attributes import StandIn
from threatcode.ir.resolved import (
    AttributePath,
    Certainty,
    Choice,
    ListValue,
    MapValue,
    Scalar,
    Unknown,
    UnknownReason,
    Value,
)
from threatcode.parsers.base import BaseParser, ParsedOutput, ParsedResource
from threatcode.parsers.terraform_plan import TerraformPlanParser

FORMAT_TYPE = "agentcore_snapshot"

_ZERO_RESOURCES: Final = "parse.zero_resources"
_NO_RESOURCES: Final = (
    "The AgentCore snapshot holds no resources to model: no read of it named a resource"
)

# Every property the parser synthesizes, by resource type, for the provenance gate
# (tests/test_engine/test_rule_property_provenance.py). None: a snapshot is read as the
# converter's plan, whose properties are the provider's attributes under their own names,
# and the facts under _tc are the normalizer's (agentcore.normalize.PRODUCED).
PRODUCED: Mapping[str, frozenset[str]] = MappingProxyType({})


class AgentCoreSnapshotParser(BaseParser):
    """Parse a snapshot of the AgentCore collector; see the module docstring."""

    def parse(self, data: Any, source_path: str = "", text: str | None = None) -> ParsedOutput:
        """Parse the text of a snapshot file.

        ``data`` is that text (``str`` or ``bytes``); a registry that loaded the file
        passes the tree it made as ``data`` and the text as ``text``, which is what is
        read, so that the snapshot's own decoder decides.
        """
        if text is not None:
            raw = text.encode("utf-8")
        elif isinstance(data, str):
            raw = data.encode("utf-8")
        elif isinstance(data, (bytes, bytearray)):
            raw = bytes(data)
        else:
            raise ParseError("an AgentCore snapshot is read from the text of its file")
        try:
            snapshot = load_snapshot(raw)
            converted = convert(snapshot)
        except (SnapshotError, ConvertError) as error:
            raise ParseError(f"the AgentCore snapshot cannot be read: {error}") from None
        except Exception as error:  # noqa: BLE001 - said by its type only
            # A mistake of the converter on a snapshot that validated: its message may
            # hold a value of the file, so only its type is said
            raise ParseError(
                f"the AgentCore snapshot cannot be converted ({type(error).__name__})"
            ) from None
        # The text "" gives no line index: the plan was written here, not read from a file
        parsed = TerraformPlanParser(resolve=True).parse(
            without_reserved_keys(converted.plan), source_path=source_path, text=""
        )
        read_as_snapshot(parsed, converted.not_collected)
        if parsed.resolution is not None:
            parsed.resolution.gaps.extend(converted.gaps)
        documents_of_unknown_existence(parsed)
        # The plan parser's words for an input without resources name a plan. A snapshot
        # that holds none because a read did not return is not empty: its gaps say why
        parsed.diagnostics = [
            replace(diagnostic, message=_NO_RESOURCES)
            if diagnostic.code == _ZERO_RESOURCES
            else diagnostic
            for diagnostic in parsed.diagnostics
            if diagnostic.code != _ZERO_RESOURCES or not converted.gaps
        ]
        source = snapshot.source
        parsed.metadata["agentcore_snapshot"] = {
            "region": source.region,
            "partition": source.partition,
            "collected_utc": source.collected_utc,
            "account_ids": source.account_ids,
            "complete": snapshot.complete and not converted.gaps,
        }
        return parsed


ATTACHED_DOCUMENTS: Final[Mapping[str, str]] = MappingProxyType(
    {
        "aws_bedrockagentcore_resource_policy": "policy",
        "aws_dynamodb_resource_policy": "policy",
        "aws_ecr_repository_policy": "policy",
    }
)
"""The resource types that are nothing but one document attached to another resource,
with the attribute that holds it. Every such type the converter writes is here
(tests/test_collector/test_existence_unknown.py)."""


def documents_of_unknown_existence(parsed: ParsedOutput) -> None:
    """Move each attached document whose read did not return out of the resources.

    A resource of ``ATTACHED_DOCUMENTS`` whose document holds a value not collected
    (``UnknownReason.NOT_COLLECTED``) is recorded in ``UnitResolution.left_out`` with its
    resolution, its existence conditional, and is no resource of the output: whether it
    exists is not known. One whose document AWS answered and the collector withheld (a
    gap whose cause is ``convert.WITHHELD``) is there, and stays.
    """
    unit = parsed.resolution
    if unit is None:
        return
    answered = {
        gap.not_collected.subject
        for gap in unit.gaps
        if gap.not_collected is not None and gap.not_collected.because == WITHHELD
    }
    kept: list[ParsedResource] = []
    for resource in parsed.resources:
        document = ATTACHED_DOCUMENTS.get(resource.resource_type)
        resolution = resource.resolution
        if (
            document is None
            or resolution is None
            or resource.address in answered
            or not not_collected_in(resolution.attribute((document,)))
        ):
            kept.append(resource)
            continue
        unit.left_out.append(
            StandIn(
                resource.address,
                resource.resource_type,
                resource.resource_type,
                replace(resolution, existence=Certainty.CONDITIONAL),
            )
        )
    if len(kept) < len(parsed.resources):
        left = {record.address for record in unit.left_out}
        for resource in kept:
            resource.dependencies = [name for name in resource.dependencies if name not in left]
        parsed.resources = kept


def not_collected_in(value: Value | None) -> bool:
    """Whether a part of ``value`` is unknown because it was not collected, as a whole or
    anywhere inside it."""
    stack: list[Value | None] = [value]
    while stack:
        current = stack.pop()
        if isinstance(current, Scalar):
            if any(
                isinstance(segment, Unknown) and segment.reason is UnknownReason.NOT_COLLECTED
                for segment in current.segments
            ):
                return True
        elif isinstance(current, (ListValue, MapValue)):
            stack.append(current.rest)
            if isinstance(current, ListValue):
                stack.extend(current.items)
            else:
                stack.extend(child for _, child in current.entries)
        elif isinstance(current, Choice):
            stack.extend(current.options)
    return False


def read_as_snapshot(parsed: ParsedOutput, values: Sequence[NotCollectedValue]) -> None:
    """Make what the plan parser read of the converter's plan read as a snapshot: the
    values not collected (``mark_not_collected``), no plan's reason left
    (``no_plan_reasons``), every resource open beyond what the converter wrote
    (``open_every_map``) and the format type. The one sequence of these steps, which the
    parser and the tests that read a plan as a snapshot both run, in this order: the
    first two relabel what the plan parser made, and the last opens what they leave.
    """
    # A value it cannot place keeps its gap, which is what makes the scan incomplete;
    # only its wording stays the plan parser's (the tests hold that none is left)
    mark_not_collected(parsed, values)
    no_plan_reasons(parsed)
    open_every_map(parsed)
    parsed.format_type = FORMAT_TYPE
    if parsed.resolution is not None:
        parsed.resolution.format_type = FORMAT_TYPE
    for resource in parsed.resources:
        resource.evidence = "deployed"


# Where the converter's plan holds a resource's arguments, each a list of mappings
# whose keys are the arguments (``convert``): the values of planned_values, the change's
# after and after_unknown, and the configuration's expressions
_ARGUMENT_MAPS: Final = (
    ("planned_values", "root_module", "resources", "values"),
    ("resource_changes", "change", "after"),
    ("resource_changes", "change", "after_unknown"),
    ("configuration", "root_module", "resources", "expressions"),
)


def without_reserved_keys(plan: dict[str, Any]) -> dict[str, Any]:
    """The converter's plan with every reserved key (``_tc``, ``_tc.<fact>``) of a
    resource's arguments dropped, by the one predicate ``normalize.is_reserved``.

    No call the collector makes answers such a key, and the snapshot's model keeps only
    the fields of its keep-lists, so a planted key should never get this far; should one,
    it is no argument and states no fact. Only the facts the normalizer writes are read.
    """
    for path in _ARGUMENT_MAPS:
        for holder in _holders(plan, path[:-1]):
            arguments = holder.get(path[-1])
            if isinstance(arguments, dict) and any(is_reserved(key) for key in arguments):
                holder[path[-1]] = {
                    key: value for key, value in arguments.items() if not is_reserved(key)
                }
    return plan


def _holders(tree: Any, path: Sequence[str]) -> list[dict[str, Any]]:
    """The mappings at ``path`` of ``tree``, every member of a list on the way."""
    found: list[Any] = [tree]
    for key in path:
        nxt: list[Any] = []
        for item in found:
            value = item.get(key) if isinstance(item, dict) else None
            nxt.extend(value if isinstance(value, list) else [value])
        found = nxt
    return [item for item in found if isinstance(item, dict)]


PLAN_REASONS: Final = frozenset(
    {
        UnknownReason.COMPUTED,
        UnknownReason.EXPRESSION_NOT_IN_PLAN,
        UnknownReason.NO_UNKNOWN_MARKS,
        UnknownReason.WRITE_ONLY,
        UnknownReason.LOCAL_VALUE,
        UnknownReason.DYNAMIC_BLOCK,
        UnknownReason.HCL_NOT_EVALUATED,
    }
)
"""The reasons the plan parser gives an unknown value that speak of a plan: none of them
is true of a snapshot, whose plan the converter wrote."""
NOT_HELD: Final = (
    "a value the snapshot does not hold: the collector does not keep it, AWS answered "
    "one that did not fit the form the collector keeps, or AWS answered without it where "
    "the service's model requires it"
)
"""The detail of an unknown value that no ``NotCollectedValue`` explains."""


def no_plan_reasons(parsed: ParsedOutput) -> None:
    """Give every unknown part of every resource that still has a plan's reason the
    reason NOT_COLLECTED (review V1, W-3): in a snapshot every unknown value is unknown
    because the collector did not collect it. The one place that makes that true; the
    values ``mark_not_collected`` placed keep their own detail."""
    for resource in parsed.resources:
        if resource.resolution is not None:
            relabelled = _relabel_plan_reasons(resource.resolution.resolved)
            if isinstance(relabelled, MapValue):
                resource.resolution.resolved = relabelled


def _relabel_plan_scalar(value: Scalar) -> Scalar:
    return Scalar(
        tuple(
            replace(segment, reason=UnknownReason.NOT_COLLECTED, detail=NOT_HELD)
            if isinstance(segment, Unknown) and segment.reason in PLAN_REASONS
            else segment
            for segment in value.segments
        )
    )


def _relabel_plan_reasons(value: Value) -> Value:
    if isinstance(value, Scalar):
        return _relabel_plan_scalar(value)
    if isinstance(value, (ListValue, MapValue)):
        rest = _relabel_plan_scalar(value.rest) if value.rest is not None else None
        if isinstance(value, ListValue):
            return ListValue(tuple(_relabel_plan_reasons(item) for item in value.items), rest)
        return replace(
            value,
            entries=tuple((key, _relabel_plan_reasons(item)) for key, item in value.entries),
            rest=rest,
        )
    return value  # pragma: no cover - a plan holds no Choice


NOT_WRITTEN: Final = (
    "an attribute the snapshot does not hold: the collector does not keep it, so no "
    "snapshot shows whether it is set"
)
"""The detail of what an attribute that the converter does not write holds, of a resource
or of a block in it (``open_every_map``)."""
NOT_COUNTED: Final = (
    "a member of a list the snapshot does not hold: the collector keeps only that the list "
    "has members, so no snapshot shows how many"
)
"""The detail of what an index past the members the converter writes holds, in a list of
which the snapshot keeps only that it has members (``convert.AtLeast``)."""


def open_every_map(parsed: ParsedOutput) -> None:
    """Open what the converter wrote of every resource beyond what it holds, at every
    depth (review V4a, L-1; review V5a, F1; review V5b, 1).

    Every map and list the converter writes holds exactly what the collector read
    (``convert``, "What a container holds"), and the plan states each with the value AWS
    answered, as null where AWS answered none, or marked unknown. The provider's
    resource and its blocks have more, and of those the snapshot holds nothing. So:

    - every map, the resource's properties and each block in them, is open: a key it
      lists is known, a key the plan states as null is known not set (the plan parser
      leaves such a key out, and here it is named in ``MapValue.unset``), and every other
      key was not collected, an unknown part with the reason NOT_COLLECTED of its own
      resource, path and key (``MapValue.get``), never "not set". The one exception is a
      map of every key AWS answered (``convert.WHOLE_MAPS``, the environment variables),
      which stays closed;
    - every list keeps its members and stays closed, since its length is what AWS
      answered, except a list of which the snapshot keeps only that it has members
      (``convert.AT_LEAST_LISTS``), whose index past them is not known.

    The matcher then leaves a condition on what was not collected undecided, for a
    builtin rule and a custom one alike (``engine.rules.matcher``). Only what the plan
    holds as a map or a list is opened, and the rule is read from the plan alone (the
    type of the resource and the path), so that the converter's plan read by any caller
    of ``read_as_snapshot`` is read alike.

    The facts under ``_tc`` were derived before (the plan parser runs the normalizer), on
    attributes the converter writes, and are kept in the raw properties, never in the
    resolved values: the matcher decides a condition on one by its own value, never by
    the rest of this mapping. A resource whose resolved properties are open already is
    left as it is: the plan parser opens one only where the resolution budget ran out on
    it, and such a resource is listed as not evaluated in full, which makes the scan
    incomplete, and is matched as a resource of a plan on which the budget ran out is.
    """
    for resource in parsed.resources:
        resolution = resource.resolution
        if resolution is None or resolution.resolved.rest is not None:
            continue
        opened = _opened(resolution.resolved, resource.properties, resource, ())
        if isinstance(opened, MapValue):  # a map stays a map
            resolution.resolved = opened


def _opened(value: Value, raw: object, resource: ParsedResource, path: AttributePath) -> Value:
    """``value``, at ``path`` of ``resource``, with each map and list in it opened as
    ``open_every_map`` says; ``raw`` is what the plan holds there. Its depth is that of
    the blocks the converter writes, which the plan parser bounds (``MAX_VALUE_DEPTH``)."""
    if isinstance(value, MapValue) and isinstance(raw, Mapping):
        entries = tuple(
            (key, _opened(item, raw.get(key), resource, (*path, key)))
            for key, item in value.entries
        )
        kept = replace(value, entries=entries)
        if kept.rest is not None or extent_at(resource.resource_type, path) == "whole":
            return kept
        stated_null = (key for key, item in raw.items() if item is None)
        return opened_map(
            kept,
            resource.address,
            UnknownReason.NOT_COLLECTED,
            NOT_WRITTEN,
            stated_null,
            Complete.PLANNED,
            below=path,
        )
    if isinstance(value, ListValue) and isinstance(raw, list) and len(raw) == len(value.items):
        items = tuple(
            _opened(item, member, resource, (*path, index))
            for index, (item, member) in enumerate(zip(value.items, raw, strict=True))
        )
        kept_list = replace(value, items=items)
        if (
            kept_list.rest is not None
            or not items
            or extent_at(resource.resource_type, path) != "at_least"
        ):
            return kept_list
        return opened_list(
            kept_list, resource.address, UnknownReason.NOT_COLLECTED, NOT_COUNTED, below=path
        )
    return value


def not_collected_detail(value: NotCollectedValue) -> str:
    return f"{value.what}, which was not collected: {value.because}"


def mark_not_collected(
    parsed: ParsedOutput, values: Sequence[NotCollectedValue]
) -> tuple[NotCollectedValue, ...]:
    """Give every unknown part at each value not collected (all of a resource's for an
    empty path) the reason NOT_COLLECTED; returns the values the plan does not hold as
    unknown where the converter says it wrote them, which are left as they are.

    The values are placed in order, a later one over an earlier one where their places
    overlap. Each resource is opened once and closed once (``_Open``), so that the time
    grows with the values and the resources, not with the values times the size of the
    lists they lie in: a role with ten thousand withheld inline policies holds ten
    thousand values in one list (review V4b, J-1).
    """
    by_address = {resource.address: resource for resource in parsed.resources}
    opened: dict[str, _Open] = {}
    missed: list[NotCollectedValue] = []
    for value in values:
        resource = by_address.get(value.address)
        if resource is None or resource.resolution is None:
            # A value not collected of a resource the plan does not hold
            missed.append(value)
            continue
        root = opened.get(value.address)
        if root is None:
            root = opened[value.address] = _Open(resource.resolution.resolved)
        if not root.relabel(value.path, not_collected_detail(value)):
            missed.append(value)
    for address, root in opened.items():
        resolved = root.closed()
        resolution = by_address[address].resolution
        if isinstance(resolved, MapValue) and resolution is not None:  # a map stays a map
            resolution.resolved = resolved
    return tuple(missed)


class _Open:
    """A value being relabelled. A map or a list is opened into its parts when a path
    goes through it, and each part is closed again into a value once at the end, so that
    a value placed costs its path and what it relabels, not a copy of every list and map
    on the way. A map of a plan holds each key once, as the JSON object it was read
    from."""

    def __init__(self, value: Value) -> None:
        self.value = value
        self.parts: list[_Open] | None = None
        self.keys: dict[str, int] = {}

    def _opened(self) -> list[_Open]:
        if self.parts is None:
            value = self.value
            if isinstance(value, MapValue):
                self.parts = [_Open(item) for _, item in value.entries]
                self.keys = {key: index for index, (key, _) in enumerate(value.entries)}
            elif isinstance(value, ListValue):
                self.parts = [_Open(item) for item in value.items]
            else:
                self.parts = []
        return self.parts

    def closed(self) -> Value:
        """The value with every part placed in it."""
        parts, value = self.parts, self.value
        if parts is not None:
            if isinstance(value, MapValue):
                value = replace(
                    value,
                    entries=tuple(
                        (key, part.closed())
                        for (key, _), part in zip(value.entries, parts, strict=True)
                    ),
                )
            elif isinstance(value, ListValue):
                value = replace(value, items=tuple(part.closed() for part in parts))
            self.value, self.parts, self.keys = value, None, {}
        return value

    def relabel(self, path: Sequence[str | int], detail: str) -> bool:
        """Give every unknown part at ``path`` the reason NOT_COLLECTED with ``detail``;
        False, and nothing changed, when the value does not hold the path or holds nothing
        there that this changes."""
        node = self
        for head in path:
            value = node.value
            parts = node._opened()
            if isinstance(value, MapValue) and isinstance(head, str):
                index = node.keys.get(head)
                if index is None:
                    return False
            elif isinstance(value, ListValue) and isinstance(head, int) and 0 <= head < len(parts):
                index = head
            else:
                return False
            node = parts[index]
        current = node.closed()
        relabelled = _relabel(current, detail)
        if relabelled == current:
            return False
        node.value = relabelled
        return True


def _relabel_scalar(value: Scalar, detail: str) -> Scalar:
    return Scalar(
        tuple(
            replace(segment, reason=UnknownReason.NOT_COLLECTED, detail=detail)
            if isinstance(segment, Unknown)
            else segment
            for segment in value.segments
        )
    )


def _relabel(value: Value, detail: str) -> Value:
    """``value`` with every unknown part in it given the reason NOT_COLLECTED."""
    if isinstance(value, Scalar):
        return _relabel_scalar(value, detail)
    if isinstance(value, (ListValue, MapValue)):
        rest = _relabel_scalar(value.rest, detail) if value.rest is not None else None
        if isinstance(value, ListValue):
            return ListValue(tuple(_relabel(item, detail) for item in value.items), rest)
        return replace(
            value,
            entries=tuple((key, _relabel(item, detail)) for key, item in value.entries),
            rest=rest,
        )
    return value  # pragma: no cover - a plan holds no Choice
