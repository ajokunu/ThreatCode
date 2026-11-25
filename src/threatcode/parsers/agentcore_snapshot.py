"""The snapshot the AgentCore collector writes, read as a plan over the deployed account.

A ``threatcode.agentcore.snapshot`` file holds the kept answers of read calls to one
AWS account and one Region (``threatcode.agentcore.collector.snapshot``). This parser
loads it with ``load_snapshot`` (bounded in size and nesting, duplicate keys refused,
every call checked against the allowlist), turns it in memory into a no-op Terraform
plan (``threatcode.agentcore.collector.convert``), hands that plan to
``TerraformPlanParser``, and then:

- sets ``format_type`` to ``agentcore_snapshot``, which every analysis reads in the
  plan dialect;
- adds the gaps of what the snapshot does not hold (a read that was denied, throttled,
  failed or cut short), so that the report lists each with
  ``NotEvaluableReason.NOT_COLLECTED`` and the scan ends with code 3. A snapshot in
  which every listing was denied holds no resource and is scanned all the same: its
  gaps are what keeps ``require_resources`` from refusing it;
- gives each value that redaction withheld and the analysis needs
  (``convert.WithheldValue``: a policy document, a trust policy, a role ARN) the reason
  that the input did not have the documented shape, with what was withheld, in place of
  the plan parser's "known only after apply": the value is unknown because AWS answered
  something the collector does not keep, not because a plan leaves it to apply. Each
  also has a not-collected gap, so the scan ends with code 3;
- records under ``metadata["agentcore_snapshot"]`` what was collected: the Region, the
  partition, the collection time and whether account ids were replaced.

It is given the text of the file, not a tree another loader made, so that the
snapshot's own decoder decides. No message of an error raised here holds a value of
the file.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import replace
from typing import Any

from threatcode.agentcore.collector.convert import ConvertError, WithheldValue, convert
from threatcode.agentcore.collector.snapshot import SnapshotError, load_snapshot
from threatcode.exceptions import ParseError
from threatcode.ir.values import (
    ListValue,
    MapValue,
    Scalar,
    Unknown,
    UnknownReason,
    Value,
)
from threatcode.parsers.base import BaseParser, ParsedOutput
from threatcode.parsers.terraform_plan import TerraformPlanParser

FORMAT_TYPE = "agentcore_snapshot"


class AgentCoreSnapshotParser(BaseParser):
    """Parse a snapshot of the AgentCore collector; see the module docstring."""

    def parse(self, data: Any, source_path: str = "") -> ParsedOutput:
        if isinstance(data, str):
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
        except Exception as error:
            # A mistake of the converter on a snapshot that validated: its message may
            # hold a value of the file, so only its type is said
            raise ParseError(
                f"the AgentCore snapshot cannot be converted ({type(error).__name__})"
            ) from None
        parsed = TerraformPlanParser().parse(converted.plan, source_path=source_path)
        # A value it cannot place keeps its gap, which is what makes the scan incomplete;
        # only its wording stays the plan parser's (the tests hold that none is left)
        mark_withheld(parsed, converted.withheld)
        parsed.format_type = FORMAT_TYPE
        parsed.gaps.extend(converted.gaps)
        if parsed.gaps:
            parsed.metadata["resolution_gaps"] = [gap.sentence for gap in parsed.gaps]
        source = snapshot.source
        parsed.metadata["agentcore_snapshot"] = {
            "region": source.region,
            "partition": source.partition,
            "collected_utc": source.collected_utc,
            "account_ids": source.account_ids,
            "complete": snapshot.complete and not converted.gaps,
        }
        return parsed


def withheld_detail(what: str) -> str:
    return f"{what}, which the collector withheld: AWS answered a value that did not fit its form"


def mark_withheld(
    parsed: ParsedOutput, withheld: Sequence[WithheldValue]
) -> tuple[WithheldValue, ...]:
    """Give every unknown part at each withheld value the reason that the input did not
    have the documented shape; returns the values the plan does not hold as unknown where
    the converter says it wrote them, which are left as they are."""
    by_address = {resource.address: resource for resource in parsed.resources}
    missed: list[WithheldValue] = []
    for value in withheld:
        resource = by_address.get(value.address)
        try:
            if resource is None or resource.resolved is None:
                raise LookupError("a withheld value of a resource the plan does not hold")
            resolved = _relabel_at(resource.resolved, value.path, withheld_detail(value.what))
            if not isinstance(resolved, MapValue):  # pragma: no cover - a map stays a map
                raise LookupError("the resolved values of a resource are not a map")
        except LookupError:
            missed.append(value)
            continue
        resource.resolved = resolved
    return tuple(missed)


def _relabel_at(value: Value, path: Sequence[str | int], detail: str) -> Value:
    if not path:
        relabelled = _relabel(value, detail)
        if relabelled == value:
            raise LookupError("a withheld value that is not unknown in the plan")
        return relabelled
    head, rest = path[0], path[1:]
    if isinstance(value, MapValue) and isinstance(head, str):
        keys = [key for key, _ in value.entries]
        if head not in keys:
            raise LookupError("a withheld value at a key the plan does not hold")
        return replace(
            value,
            entries=tuple(
                (key, _relabel_at(item, rest, detail) if key == head else item)
                for key, item in value.entries
            ),
        )
    if isinstance(value, ListValue) and isinstance(head, int) and 0 <= head < len(value.items):
        items = list(value.items)
        items[head] = _relabel_at(items[head], rest, detail)
        return replace(value, items=tuple(items))
    raise LookupError("a withheld value at a path the plan does not hold")


def _relabel_scalar(value: Scalar, detail: str) -> Scalar:
    return Scalar(
        tuple(
            replace(segment, reason=UnknownReason.MALFORMED_INPUT, detail=detail)
            if isinstance(segment, Unknown)
            else segment
            for segment in value.segments
        )
    )


def _relabel(value: Value, detail: str) -> Value:
    """``value`` with every unknown part in it given the reason MALFORMED_INPUT."""
    if isinstance(value, Scalar):
        return _relabel_scalar(value, detail)
    if isinstance(value, (ListValue, MapValue)):
        rest = _relabel_scalar(value.rest, detail) if value.rest is not None else None
        if isinstance(value, ListValue):
            return ListValue(tuple(_relabel(item, detail) for item in value.items), rest)
        return MapValue(tuple((key, _relabel(item, detail)) for key, item in value.entries), rest)
    return value  # pragma: no cover - a plan holds no Choice
