"""Policy documents as an attribute holds them, with where each one comes from.

An attribute that holds an IAM policy reaches a consumer in one of three ways, and
``policy_document`` is the one way to read all of them:

- ``RenderedDocument``: the input holds the document itself. A Terraform plan holds it
  as JSON text once every value in it is known; a CloudFormation template states it as a
  mapping, whose leaves may still hold references and parameters as segments.
- ``RecoveredDocument``: the plan holds no text, because a value in the policy is known
  only after apply, and the document was rebuilt from the arguments of the
  ``aws_iam_policy_document`` data source the attribute reads. That is an assumption,
  not a fact: a plan records that an expression reads the data source, never the
  expression, so ``data.aws_iam_policy_document.read.json`` and
  ``replace(data.aws_iam_policy_document.read.json, "s3:GetObject", "s3:*")`` are the
  same to it. The document is what the attribute holds only if the configuration
  assigns it unchanged, which is the idiom. Its certainty is conditional, never
  definite, and ``assumption`` is the sentence a report can show.
- ``OpaqueDocument``: no document can be read, with the reason.

The recovered document is not part of the resolved properties of a resource: there the
attribute is unknown, which is the fact. It can only be reached through
``policy_document``, so it never arrives without its mark.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from enum import Enum
from typing import ClassVar

from threatcode.ir.values import (
    Certainty,
    Choice,
    MapValue,
    Read,
    ResolutionBudget,
    Scalar,
    Unknown,
    UnknownReason,
    Value,
    budget_for,
    literal_value,
    reads_of,
)


class Provenance(str, Enum):
    """Where a policy document comes from."""

    RENDERED = "rendered"
    RECOVERED_ASSUMED = "recovered_assumed"
    OPAQUE = "opaque"


@dataclass(frozen=True)
class RenderedDocument:
    """A document the input holds: it is what will be deployed.

    That says where the document comes from, not that all of it is known: a leaf can
    hold a reference or a parameter as a segment, and a list or mapping can be open
    (``rest``), as anywhere in resolved values. The state of each part is its own.
    """

    document: MapValue

    provenance: ClassVar[Provenance] = Provenance.RENDERED
    certainty: ClassVar[Certainty] = Certainty.DEFINITE


@dataclass(frozen=True)
class RecoveredDocument:
    """A document rebuilt from a policy document data source: what is probably deployed."""

    document: MapValue
    # The address of the data source the document was rebuilt from
    source: str
    # Why the document is assumed and not known, as one sentence for a report
    assumption: str

    provenance: ClassVar[Provenance] = Provenance.RECOVERED_ASSUMED
    certainty: ClassVar[Certainty] = Certainty.CONDITIONAL


@dataclass(frozen=True)
class OpaqueDocument:
    """A policy that cannot be read from the input."""

    reason: UnknownReason
    detail: str = ""
    # What the policy is computed from, as far as the input says
    reads: tuple[Read, ...] = ()

    provenance: ClassVar[Provenance] = Provenance.OPAQUE

    @property
    def explanation(self) -> str:
        """Why the policy cannot be read, as one clause for a report."""
        return Unknown(self.reason, self.detail).explanation


PolicyDocument = RenderedDocument | RecoveredDocument | OpaqueDocument


def policy_document(
    value: Value | None, recovered: RecoveredDocument | None = None
) -> PolicyDocument | None:
    """Read the value of an attribute as a policy document; None when it is not set.

    ``recovered`` is the document a parser rebuilt for this attribute, if it did. It is
    used only when the value itself is unknown: text that the input holds always wins.
    """
    if value is None:
        return None
    if isinstance(value, MapValue):
        return RenderedDocument(value)
    if isinstance(value, Scalar):
        text = value.text
        if text is not None:
            parsed = parse_policy_json(text)
            return RenderedDocument(parsed) if parsed is not None else _MALFORMED
        if recovered is not None:
            return recovered
        for segment in value.segments:
            if isinstance(segment, Unknown):
                return OpaqueDocument(segment.reason, segment.detail, reads_of(value))
        # Text built around references, as Fn::Sub over a JSON string builds it
        return OpaqueDocument(
            UnknownReason.UNSUPPORTED_INTRINSIC,
            "policy text that holds references is not parsed",
            reads_of(value),
        )
    if isinstance(value, Choice):
        return OpaqueDocument(UnknownReason.CONDITION, "", reads_of(value))
    return OpaqueDocument(
        UnknownReason.MALFORMED_POLICY, "a list where a document is expected", reads_of(value)
    )


_MALFORMED = OpaqueDocument(UnknownReason.MALFORMED_POLICY)


def parse_policy_json(text: str, budget: ResolutionBudget | None = None) -> MapValue | None:
    """Read a policy document held as JSON text; None when the text is not an object."""
    try:
        data = json.loads(text)
    except (ValueError, RecursionError):
        return None
    if not isinstance(data, dict):
        return None
    value = literal_value(data, budget if budget is not None else budget_for(data))
    return value if isinstance(value, MapValue) else None
