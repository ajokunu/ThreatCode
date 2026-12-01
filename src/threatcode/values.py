"""Values a static scan cannot know.

A Terraform plan leaves a property out of ``values`` when it is only known after apply,
an HCL expression can name a variable nobody set, and a CloudFormation intrinsic can
refer to a stack parameter.
Parsers put an :class:`Unknown` at the property path in those cases instead of leaving
a hole, so a rule can tell "not configured" from "configured, value not known here".

``Unknown`` is a ``str``, so it survives JSON serialization and every formatter without
special handling, and it is immutable.
The rule matcher turns any check that touches one into the third truth value, so an
unresolved property never produces a finding and never counts as a pass.
"""

from __future__ import annotations

from typing import Any, TypeGuard

UNKNOWN_TEXT = "(known after apply)"


class Unknown(str):
    """A property whose value exists but cannot be resolved by this scan.

    ``reference`` is the expression or reference that could not be resolved, such as
    ``aws_kms_key.logs.arn`` or ``var.encrypted``; it is empty when nothing is known.
    Every ``Unknown`` has the text ``(known after apply)``, so two of them compare equal
    as strings; use :func:`is_unknown`, not ``==``, to recognize one.
    """

    reference: str

    def __new__(cls, reference: str = "") -> Unknown:
        instance = super().__new__(cls, UNKNOWN_TEXT)
        instance.reference = reference
        return instance

    def __repr__(self) -> str:
        return f"Unknown({self.reference!r})"

    def __reduce__(self) -> tuple[type[Unknown], tuple[str]]:
        return (Unknown, (self.reference,))

    def __copy__(self) -> Unknown:
        return self

    def __deepcopy__(self, memo: dict[int, Any]) -> Unknown:
        return self


UNKNOWN = Unknown()
"""The Unknown that carries no reference."""


def missing_is_unknown(evidence: str) -> bool:
    """Whether a property that a resource of this evidence does not state is unknown.

    ``evidence`` is ``ParsedResource.evidence``. For ``config`` a missing property is a
    fact: the input would state it. For ``design`` (a diagram or a threat model) and
    ``deployed`` (a snapshot of an account, which holds only what the collector reads) it
    is a question. The rule matcher, ``tri_state`` and the LLM context read it here, so
    they cannot disagree. A property stated as null is apart: ``stated_null_is_unknown``,
    and so is one inside a block a snapshot holds in full: ``held_in_full_settles``.
    """
    return evidence in ("design", "deployed")


def held_in_full_settles(evidence: str) -> bool:
    """Whether a property that a resource of this evidence does not state is absent where
    the resource's resolution holds the block around it in full.

    Only for ``deployed``. A snapshot holds some blocks whole (a list AWS answered every
    member of, or none of, a map of every environment variable AWS answered), and there a
    key the block does not hold is absent as a fact, as the converted plan reads it; only
    what the collector did not collect is unknown (``parsers.agentcore_snapshot``,
    ``open_every_map``). A ``design`` node has no resolution to say so, and on ``config``
    a missing property is a fact already. The rule matcher reads it.
    """
    return evidence == "deployed"


def stated_null_is_unknown(evidence: str) -> bool:
    """Whether a property that a resource of this evidence states as null is unknown.

    Only for ``design``, where nothing a node states is a reading of the provider. A
    ``config`` input states null for a setting it leaves unset, and a ``deployed`` snapshot
    states null where AWS answered none (``parsers.agentcore_snapshot``): the setting is
    known to be unset, though on ``deployed`` evidence a property the snapshot does not
    state at all is still unknown (``missing_is_unknown``) unless the snapshot holds the
    block around it in full (``held_in_full_settles``). The rule matcher reads all three.
    """
    return evidence == "design"


def is_unknown(value: object) -> TypeGuard[Unknown]:
    """True for an :class:`Unknown`, and for nothing else, including the same text."""
    return isinstance(value, Unknown)
