"""Policy documents of the resource graph, read into the form the IAM evaluator takes.

``read_policy`` is what ``threatcode.iam.roles.role_policy`` does; that function states
the contract. This module is the walk over a resolved document that it needs:

- A document the input holds as text (a Terraform plan) is parsed from that text, so
  that what AWS would refuse in it (a duplicate element, a size over the limit) is
  judged on the text itself.
- A document the input holds as a tree (a CloudFormation template, a document rebuilt
  from a data source) is turned into a plain tree whose leaves are ``PolicyValue``, and
  that tree is parsed as a whole document.

A document that is one of several, where a condition of the template decides
(``threatcode.ir.policy_documents.DocumentChoice``), is read as one policy that says
what may and what must hold over the alternatives. MAY is their union: the policy holds
the statements of every alternative, because what any of them allows may be allowed and
what any of them denies may be denied. MUST is their intersection: only a statement
that every alternative holds is there whichever one is deployed. Every other statement
is marked with ``roles.assumed``, so that its Allow is conditional and its Deny may
apply. An alternative in which the attribute is not set holds no statement, so nothing
is certain then; one that cannot be read may allow and deny anything, so the policy as
a whole is opaque.

That one policy is what the evaluator takes. Beside it, a policy in which a condition
decides anything lists the documents it is in each way the conditions can fall
(``RolePolicy.alternatives``, up to ``roles.MAX_ALTERNATIVES``), so that a fact about
one document as deployed is definite when every way has it, however the ways differ
in where they have it.

What cannot be read is never read as if it stated nothing. A document is opaque, with
the reason, when:

- a list or a mapping in it is open (a transform may add to it, the resolution budget
  ran out), or a statement is not known;
- ``Version`` or ``Effect`` depends on a condition of the template, or a ``Not...``
  element or a ``Principal`` holds a value that does. The union of the options of a
  choice is what an Allow may grant and what a Deny may take away; for the excluded
  values of a ``NotAction`` the union says the opposite, so it is not taken;
- AWS would refuse it (``threatcode.iam.parse_policy`` says what that is).

Where a statement holds a value that a condition of the template decides (``Fn::If``),
or a value that was converted on an assumption (a Terraform computed read), that
statement is marked with ``roles.assumed`` and the policy carries the assumption. The
other statements of the policy stay as they are written.
"""

from __future__ import annotations

from collections.abc import Iterable, Sequence
from dataclasses import replace
from typing import TYPE_CHECKING

from threatcode.iam.policy import (
    OpaquePolicy,
    Policy,
    PolicyDocument,
    PolicyValue,
    Statement,
    load_policy,
)
from threatcode.iam.roles import (
    MAX_ALTERNATIVES,
    AttributePath,
    RolePolicy,
    ValuePosition,
    assumed,
    policy_label,
    policy_value,
)
from threatcode.ir import policy_documents as ir_documents
from threatcode.ir import values as ir
from threatcode.models.threat import AssumptionKind, PathAssumption, PolicyProvenance

if TYPE_CHECKING:
    from threatcode.ir.graph import InfraGraph
    from threatcode.ir.nodes import InfraNode

__all__ = ["conditional_as_a_whole", "read_policy", "holds_choice", "unknown_reason", "ways_of"]

_NEGATED = frozenset({"NotAction", "NotResource", "NotPrincipal"})
_VALUE_LISTS = {
    "Action": ValuePosition.OTHER,
    "NotAction": ValuePosition.OTHER,
    "Resource": ValuePosition.RESOURCE,
    "NotResource": ValuePosition.RESOURCE,
}


class _UnreadableError(Exception):
    """The document cannot be read; the message is the reason, as one clause.

    ``over_limit`` says that the reason is a size cap of the evaluator
    (``OpaquePolicy.over_limit``).
    """

    def __init__(self, reason: str, *, over_limit: bool = False) -> None:
        super().__init__(reason)
        self.over_limit = over_limit


class _Reading:
    """What reading one document has found beside its tree."""

    def __init__(self, node: InfraNode, attribute: AttributePath, graph: InfraGraph) -> None:
        self.node = node
        self.attribute = attribute
        self.graph = graph
        # In order of first appearance, each once
        self.assumptions: dict[PathAssumption, None] = {}
        # The statements, by position, that hold only under an assumption
        self.marked: set[int] = set()

    def assume(self, index: int, assumptions: Sequence[PathAssumption]) -> None:
        self.marked.add(index)
        for entry in assumptions:
            self.assumptions.setdefault(entry)

    def chosen(self, index: int) -> None:
        """Statement ``index`` holds a value, or is there, only under a condition."""
        where = policy_label(self.node.id, (*self.attribute, "Statement", index))
        self.assume(
            index,
            (
                PathAssumption(
                    AssumptionKind.CONDITIONAL_REFERENCE,
                    where,
                    f"Statement {index} of the policy, or a value in it, is there only "
                    "under a condition of the template (Fn::If), which is decided when the "
                    "template is deployed.",
                ),
            ),
        )


def read_policy(node: InfraNode, attribute: AttributePath, graph: InfraGraph) -> RolePolicy:
    """The policy document at ``attribute`` of ``node``; see ``roles.role_policy``."""
    label = policy_label(node.id, attribute)
    reading = _Reading(node, attribute, graph)
    provenance = PolicyProvenance.RENDERED
    whole: tuple[PathAssumption, ...] = ()
    options: Sequence[ir_documents.SingleDocument | None] = ()
    texts: Sequence[str | None] = ()
    try:
        value = node.attribute(attribute)
        found = node.policy_document(attribute)
        document: PolicyDocument
        if isinstance(found, ir_documents.DocumentChoice):
            options, texts = found.options, _texts(value, found)
            document, recovered = _chosen(found, texts, label, reading)
            whole = (_choice_of_documents(label), *recovered)
            if recovered:
                provenance = PolicyProvenance.RECOVERED_ASSUMED
        else:
            if isinstance(found, ir_documents.RecoveredDocument):
                provenance = PolicyProvenance.RECOVERED_ASSUMED
                whole = (_recovered(found),)
            options, texts = (found,), (_text(value),)
            document = _document(found, _text(value), label, reading)
    except _UnreadableError as problem:
        document = OpaquePolicy(str(problem), label, over_limit=problem.over_limit)
    if isinstance(document, OpaquePolicy):
        return RolePolicy(label, PolicyProvenance.OPAQUE, document, node.id, attribute)
    recovered_as_a_whole = provenance is PolicyProvenance.RECOVERED_ASSUMED
    if recovered_as_a_whole:
        document = _marked(document, range(len(document.statements)))
    ways = _alternatives(options, texts, document, reading, recovered_as_a_whole)
    assumptions = (*whole, *(entry for entry in reading.assumptions if entry not in whole))
    return RolePolicy(
        label,
        provenance,
        document,
        node.id,
        attribute,
        assumptions,
        alternatives=ways or (),
        too_many_ways=ways is None,
    )


def _alternatives(
    options: Sequence[ir_documents.SingleDocument | None],
    texts: Sequence[str | None],
    union: Policy,
    reading: _Reading,
    recovered: bool,
) -> tuple[PolicyDocument, ...] | None:
    """``RolePolicy.alternatives`` of a policy that was read as ``union``.

    ``options`` are the documents a condition chooses between, or the one document
    when none does, each with its text where the input holds it as text. Empty when
    no condition decides anything; None when the ways are more than
    ``MAX_ALTERNATIVES``. With ``recovered`` every statement of every alternative is
    marked, as every statement of ``union`` is.
    """
    label = union.source
    if len(options) == 1 and not _holds_choice(options[0]):
        return ()
    found: list[PolicyDocument] = []
    for option, text in zip(options, texts):
        if option is None:
            # The attribute is not set in this case: no statement at all
            found.append(Policy((), union.version, label))
            continue
        if isinstance(option, ir_documents.OpaqueDocument):
            found.append(OpaquePolicy(option.explanation, label))
            continue
        if text is not None and isinstance(option, ir_documents.RenderedDocument):
            # Text holds no choice: the document is what AWS is given
            found.append(load_policy(text, source=label))
            continue
        ways = _ways(option.document, MAX_ALTERNATIVES - len(found))
        if ways is None:
            return None
        for way in ways:
            if not isinstance(way, ir.MapValue):
                continue  # dropping keys keeps a mapping a mapping; never reached
            local = _Reading(reading.node, reading.attribute, reading.graph)
            try:
                parsed = load_policy(_tree(way, local), source=label)
            except _UnreadableError as problem:
                found.append(OpaquePolicy(str(problem), label, over_limit=problem.over_limit))
                continue
            if isinstance(parsed, Policy):
                parsed = _marked(parsed, local.marked)
            found.append(parsed)
    if len(found) > MAX_ALTERNATIVES:
        return None
    if recovered:
        found = [
            _marked(way, range(len(way.statements))) if isinstance(way, Policy) else way
            for way in found
        ]
    return tuple(dict.fromkeys(found))


def _holds_choice(option: ir_documents.SingleDocument | None) -> bool:
    """Whether a condition of the template decides a value inside a document tree."""
    if not isinstance(option, (ir_documents.RenderedDocument, ir_documents.RecoveredDocument)):
        return False
    return holds_choice(option.document)


def holds_choice(value: ir.Value | None) -> bool:
    """Whether a condition of the template decides ``value`` or a part of it."""
    stack: list[ir.Value | None] = [value]
    while stack:
        current = stack.pop()
        if isinstance(current, ir.Choice):
            return True
        if isinstance(current, ir.ListValue):
            stack.extend(current.items)
        elif isinstance(current, ir.MapValue):
            stack.extend(child for _, child in current.entries)
    return False


def ways_of(value: ir.Value | None) -> list[ir.Value | None] | None:
    """``value`` in each way the conditions of the template in it can fall.

    Each way holds no ``Choice``; the conditions are taken as independent of each
    other, and a way may repeat another. None when there are more than
    ``MAX_ALTERNATIVES``.
    """
    return _ways(value, MAX_ALTERNATIVES)


def _ways(value: ir.Value | None, cap: int) -> list[ir.Value | None] | None:
    """``value`` in each way the choices in it can fall, each with no choice left.

    The choices are taken as independent of each other. An option that is not set
    (``AWS::NoValue``) leaves the member of a list, or the key of a mapping, out. None
    when the ways are more than ``cap``.
    """
    if value is None or isinstance(value, ir.Scalar):
        return [value]
    if isinstance(value, ir.Choice):
        found: list[ir.Value | None] = []
        for option in value.options:
            more = _ways(option, cap - len(found))
            if more is None:
                return None
            found.extend(more)
        return found if len(found) <= cap else None
    if isinstance(value, ir.ListValue):
        lists: list[tuple[ir.Value, ...]] = [()]
        for item in value.items:
            choices = _ways(item, cap)
            if choices is None or len(lists) * len(choices) > cap:
                return None
            lists = [
                (*done, choice) if choice is not None else done
                for done in lists
                for choice in choices
            ]
        return [ir.ListValue(items, value.rest) for items in lists]
    maps: list[tuple[tuple[str, ir.Value], ...]] = [()]
    for key, child in value.entries:
        choices = _ways(child, cap)
        if choices is None or len(maps) * len(choices) > cap:
            return None
        maps = [
            (*done, (key, choice)) if choice is not None else done
            for done in maps
            for choice in choices
        ]
    return [ir.MapValue(entries, value.rest) for entries in maps]


def conditional_as_a_whole(policy: RolePolicy, assumptions: Sequence[PathAssumption]) -> RolePolicy:
    """``policy`` as it applies under ``assumptions``: every statement of it conditional.

    That is how a policy reaches a role it is attached to through a reference that is
    not certain. An opaque policy stays what it is: nothing of it is known anyway.
    """
    if not assumptions or isinstance(policy.document, OpaquePolicy):
        return policy
    document = _marked(policy.document, range(len(policy.document.statements)))
    merged = dict.fromkeys((*policy.assumptions, *assumptions))
    return replace(policy, document=document, assumptions=tuple(merged))


def _recovered(found: ir_documents.RecoveredDocument) -> PathAssumption:
    """The assumption a document that was rebuilt from a data source rests on."""
    return PathAssumption(AssumptionKind.RECOVERED_DOCUMENT, found.source, found.assumption)


def _text(value: ir.Value | None) -> str | None:
    """The text of a value the input holds as text, else None."""
    return value.text if isinstance(value, ir.Scalar) else None


def _texts(value: ir.Value | None, choice: ir_documents.DocumentChoice) -> tuple[str | None, ...]:
    """For each document of a choice, the text the input holds it as, where it does.

    The documents of a choice are those of the options of the value, in order, with an
    option that is itself a choice replaced by what it chooses between. Should the two
    ever not line up, no document is taken to be held as text: each is then read from
    its tree, which says the same except for what AWS refuses in the text itself.
    """
    leaves: list[ir.Value | None] = []
    stack: list[ir.Value | None] = [value]
    while stack:
        current = stack.pop()
        if isinstance(current, ir.Choice):
            stack.extend(reversed(current.options))
        else:
            leaves.append(current)
    if len(leaves) != len(choice.options):
        return (None,) * len(choice.options)
    return tuple(_text(leaf) for leaf in leaves)


def _choice_of_documents(label: str) -> PathAssumption:
    return PathAssumption(
        AssumptionKind.CONDITIONAL_REFERENCE,
        label,
        "The policy document is one of several; a condition of the template (Fn::If) "
        "decides between them when the template is deployed.",
    )


def _marked(policy: Policy, indexes: Iterable[int]) -> Policy:
    """``policy`` with the statements at ``indexes`` marked as holding under an assumption."""
    wanted = set(indexes)
    if not wanted:
        return policy
    statements = tuple(
        assumed(statement) if index in wanted else statement
        for index, statement in enumerate(policy.statements)
    )
    return replace(policy, statements=statements)


def _document(
    found: ir_documents.SingleDocument | None,
    text: str | None,
    label: str,
    reading: _Reading,
) -> PolicyDocument:
    """One document that is not a choice, as the evaluator takes it.

    ``text`` is the document as text, where the input holds it so.
    """
    if found is None:
        raise _UnreadableError("the input sets no policy document here")
    if isinstance(found, ir_documents.OpaqueDocument):
        raise _UnreadableError(found.explanation)
    if text is not None and isinstance(found, ir_documents.RenderedDocument):
        # The input holds the text: what AWS is given
        return load_policy(text, source=label)
    parsed = load_policy(_tree(found.document, reading), source=label)
    if isinstance(parsed, OpaquePolicy):
        return parsed
    return _marked(parsed, reading.marked)


_ONE_OF_SEVERAL = "one of the documents a condition chooses between"


def _chosen(
    choice: ir_documents.DocumentChoice,
    texts: Sequence[str | None],
    label: str,
    reading: _Reading,
) -> tuple[Policy, tuple[PathAssumption, ...]]:
    """The documents a condition chooses between as one policy; see the module docstring.

    Returns the policy and the assumptions of the alternatives that were rebuilt from a
    data source. With a rebuilt alternative the policy is a recovered one, of which the
    caller marks every statement: what a rebuilt alternative states is not certain,
    whichever others state it too.
    """
    options: list[Policy | None] = []
    recovered: dict[PathAssumption, None] = {}
    for option, text in zip(choice.options, texts):
        if option is None:
            # The attribute is not set in this case: no policy at all
            options.append(None)
            continue
        local = _Reading(reading.node, reading.attribute, reading.graph)
        try:
            parsed = _document(option, text, label, local)
        except _UnreadableError as problem:
            raise _UnreadableError(f"{_ONE_OF_SEVERAL}: {problem}") from None
        if isinstance(parsed, OpaquePolicy):
            raise _UnreadableError(
                f"{_ONE_OF_SEVERAL}: {parsed.reason}", over_limit=parsed.over_limit
            )
        if isinstance(option, ir_documents.RecoveredDocument):
            recovered.setdefault(_recovered(option))
        # The positions of one option are not those of the union: its assumptions are
        # kept, and every statement of the union that is not in all options is marked
        for entry in local.assumptions:
            reading.assumptions.setdefault(entry)
        options.append(parsed)
    policies = [option for option in options if option is not None]
    if not policies:
        raise _UnreadableError("the input sets no policy document here")
    versions = {policy.version for policy in policies}
    if len(versions) != 1:
        raise _UnreadableError("a condition chooses between documents of different versions")
    counts: dict[Statement, int] = {}
    for policy in policies:
        for statement in dict.fromkeys(policy.statements):
            counts[statement] = counts.get(statement, 0) + 1
    # MAY: every statement of every alternative. MUST: the ones all of them hold.
    statements = dict.fromkeys(
        statement if count == len(options) else assumed(statement)
        for statement, count in counts.items()
    )
    return Policy(tuple(statements), versions.pop(), label), tuple(recovered)


def unknown_reason(value: ir.Value | None) -> str:
    """Why a value is not known, as one clause; empty when nothing says."""
    stack: list[ir.Value | None] = [value]
    while stack:
        current = stack.pop()
        if isinstance(current, ir.Scalar):
            for segment in current.segments:
                if isinstance(segment, ir.Unknown):
                    return segment.explanation
        elif isinstance(current, (ir.ListValue, ir.MapValue)):
            stack.append(current.rest)
        elif isinstance(current, ir.Choice):
            return ir.UnknownReason.CONDITION.explanation
    return ""


def _closed(value: ir.MapValue | ir.ListValue, what: str) -> None:
    """Refuse a container that may hold more than it lists."""
    if value.rest is not None:
        reason = unknown_reason(value.rest) or "it may hold more than the input shows"
        raise _UnreadableError(f"{what} is not known in full: {reason}")


def _tree(document: ir.MapValue, reading: _Reading) -> dict[str, object]:
    """A resolved document as the plain tree ``parse_policy`` reads."""
    _closed(document, "the policy document")
    tree: dict[str, object] = {}
    for key, child in document.entries:
        if key == "Statement":
            tree[key] = _statements(child, reading)
        elif key == "Version":
            if not isinstance(child, ir.Scalar):
                raise _UnreadableError("the Version of the policy depends on a condition")
            tree[key] = _text_or_value(child, reading, None)
        else:
            # Id is not read; any other element is one AWS refuses, which the parser says
            tree[key] = ""
    return tree


def _statements(value: ir.Value, reading: _Reading) -> list[object]:
    statements: list[object] = []
    for index, element in enumerate(ir.elements(value)):
        if not isinstance(element.value, ir.MapValue):
            reason = unknown_reason(element.value)
            if not reason:
                # Text where a statement belongs: AWS refuses it, and the parser says so
                statements.append(_text_or_value(element.value, reading, None))
                continue
            raise _UnreadableError(f"statement {index} of the policy is not known: {reason}")
        if not element.definite:
            reading.chosen(index)
        statements.append(_statement(element.value, index, reading))
    return statements


def _statement(statement: ir.MapValue, index: int, reading: _Reading) -> dict[str, object]:
    _closed(statement, f"statement {index} of the policy")
    tree: dict[str, object] = {}
    for key, child in statement.entries:
        if key in _VALUE_LISTS:
            tree[key] = _values(child, _VALUE_LISTS[key], key, index, reading)
        elif key in ("Principal", "NotPrincipal"):
            tree[key] = _principal(child, key, index, reading)
        elif key == "Condition":
            tree[key] = _condition(child, index, reading)
        elif key == "Effect":
            if not isinstance(child, ir.Scalar):
                raise _UnreadableError(f"the Effect of statement {index} depends on a condition")
            tree[key] = _text_or_value(child, reading, None)
        elif key == "Sid":
            tree[key] = _text_or_value(child, reading, None) if isinstance(child, ir.Scalar) else ""
        else:
            tree[key] = ""
    return tree


def _values(
    value: ir.Value, position: ValuePosition, element: str, index: int, reading: _Reading
) -> list[object]:
    """The entries of an element that takes one string or a list of them."""
    values: list[object] = []
    for member in ir.elements(value):
        if not member.definite:
            if element in _NEGATED:
                raise _UnreadableError(
                    f"{element} of statement {index} holds a value that depends on a condition"
                )
            reading.chosen(index)
        if isinstance(member.value, ir.MapValue):
            # A mapping where a string belongs: AWS refuses it, and the parser says so
            values.append({})
        else:
            values.append(_text_or_value(member.value, reading, index, position))
    return values


def _principal(value: ir.Value, element: str, index: int, reading: _Reading) -> object:
    if isinstance(value, ir.Scalar):
        return _text_or_value(value, reading, index)
    if not isinstance(value, ir.MapValue):
        raise _UnreadableError(f"{element} of statement {index} depends on a condition")
    _closed(value, f"{element} of statement {index}")
    tree: dict[str, object] = {}
    for kind, child in value.entries:
        position = ValuePosition.PRINCIPAL if kind == "AWS" else ValuePosition.OTHER
        tree[kind] = _values(child, position, element, index, reading)
    return tree


def _condition(value: ir.Value, index: int, reading: _Reading) -> object:
    """A Condition block; one that holds a choice or an open part is not listed at all."""
    if not isinstance(value, ir.MapValue):
        # A parameter, a choice: the statement has conditions that are not known
        return PolicyValue.unresolved()
    if value.rest is not None:
        return PolicyValue.unresolved()
    tree: dict[str, object] = {}
    for operator, keys in value.entries:
        if not isinstance(keys, ir.MapValue) or keys.rest is not None:
            return PolicyValue.unresolved()
        clauses: dict[str, object] = {}
        for key, entries in keys.entries:
            members = ir.elements(entries)
            open_list = isinstance(entries, ir.ListValue) and entries.rest is not None
            if open_list or any(
                not member.definite or isinstance(member.value, ir.MapValue) for member in members
            ):
                return PolicyValue.unresolved()
            clauses[key] = [
                _text_or_value(member.value, reading, index)
                for member in members
                if isinstance(member.value, ir.Scalar)
            ]
        tree[operator] = clauses
    return tree


def _text_or_value(
    value: ir.Scalar,
    reading: _Reading,
    index: int | None,
    position: ValuePosition = ValuePosition.OTHER,
) -> str | PolicyValue:
    """A leaf: plain text when all of it is known, else the converted value.

    ``index`` is the statement the leaf belongs to; what its conversion assumed makes
    that statement conditional. None for a leaf outside the statements.
    """
    text = value.text
    if text is not None:
        return text
    converted = policy_value(value, reading.graph, position)
    if converted.assumptions and index is not None:
        reading.assume(index, converted.assumptions)
    return converted.value
