"""Reference resolution for CloudFormation templates.

``resolve_properties`` turns the ``Properties`` of one resource into a resolved value
(see ``threatcode.ir.values``): every intrinsic function that can be followed inside the
template becomes segments, and everything else becomes an unknown segment that says why.

Followed inside the template:

- ``Ref`` to a resource is a node attribute with access ``ref``; ``Ref`` to a pseudo
  parameter is a pseudo parameter segment; ``Ref`` to ``AWS::NoValue`` removes the
  property;
- ``Fn::GetAtt``, as a list or as ``Resource.Attribute`` text, is a node attribute with
  access ``getatt``;
- ``Fn::Sub``, with or without a variable map, including ``${!Literal}``;
- ``Fn::Join``;
- ``Fn::If``: both branches are kept as a ``Choice`` and their references are marked
  conditional. Conditions are not evaluated.

Not resolvable from the template, so unknown with a reason: template parameters (also
those with a default, since a deployment can override it), ``Fn::ImportValue``,
``Fn::FindInMap`` and every other intrinsic function. References found inside such a
function are kept as what the unknown part reads.

Nothing here guesses the text of a reference: what ``Ref`` returns depends on the
resource type, so the segment records that ``Ref`` was used and leaves the rest to the
consumer.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from typing import Any, Final

from threatcode.ir.values import (
    MAX_ALTERNATIVES,
    MAX_VALUE_DEPTH,
    OVER_BUDGET,
    TOO_DEEP,
    Access,
    Certainty,
    Choice,
    ListValue,
    Literal,
    MapValue,
    NodeAttribute,
    PseudoParameter,
    ResolutionBudget,
    Scalar,
    Segment,
    Unknown,
    UnknownReason,
    Value,
    literal_text,
    node_attributes,
    scalar,
)

# The pseudo parameters CloudFormation defines. AWS::NoValue is not a value: it removes
# the property it stands in.
PSEUDO_PARAMETERS: Final = frozenset(
    {
        "AWS::AccountId",
        "AWS::NotificationARNs",
        "AWS::Partition",
        "AWS::Region",
        "AWS::StackId",
        "AWS::StackName",
        "AWS::URLSuffix",
    }
)
_NO_VALUE: Final = "AWS::NoValue"

# ${Name}, ${Name.Attribute}, ${AWS::Region} or ${!Literal} inside Fn::Sub text
_SUB_VARIABLE: Final = re.compile(r"\$\{([^}]*)\}")

# The alternatives of one piece of text: each is a run of segments
_Alternatives = list[tuple[Segment, ...]]


class TemplateResolver:
    """Resolves property values against the names one template defines."""

    def __init__(self, template: Mapping[str, Any], budget: ResolutionBudget) -> None:
        resources = template.get("Resources")
        parameters = template.get("Parameters")
        self._resources = frozenset(
            name
            for name, definition in (resources.items() if isinstance(resources, Mapping) else ())
            if isinstance(definition, Mapping)
        )
        self._parameters = frozenset(parameters if isinstance(parameters, Mapping) else ())
        self._budget = budget

    def resolve_properties(self, properties: object) -> MapValue:
        """Resolve the ``Properties`` of one resource."""
        value = self._resolve(properties, 0, Certainty.DEFINITE)
        return value if isinstance(value, MapValue) else MapValue()

    # -- Values ----------------------------------------------------------------------------

    def _resolve(self, node: object, depth: int, certainty: Certainty) -> Value | None:
        """Resolve one value; None means that it is not set (null or AWS::NoValue)."""
        if node is None:
            return None
        if not self._budget.spend():
            return OVER_BUDGET
        if isinstance(node, (str, bool, int, float)):
            return scalar((Literal(literal_text(node)),))
        if depth >= MAX_VALUE_DEPTH:
            return TOO_DEEP
        if isinstance(node, Mapping):
            function = _intrinsic_name(node)
            if function is not None:
                return self._intrinsic(function, node[function], depth, certainty)
            entries: list[tuple[str, Value]] = []
            for key, child in node.items():
                value = self._resolve(child, depth + 1, certainty)
                if value is not None:
                    entries.append((str(key), value))
                if self._budget.exhausted:
                    break
            return MapValue(tuple(entries))
        if isinstance(node, (list, tuple)):
            items: list[Value] = []
            for child in node:
                value = self._resolve(child, depth + 1, certainty)
                # AWS::NoValue as a list member removes the member
                if value is not None:
                    items.append(value)
                if self._budget.exhausted:
                    break
            return ListValue(tuple(items))
        # A type neither loader produces (a date from a caller's own YAML load, for one)
        return scalar((Literal(str(node)),))

    def _intrinsic(
        self, function: str, argument: object, depth: int, certainty: Certainty
    ) -> Value | None:
        if function == "Ref":
            if argument == _NO_VALUE:
                return None
            return Scalar((self._ref(argument, certainty),))
        if function == "Fn::GetAtt":
            return Scalar((self._get_att(argument, depth, certainty),))
        if function == "Fn::Sub":
            return _from_alternatives(self._sub(argument, depth, certainty))
        if function == "Fn::Join":
            return _from_alternatives(self._join(argument, depth, certainty))
        if function == "Fn::If":
            return self._if(argument, depth)
        return Scalar((self._not_evaluated(function, argument, depth, certainty),))

    # -- Ref and Fn::GetAtt ------------------------------------------------------------------

    def _ref(self, name: object, certainty: Certainty) -> Segment:
        if not isinstance(name, str):
            return Unknown(UnknownReason.MALFORMED_INTRINSIC, "Ref")
        if name in PSEUDO_PARAMETERS:
            return PseudoParameter(name)
        if name in self._resources:
            return NodeAttribute(name, "", Access.REF, certainty)
        if name in self._parameters:
            return Unknown(UnknownReason.PARAMETER, name)
        return Unknown(UnknownReason.UNDEFINED_REFERENCE, name)

    def _get_att(self, argument: object, depth: int, certainty: Certainty) -> Segment:
        resource: object
        attribute: object
        if isinstance(argument, str) and "." in argument:
            # Only the first dot separates: an attribute may hold dots (Endpoint.Address)
            resource, attribute = argument.split(".", 1)
        elif isinstance(argument, (list, tuple)) and len(argument) == 2:
            resource, attribute = argument
        else:
            return Unknown(UnknownReason.MALFORMED_INTRINSIC, "Fn::GetAtt")
        if not isinstance(resource, str):
            return Unknown(UnknownReason.MALFORMED_INTRINSIC, "Fn::GetAtt")

        name: str | None
        if isinstance(attribute, str):
            name = attribute
        else:
            # The attribute name may itself be a Ref to a parameter
            resolved = self._resolve(attribute, depth + 1, certainty)
            name = resolved.text if isinstance(resolved, Scalar) else None
        if resource not in self._resources:
            return Unknown(UnknownReason.UNDEFINED_REFERENCE, f"{resource}.{name or '?'}")
        if name is None:
            # Which attribute is read is decided at deploy time; that the resource is
            # read is certain
            reads = (NodeAttribute(resource, "", Access.GET_ATT, certainty),)
            return Unknown(UnknownReason.UNSUPPORTED_INTRINSIC, "Fn::GetAtt", reads)
        return NodeAttribute(resource, name, Access.GET_ATT, certainty)

    # -- Fn::Sub and Fn::Join ----------------------------------------------------------------

    def _sub(self, argument: object, depth: int, certainty: Certainty) -> _Alternatives:
        variables: Mapping[str, object] = {}
        template = argument
        if isinstance(argument, (list, tuple)) and len(argument) == 2:
            template, declared = argument
            if not isinstance(declared, Mapping):
                return [(Unknown(UnknownReason.MALFORMED_INTRINSIC, "Fn::Sub"),)]
            variables = declared
        if not isinstance(template, str):
            return [(Unknown(UnknownReason.MALFORMED_INTRINSIC, "Fn::Sub"),)]

        pieces: list[_Alternatives] = []
        position = 0
        for match in _SUB_VARIABLE.finditer(template):
            pieces.append([(Literal(template[position : match.start()]),)])
            position = match.end()
            name = match.group(1).strip()
            if name.startswith("!"):
                # ${!Literal} is the text ${Literal}
                pieces.append([(Literal("${" + name[1:] + "}"),)])
            elif name in variables:
                pieces.append(self._text(variables[name], depth + 1, certainty))
            elif "." in name and name not in PSEUDO_PARAMETERS:
                pieces.append([(self._get_att(name, depth, certainty),)])
            elif name == _NO_VALUE:
                pieces.append([()])
            else:
                pieces.append([(self._ref(name, certainty),)])
            if not self._budget.spend():
                return [(Unknown(UnknownReason.BUDGET),)]
        pieces.append([(Literal(template[position:]),)])
        return self._concatenate(pieces, "Fn::Sub")

    def _join(self, argument: object, depth: int, certainty: Certainty) -> _Alternatives:
        if not (isinstance(argument, (list, tuple)) and len(argument) == 2):
            return [(Unknown(UnknownReason.MALFORMED_INTRINSIC, "Fn::Join"),)]
        delimiter, members = argument
        if not isinstance(delimiter, str):
            return [(Unknown(UnknownReason.MALFORMED_INTRINSIC, "Fn::Join"),)]
        if not isinstance(members, (list, tuple)):
            # The list comes from a function (Fn::Split, a list parameter): its members
            # are not in the template
            return [(self._not_evaluated("Fn::Join", members, depth, certainty),)]

        pieces: list[_Alternatives] = []
        for member in members:
            text = self._text(member, depth + 1, certainty)
            if pieces:
                pieces.append([(Literal(delimiter),)])
            pieces.append(text)
            if self._budget.exhausted:
                return [(Unknown(UnknownReason.BUDGET),)]
        return self._concatenate(pieces, "Fn::Join")

    def _text(self, node: object, depth: int, certainty: Certainty) -> _Alternatives:
        """Resolve a value that stands where text is expected."""
        if depth >= MAX_VALUE_DEPTH:
            return [TOO_DEEP.segments]
        return self._alternatives(self._resolve(node, depth, certainty))

    def _alternatives(self, value: Value | None) -> _Alternatives:
        if value is None:
            # AWS::NoValue where text is expected contributes nothing
            return [()]
        if isinstance(value, Scalar):
            return [value.segments]
        if isinstance(value, Choice):
            found: _Alternatives = []
            for option in value.options:
                for alternative in self._alternatives(option):
                    if alternative not in found:
                        found.append(alternative)
            return found
        # A list or a mapping where text is expected
        return [(Unknown(UnknownReason.MALFORMED_INTRINSIC, "not text", node_attributes(value)),)]

    def _concatenate(self, pieces: list[_Alternatives], function: str) -> _Alternatives:
        """Every way to pick one alternative per piece, each joined into one run."""
        total = 1
        for piece in pieces:
            total *= len(piece)
            if total > MAX_ALTERNATIVES:
                reads = node_attributes(
                    ListValue(
                        tuple(Scalar(alternative) for piece in pieces for alternative in piece)
                    )
                )
                return [(Unknown(UnknownReason.TOO_MANY_ALTERNATIVES, function, reads),)]
        runs: _Alternatives = [()]
        for piece in pieces:
            runs = [run + alternative for run in runs for alternative in piece]
            self._budget.spend(len(runs))
        return runs

    # -- Fn::If and everything that is not evaluated -----------------------------------------

    def _if(self, argument: object, depth: int) -> Value | None:
        if not (isinstance(argument, (list, tuple)) and len(argument) == 3):
            return Scalar((Unknown(UnknownReason.MALFORMED_INTRINSIC, "Fn::If"),))
        _condition, when_true, when_false = argument
        options: list[Value | None] = []
        for branch in (when_true, when_false):
            option = self._resolve(branch, depth + 1, Certainty.CONDITIONAL)
            # A nested Fn::If adds its options to this one
            for member in option.options if isinstance(option, Choice) else (option,):
                if member not in options:
                    options.append(member)
        if options == [None]:
            return None
        return Choice(tuple(options))

    def _not_evaluated(
        self, function: str, argument: object, depth: int, certainty: Certainty
    ) -> Unknown:
        """An unknown segment for a function that is not followed.

        The references inside its arguments are kept as what it reads: that the template
        refers to them is as certain as the function call itself, while what the function
        makes of them is not known.
        """
        inner = self._resolve(argument, depth + 1, certainty)
        reads = node_attributes(inner)
        if function == "Fn::ImportValue":
            export = inner.text if isinstance(inner, Scalar) else None
            return Unknown(UnknownReason.IMPORT_VALUE, export or "", reads)
        if function == "Fn::FindInMap":
            name = argument[0] if isinstance(argument, (list, tuple)) and argument else None
            return Unknown(UnknownReason.FIND_IN_MAP, name if isinstance(name, str) else "", reads)
        return Unknown(UnknownReason.UNSUPPORTED_INTRINSIC, function, reads)


def _intrinsic_name(node: Mapping[Any, Any]) -> str | None:
    """The intrinsic function a mapping stands for, if it is one.

    An intrinsic function is a mapping with exactly one key, ``Ref`` or ``Fn::...``.
    ``Condition`` is left alone: outside the ``Conditions`` section a mapping with that
    one key is an IAM statement fragment far more often than a condition reference.
    """
    if len(node) != 1:
        return None
    (key,) = node
    if key == "Ref" or (isinstance(key, str) and key.startswith("Fn::")):
        return str(key)
    return None


def _from_alternatives(alternatives: _Alternatives) -> Value:
    scalars: list[Scalar] = []
    for alternative in alternatives:
        candidate = scalar(alternative)
        if candidate not in scalars:
            scalars.append(candidate)
    if len(scalars) == 1:
        return scalars[0]
    return Choice(tuple(scalars))
