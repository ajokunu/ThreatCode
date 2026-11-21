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

What CloudFormation writes or rewrites when it processes the template is unknown too,
never absent, because the template does not show the result:

- ``Fn::Transform`` hands the mapping it is a key of to a macro (``AWS::Include`` adds
  the content of a file), which can add to it and replace what stands beside it. The
  mapping as a whole is one unknown value; as the ``Properties`` of a resource, or
  beside them, it makes the resource unknown as a whole.
- A key of the form ``Fn::ForEach::Name`` (``AWS::LanguageExtensions``) generates keys
  into the mapping that holds it. The keys the mapping states are resolved as stated,
  and the mapping is open: a key it does not state is unknown.
- A ``Transform`` at the top of the template: see ``template_transforms``.
- A dynamic reference, ``{{resolve:ssm:name}}`` or ``{{resolve:secretsmanager:id}}``
  inside text, is replaced by a value CloudFormation fetches when it deploys the stack.
  The text the template states there is not what is deployed, so that part of the
  scalar is unknown, also when the reference is put together by ``Fn::Join`` or
  ``Fn::Sub``.

Nothing here guesses the text of a reference: what ``Ref`` returns depends on the
resource type, so the segment records that ``Ref`` was used and leaves the rest to the
consumer.

When the resolution budget runs out, what was not resolved is unknown with the reason
"budget": a mapping or list that was cut short is open, and a resource that was not
reached is unknown as a whole.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any, Final

from threatcode.ir.values import (
    EMPTY_MAP,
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
    Read,
    ResolutionBudget,
    Scalar,
    Segment,
    Unknown,
    UnknownReason,
    Value,
    literal_text,
    reads_of,
    scalar,
    strongest,
    unknown_map,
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

# {{resolve:service:key}} inside any text: a dynamic reference, resolved at deploy time
_DYNAMIC_OPEN: Final = "{{resolve:"
_DYNAMIC_REFERENCE: Final = re.compile(r"\{\{resolve:([^{}]*)\}\}")

# The key under which a mapping is handed to a macro, and the prefix of the keys that
# AWS::LanguageExtensions expands into generated keys
TRANSFORM_KEY: Final = "Fn::Transform"
FOR_EACH_PREFIX: Final = "Fn::ForEach::"

# The transforms AWS hosts whose effect on a template is limited to constructs this
# resolver recognizes; see template_transforms
LANGUAGE_EXTENSIONS: Final = "AWS::LanguageExtensions"
SERVERLESS: Final = "AWS::Serverless-2016-10-31"
SERVERLESS_TYPES: Final = "AWS::Serverless::"

# The alternatives of one piece of text: each is a run of segments
_Alternatives = list[tuple[Segment, ...]]


@dataclass(frozen=True)
class TemplateTransforms:
    """What the transforms of a template mean for the resources it states."""

    # Every transform the template declares at its top level, in order
    names: tuple[str, ...] = ()
    # The transforms that can rewrite any part of the template, which makes every
    # resource unknown as a whole: a macro, or a snippet that is included
    rewriting: tuple[str, ...] = ()
    # Whether AWS::Serverless resources are replaced by generated ones
    serverless: bool = False
    # Whether the template has a Globals section, which the serverless transform merges
    # into every serverless resource
    serverless_globals: bool = False


def template_transforms(template: Mapping[str, Any]) -> TemplateTransforms:
    """Read what the transforms of a template can change.

    A template-level ``Transform`` names macros that CloudFormation runs over the whole
    template before it deploys it. What that means here, per transform:

    - ``AWS::LanguageExtensions`` only expands the constructs it adds. ``Fn::ForEach``
      is handled where it stands (the mapping that holds it is open, and resources it
      generates are reported by the parser as a gap); ``Fn::Length`` and
      ``Fn::ToJsonString`` are intrinsic functions that are not evaluated, so unknown.
      Everything else in the template is left as stated.
    - ``AWS::Serverless-2016-10-31`` replaces every ``AWS::Serverless::*`` resource by
      resources it generates. The properties of a serverless resource are resolved as
      stated, as the input of the transform, and they are open, because the transform
      sets what the resource does not state. With a ``Globals`` section the transform
      also merges into the mappings and lists a resource does state, so the resource is
      then unknown as a whole.
      The transform also writes into ordinary resources that a serverless resource is
      linked to: an ``S3`` event source adds to the ``NotificationConfiguration`` of
      the bucket it names, which "only accepts a reference to the S3 bucket created in
      this template" (AWS SAM developer guide, sam-property-function-s3, read
      2026-11-20), and a ``Cognito`` event source adds to the ``LambdaConfig`` of its
      user pool. A serverless resource links to another one by referring to it, so
      every ordinary resource that a serverless resource refers to (``Ref``,
      ``Fn::GetAtt``, ``Fn::Sub``, anywhere in its definition) is open at every level:
      what its mappings and lists do not state is unknown, and what they state stays.
      That is wider than the two event sources on purpose, so that it does not depend
      on which property of which serverless type does the linking. An ordinary resource
      that no serverless resource refers to is left as stated. What the transform
      generates (roles, policies, permissions) is not in the template; the parser
      reports that as a gap.
    - Any other name is a macro, or ``AWS::Include`` with a snippet that is not in the
      input. It can rewrite anything, so every resource of the template is unknown as a
      whole. The same holds for ``Fn::Transform`` as a key of the template or of its
      ``Resources`` section.
    """
    names = _transform_names(template.get("Transform"))
    rewriting = [name for name in names if name not in (LANGUAGE_EXTENSIONS, SERVERLESS)]
    resources = template.get("Resources")
    for section in (template, resources):
        if isinstance(section, Mapping) and TRANSFORM_KEY in section:
            rewriting.append(transform_name(section[TRANSFORM_KEY]))
    serverless = SERVERLESS in names
    return TemplateTransforms(
        names=names,
        rewriting=tuple(dict.fromkeys(rewriting)),
        serverless=serverless,
        serverless_globals=serverless and bool(template.get("Globals")),
    )


def _transform_names(declared: object) -> tuple[str, ...]:
    if declared is None:
        return ()
    members = declared if isinstance(declared, (list, tuple)) else (declared,)
    return tuple(transform_name(member) for member in members)


def transform_name(declared: object) -> str:
    """The name of one transform, written as text or as a mapping with ``Name``."""
    if isinstance(declared, str):
        return declared
    if isinstance(declared, Mapping) and isinstance(declared.get("Name"), str):
        return str(declared["Name"])
    return TRANSFORM_KEY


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
        """Resolve the ``Properties`` of one resource.

        Properties that are missing or null are empty: the resource sets nothing.
        Properties that cannot be resolved to a mapping make the resource unknown as a
        whole, never empty.
        """
        if properties is None:
            return EMPTY_MAP
        if self._budget.exhausted:
            return unknown_map(UnknownReason.BUDGET)
        value = self._resolve(properties, 0, Certainty.DEFINITE)
        if isinstance(value, MapValue):
            return value
        if value is None:
            # AWS::NoValue in place of the properties
            return EMPTY_MAP
        if isinstance(value, Scalar) and len(value.segments) == 1:
            if isinstance(value.segments[0], Unknown):
                return MapValue((), value)
        reason = (
            UnknownReason.CONDITION if isinstance(value, Choice) else UnknownReason.MALFORMED_INPUT
        )
        return unknown_map(reason, "Properties is not a mapping", reads_of(value))

    def unknown_properties(
        self, properties: object, reason: UnknownReason, detail: str
    ) -> MapValue:
        """The properties of a resource that is unknown as a whole, for ``reason``.

        What the properties refer to as written is kept as what the unknown resource
        reads, with conditional certainty: the references hold if nothing rewrites them.
        """
        if self._budget.exhausted:
            return unknown_map(UnknownReason.BUDGET)
        written = self._resolve(properties, 0, Certainty.CONDITIONAL)
        return unknown_map(reason, detail, reads_of(written))

    def open_properties(
        self, properties: object, reason: UnknownReason, detail: str, deep: bool = False
    ) -> MapValue:
        """The properties as stated, open: what they do not state is unknown, for ``reason``.

        With ``deep`` every mapping and list below the properties is open as well: a
        key or an item that is not stated is unknown at every level.
        """
        stated = self.resolve_properties(properties)
        rest = Scalar((Unknown(reason, detail),))
        if deep:
            opened = self._opened(stated, rest)
            return opened if isinstance(opened, MapValue) else MapValue((), OVER_BUDGET)
        if stated.rest is not None:
            return stated
        return MapValue(stated.entries, rest)

    def _opened(self, value: Value, rest: Scalar) -> Value:
        """``value`` with every container in it open; what is open already stays so.

        A container the budget does not reach is unknown, never left closed.
        """
        if isinstance(value, Scalar):
            return value
        if not self._budget.spend():
            return OVER_BUDGET
        if isinstance(value, MapValue):
            return MapValue(
                tuple((key, self._opened(child, rest)) for key, child in value.entries),
                value.rest if value.rest is not None else rest,
            )
        if isinstance(value, ListValue):
            return ListValue(
                tuple(self._opened(item, rest) for item in value.items),
                value.rest if value.rest is not None else rest,
            )
        return Choice(
            tuple(
                option if option is None else self._opened(option, rest) for option in value.options
            )
        )

    def reads_as_written(self, node: object) -> tuple[Read, ...]:
        """What a part of the template refers to as it is written, with conditional certainty."""
        return reads_of(self._resolve(node, 0, Certainty.CONDITIONAL))

    # -- Values ----------------------------------------------------------------------------

    def _resolve(self, node: object, depth: int, certainty: Certainty) -> Value | None:
        """Resolve one value; None means that it is not set (null or AWS::NoValue)."""
        if node is None:
            return None
        if not self._budget.spend():
            return OVER_BUDGET
        if isinstance(node, (str, bool, int, float)):
            return _finished(scalar((Literal(literal_text(node)),)))
        if depth >= MAX_VALUE_DEPTH:
            return TOO_DEEP
        if isinstance(node, Mapping):
            if TRANSFORM_KEY in node:
                return Scalar((self._transformed(node, depth),))
            function = _intrinsic_name(node)
            if function is not None:
                return self._intrinsic(function, node[function], depth, certainty)
            return self._mapping(node, depth, certainty)
        if isinstance(node, (list, tuple)):
            items: list[Value] = []
            for child in node:
                if self._budget.exhausted:
                    # The members that were not reached are unknown, not missing
                    return ListValue(tuple(items), OVER_BUDGET)
                value = self._resolve(child, depth + 1, certainty)
                # AWS::NoValue as a list member removes the member
                if value is not None:
                    items.append(value)
            return ListValue(tuple(items))
        # A type neither loader produces (a date from a caller's own YAML load, for one)
        return scalar((Literal(str(node)),))

    def _mapping(self, node: Mapping[Any, Any], depth: int, certainty: Certainty) -> MapValue:
        """Resolve a mapping that is not an intrinsic function call."""
        entries: list[tuple[str, Value]] = []
        generated = ""
        generated_reads: list[Read] = []
        for key, child in node.items():
            if self._budget.exhausted:
                # The keys that were not reached are unknown, not missing
                return MapValue(tuple(entries), OVER_BUDGET)
            if isinstance(key, str) and key.startswith(FOR_EACH_PREFIX):
                # The keys it generates are not in the template. What its body refers to
                # holds for each generated key, which may be none.
                generated = generated or key
                body = self._resolve(child, depth + 1, Certainty.CONDITIONAL)
                generated_reads.extend(reads_of(body))
                continue
            value = self._resolve(child, depth + 1, certainty)
            if value is not None:
                entries.append((str(key), value))
        if not generated:
            return MapValue(tuple(entries))
        rest = Unknown(UnknownReason.TRANSFORM, generated, strongest(generated_reads))
        return MapValue(tuple(entries), Scalar((rest,)))

    def _transformed(self, node: Mapping[Any, Any], depth: int) -> Unknown:
        """The unknown value of a mapping that ``Fn::Transform`` hands to a macro.

        The macro receives the whole mapping and returns what replaces it, so nothing
        the mapping states is known to survive. What it refers to as written is kept as
        what the unknown value reads, with conditional certainty.
        """
        reads: list[Read] = []
        for child in node.values():
            if self._budget.exhausted:
                break
            reads.extend(reads_of(self._resolve(child, depth + 1, Certainty.CONDITIONAL)))
        name = transform_name(node[TRANSFORM_KEY])
        return Unknown(UnknownReason.TRANSFORM, name, strongest(reads))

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
        """Resolve a value that stands where text is expected.

        Plain text is taken as it is written: a dynamic reference may be put together
        from several members, so it is looked for in the text they make as a whole.
        """
        if depth >= MAX_VALUE_DEPTH:
            return [TOO_DEEP.segments]
        if isinstance(node, str):
            if not self._budget.spend():
                return [OVER_BUDGET.segments]
            return [(Literal(node),)]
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
        return [(Unknown(UnknownReason.MALFORMED_INTRINSIC, "not text", reads_of(value)),)]

    def _concatenate(self, pieces: list[_Alternatives], function: str) -> _Alternatives:
        """Every way to pick one alternative per piece, each joined into one run.

        The cost is linear in the number of segments: a piece with one alternative is
        appended to the runs in place, and the cap on alternatives bounds how often the
        runs are copied (at most four pieces can double sixteen runs).
        """
        total = 1
        for piece in pieces:
            total *= len(piece)
            if total > MAX_ALTERNATIVES:
                reads = reads_of(
                    ListValue(
                        tuple(Scalar(alternative) for piece in pieces for alternative in piece)
                    )
                )
                return [(Unknown(UnknownReason.TOO_MANY_ALTERNATIVES, function, reads),)]
        runs: list[list[Segment]] = [[]]
        for piece in pieces:
            if len(piece) == 1:
                for run in runs:
                    run.extend(piece[0])
            else:
                runs = [[*run, *alternative] for run in runs for alternative in piece]
            if not self._budget.spend(len(runs)):
                return [(Unknown(UnknownReason.BUDGET),)]
        return [tuple(run) for run in runs]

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
        reads = reads_of(inner)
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
    ``Fn::ForEach::Name`` is not a function call: it is a key that generates keys.
    """
    if len(node) != 1:
        return None
    (key,) = node
    if key == "Ref":
        return "Ref"
    if isinstance(key, str) and key.startswith("Fn::") and not key.startswith(FOR_EACH_PREFIX):
        return key
    return None


def _from_alternatives(alternatives: _Alternatives) -> Value:
    scalars: list[Scalar] = []
    for alternative in alternatives:
        candidate = _finished(scalar(alternative))
        if candidate not in scalars:
            scalars.append(candidate)
    if len(scalars) == 1:
        return scalars[0]
    return Choice(tuple(scalars))


def _finished(value: Scalar) -> Scalar:
    """Mark the dynamic references in the text of a scalar as unknown.

    A reference that stands whole in literal text becomes one unknown segment, and the
    text around it stays. One that is put together from parts that are not all literal
    (``{{resolve:ssm:`` joined with a parameter) cannot be placed, so the scalar as a
    whole is then one unknown segment that reads what the scalar reads.
    """
    if not any(
        isinstance(segment, Literal) and _DYNAMIC_OPEN in segment.text for segment in value.segments
    ):
        return value
    segments: list[Segment] = []
    for segment in value.segments:
        if not isinstance(segment, Literal) or _DYNAMIC_OPEN not in segment.text:
            segments.append(segment)
            continue
        position = 0
        for match in _DYNAMIC_REFERENCE.finditer(segment.text):
            segments.append(Literal(segment.text[position : match.start()]))
            segments.append(Unknown(UnknownReason.DYNAMIC_REFERENCE, match.group(1)))
            position = match.end()
        rest = segment.text[position:]
        if _DYNAMIC_OPEN in rest:
            # Opened in this text and closed elsewhere, or not at all
            return Scalar((Unknown(UnknownReason.DYNAMIC_REFERENCE, "", reads_of(value)),))
        segments.append(Literal(rest))
    return scalar(segments)
