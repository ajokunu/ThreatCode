"""Reference resolution for CloudFormation templates.

``resolve_properties`` turns the ``Properties`` of one resource into a resolved value
(see ``threatcode.ir.resolved``): every intrinsic function that can be followed inside the
template becomes segments, and everything else becomes an unknown segment that says why.

Followed inside the template:

- ``Ref`` to a resource is a node attribute with access ``ref``; ``Ref`` to a pseudo
  parameter is a pseudo parameter segment; ``Ref`` to ``AWS::NoValue`` removes the
  property;
- ``Fn::GetAtt``, as a list or as ``Resource.Attribute`` text, is a node attribute with
  access ``getatt``;
- ``Fn::Sub``, with or without a variable map, including ``${!Literal}``;
- ``Fn::Join``. ``AWS::NoValue`` as a member of ``Fn::Join``, or as a variable of
  ``Fn::Sub``, makes the whole value unknown: the documentation says what
  ``AWS::NoValue`` does as the return value of ``Fn::If`` for a property ("Removes the
  corresponding resource property", AWS CloudFormation User Guide, pseudo parameters)
  and the ``Fn::Join`` page does not mention it (Template Reference, both read
  2026-11-21), so whether the member, its delimiter or the whole value is dropped is
  not known;
- ``Fn::If``: both branches are kept as a ``Choice`` and their references are marked
  conditional. Conditions are not evaluated. A choice between two values that are no
  choice themselves carries the name of its condition (``Choice.condition``), so that
  two ``Fn::If`` on one condition are known to fall the same way; one with a nested
  ``Fn::If`` in a branch, or with two equal branches, is a choice of its own.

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
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Any, Final

from threatcode.agentcore.kinds import CLOUDFORMATION_PREFIX
from threatcode.ir._build import (
    MAX_ALTERNATIVES,
    MAX_VALUE_DEPTH,
    Complete,
    Proof,
    ResolutionBudget,
    Unknowns,
    absent,
    budget_for,
    closed_list,
    closed_map,
    collect_references,
    known,
    literal_text,
    open_list,
    open_map,
    scalar,
    strongest,
    unique_values,
    whole_unknown,
)
from threatcode.ir.attributes import Resolution, UnitResolution
from threatcode.ir.resolved import (
    Access,
    Certainty,
    Choice,
    Gap,
    GapReason,
    ListValue,
    Literal,
    MapValue,
    NodeAttribute,
    PseudoParameter,
    Read,
    Scalar,
    Segment,
    Unknown,
    UnknownReason,
    Value,
    reads_of,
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
      that no serverless resource refers to is left as stated, and that needs proof:
      everything that is not shown to be one ordinary resource counts as a serverless
      one (an entry that ``Fn::ForEach`` generates resources from, a definition a macro
      rewrites, an entry without a plain type), ``Globals`` count as part of every
      serverless resource, and as soon as one of them holds a reference that names
      nothing the template defines (inside ``Fn::ForEach`` the name is built from the
      loop variable), every ordinary resource is open; see ``named_as_written`` and
      the parser. What the transform generates (roles, policies, permissions) is not
      in the template; the parser reports that as a gap.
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
        # How many references could not be placed on a name the template defines, so
        # far: see named_as_written
        self._unplaced = 0
        # The resource whose values are being resolved; see _begin
        self._unknowns = Unknowns("")
        self._unstated: Complete | tuple[UnknownReason, str] = Complete.STATED_IN_FULL
        self._deep = False

    def resolve_properties(
        self,
        properties: object,
        address: str,
        unstated: Complete | tuple[UnknownReason, str],
        deep: bool = False,
    ) -> MapValue:
        """Resolve the ``Properties`` of the resource ``address``.

        ``unstated`` says what a key holds that the properties do not state. It is
        either the proof that nothing is set there, which the caller has to bring
        (``Complete.STATED_IN_FULL``: nothing rewrites the resource or writes into it),
        or the reason and detail for which it is unknown (a transform sets what the
        resource does not state). With ``deep`` that holds for every mapping and list
        below the properties as well, and not only for the properties themselves.

        Properties that are missing or null state nothing. Properties that cannot be
        resolved to a mapping make the resource unknown as a whole, never empty.
        """
        self._begin(address, unstated, deep)
        if properties is None:
            return self._map([], 0)
        if self._budget.exhausted:
            return self._unknowns.whole(UnknownReason.BUDGET)
        value = self._resolve(properties, 0, Certainty.DEFINITE)
        if isinstance(value, MapValue):
            return value
        if value is None:
            # AWS::NoValue in place of the properties
            return self._map([], 0)
        if (
            isinstance(value, Scalar)
            and len(value.segments) == 1
            and isinstance(value.segments[0], Unknown)
        ):
            return open_map((), value)
        reason = (
            UnknownReason.CONDITION if isinstance(value, Choice) else UnknownReason.MALFORMED_INPUT
        )
        return self._unknowns.whole(reason, "Properties is not a mapping", self._reads(value))

    def unknown_properties(
        self, properties: object, reason: UnknownReason, detail: str, address: str
    ) -> MapValue:
        """The properties of a resource that is unknown as a whole, for ``reason``.

        What the properties refer to as written is kept as what the unknown resource
        reads, with conditional certainty: the references hold if nothing rewrites them.
        """
        self._begin(address, (reason, detail), True)
        if self._budget.exhausted:
            return self._unknowns.whole(UnknownReason.BUDGET)
        written = self._resolve(properties, 0, Certainty.CONDITIONAL)
        return self._unknowns.whole(reason, detail, self._reads(written))

    def _begin(
        self, address: str, unstated: Complete | tuple[UnknownReason, str], deep: bool
    ) -> None:
        """Start on the values of one resource: its unknown parts, and what it leaves unstated."""
        self._unknowns = Unknowns(address)
        self._unstated = unstated
        self._deep = deep

    def _reads(self, value: Value | None) -> tuple[Read, ...]:
        """What a value reads, to be carried by an unknown part that stands in for it.

        One unit per read that is carried: an unknown part inside an unknown part
        inside an unknown part hands the same reads on at every level, and that is work.
        Reads the budget does not cover are not carried; the budget being used up marks
        the resource as truncated.
        """
        reads = reads_of(value)
        return reads if self._budget.spend(len(reads)) else ()

    def _map(self, entries: list[tuple[str, Value]], depth: int) -> MapValue:
        """A mapping that the template states to its end; see ``_rest``."""
        rest = self._rest(depth)
        if isinstance(rest, Complete):
            return closed_map(entries, rest)
        return open_map(entries, rest)

    def _list(self, items: list[Value], depth: int) -> ListValue:
        """A list that the template states to its end; see ``_rest``."""
        rest = self._rest(depth)
        if isinstance(rest, Complete):
            return closed_list(items, rest)
        return open_list(items, rest)

    def _rest(self, depth: int) -> Complete | Scalar:
        """What a container at ``depth`` below the properties holds beyond what it states.

        The proof that it holds nothing more is the one the caller of
        ``resolve_properties`` brought; without it, an unknown part of its own that
        says why. ``depth`` is 0 for the properties themselves.
        """
        if isinstance(self._unstated, Complete):
            return self._unstated
        if depth == 0 or self._deep:
            reason, detail = self._unstated
            return self._unknowns.scalar(reason, detail)
        # Only the properties themselves are open: what a transform sets beside them.
        # The containers below are as the template states them
        return Complete.STATED_IN_FULL

    def reads_as_written(self, node: object) -> tuple[Read, ...]:
        """What a part of the template refers to as it is written, with conditional certainty."""
        self._begin("", Complete.STATED_IN_FULL, False)
        return reads_of(self._resolve(node, 0, Certainty.CONDITIONAL))

    def named_as_written(self, node: object) -> frozenset[str] | None:
        """The resources a part of the template names; None when not all of them can be told.

        The answer is a set only on proof that it is complete: every ``Ref``,
        ``Fn::GetAtt`` and ``Fn::Sub`` variable in the part was placed on a name the
        template defines (a resource, a parameter, a pseudo parameter), and the part was
        read to its end. It is None as soon as one reference names something the
        template does not define (inside ``Fn::ForEach`` the name is built from the loop
        variable, ``Bucket${Name}``), has an argument that is not a plain name (the
        language extensions allow a function there), stands in a function call of the
        wrong shape or in a mapping that a macro rewrites, or was not reached because of
        the depth limit or the budget.
        """
        before = self._unplaced
        reads = self.reads_as_written(node)
        if self._unplaced != before or self._budget.exhausted:
            return None
        return frozenset(read.address for read in reads if isinstance(read, NodeAttribute))

    # -- Values ----------------------------------------------------------------------------

    def _resolve(self, node: object, depth: int, certainty: Certainty) -> Value | None:
        """Resolve one value; None means that it is not set (null or AWS::NoValue)."""
        # One unit per value that is looked at, a null included
        if not self._budget.spend():
            return self._unknowns.over_budget()
        if node is None:
            return absent(Complete.NO_VALUE)
        if isinstance(node, (str, bool, int, float)):
            return self._finished(scalar((known(literal_text(node), Proof.STATED),)))
        if depth >= MAX_VALUE_DEPTH:
            self._unplaced += 1
            return self._unknowns.too_deep()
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
                    return open_list(items, self._unknowns.over_budget())
                value = self._resolve(child, depth + 1, certainty)
                # AWS::NoValue as a list member removes the member
                if value is not None:
                    items.append(value)
            return self._list(items, depth)
        # A type neither loader produces (a date from a caller's own YAML load, for one)
        return scalar((known(str(node), Proof.STATED),))

    def _mapping(self, node: Mapping[Any, Any], depth: int, certainty: Certainty) -> MapValue:
        """Resolve a mapping that is not an intrinsic function call."""
        entries: list[tuple[str, Value]] = []
        generated = ""
        generated_reads: list[Read] = []
        for key, child in node.items():
            if self._budget.exhausted:
                # The keys that were not reached are unknown, not missing
                return open_map(entries, self._unknowns.over_budget())
            if isinstance(key, str) and key.startswith(FOR_EACH_PREFIX):
                # The keys it generates are not in the template. What its body refers to
                # holds for each generated key, which may be none.
                generated = generated or key
                body = self._resolve(child, depth + 1, Certainty.CONDITIONAL)
                generated_reads.extend(self._reads(body))
                continue
            value = self._resolve(child, depth + 1, certainty)
            if value is not None:
                entries.append((str(key), value))
        if not generated:
            return self._map(entries, depth)
        # Fn::ForEach generates keys into this mapping
        return open_map(
            entries,
            self._unknowns.scalar(UnknownReason.TRANSFORM, generated, strongest(generated_reads)),
        )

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
            reads.extend(self._reads(self._resolve(child, depth + 1, Certainty.CONDITIONAL)))
        name = transform_name(node[TRANSFORM_KEY])
        # The macro can add references of its own
        self._unplaced += 1
        return self._unknowns.part(UnknownReason.TRANSFORM, name, strongest(reads))

    def _intrinsic(
        self, function: str, argument: object, depth: int, certainty: Certainty
    ) -> Value | None:
        if function == "Ref":
            if argument == _NO_VALUE:
                return absent(Complete.NO_VALUE)
            return Scalar((self._ref(argument, certainty),))
        if function == "Fn::GetAtt":
            return Scalar((self._get_att(argument, depth, certainty),))
        if function == "Fn::Sub":
            return self._from_alternatives(self._sub(argument, depth, certainty))
        if function == "Fn::Join":
            return self._from_alternatives(self._join(argument, depth, certainty))
        if function == "Fn::If":
            return self._if(argument, depth)
        return Scalar((self._not_evaluated(function, argument, depth, certainty),))

    def _unplaceable(self, reason: UnknownReason, detail: str) -> Unknown:
        """An unknown part for a reference, or a call that may hold one, that names nothing.

        It is counted: a part of the template that holds one does not show everything
        it refers to; see ``named_as_written``.
        """
        self._unplaced += 1
        return self._unknowns.part(reason, detail)

    # -- Ref and Fn::GetAtt ------------------------------------------------------------------

    def _ref(self, name: object, certainty: Certainty) -> Segment:
        if not isinstance(name, str):
            return self._unplaceable(UnknownReason.MALFORMED_INTRINSIC, "Ref")
        if name in PSEUDO_PARAMETERS:
            return PseudoParameter(name)
        if name in self._resources:
            return NodeAttribute(name, "", Access.REF, certainty)
        if name in self._parameters:
            return self._unknowns.part(UnknownReason.PARAMETER, name)
        return self._unplaceable(UnknownReason.UNDEFINED_REFERENCE, name)

    def _get_att(self, argument: object, depth: int, certainty: Certainty) -> Segment:
        resource: object
        attribute: object
        if isinstance(argument, str) and "." in argument:
            # Only the first dot separates: an attribute may hold dots (Endpoint.Address)
            resource, attribute = argument.split(".", 1)
        elif isinstance(argument, (list, tuple)) and len(argument) == 2:
            resource, attribute = argument
        else:
            return self._unplaceable(UnknownReason.MALFORMED_INTRINSIC, "Fn::GetAtt")
        if not isinstance(resource, str):
            return self._unplaceable(UnknownReason.MALFORMED_INTRINSIC, "Fn::GetAtt")

        name: str | None
        if isinstance(attribute, str):
            name = attribute
        else:
            # The attribute name may itself be a Ref to a parameter
            resolved = self._resolve(attribute, depth + 1, certainty)
            name = resolved.text if isinstance(resolved, Scalar) else None
        if resource not in self._resources:
            return self._unplaceable(UnknownReason.UNDEFINED_REFERENCE, f"{resource}.{name or '?'}")
        if name is None:
            # Which attribute is read is decided at deploy time; that the resource is
            # read is certain
            reads = (NodeAttribute(resource, "", Access.GET_ATT, certainty),)
            return self._unknowns.part(UnknownReason.UNSUPPORTED_INTRINSIC, "Fn::GetAtt", reads)
        return NodeAttribute(resource, name, Access.GET_ATT, certainty)

    # -- Fn::Sub and Fn::Join ----------------------------------------------------------------

    def _sub(self, argument: object, depth: int, certainty: Certainty) -> _Alternatives:
        variables: Mapping[str, object] = {}
        template = argument
        if isinstance(argument, (list, tuple)) and len(argument) == 2:
            template, declared = argument
            if not isinstance(declared, Mapping):
                return [(self._unplaceable(UnknownReason.MALFORMED_INTRINSIC, "Fn::Sub"),)]
            variables = declared
        if not isinstance(template, str):
            return [(self._unplaceable(UnknownReason.MALFORMED_INTRINSIC, "Fn::Sub"),)]

        pieces: list[_Alternatives] = []
        removed = False
        position = 0
        for match in _SUB_VARIABLE.finditer(template):
            pieces.append([(known(template[position : match.start()], Proof.STATED),)])
            position = match.end()
            name = match.group(1).strip()
            if name.startswith("!"):
                # ${!Literal} is the text ${Literal}
                pieces.append([(known("${" + name[1:] + "}", Proof.STATED),)])
            elif name in variables:
                text, no_value = self._text(variables[name], depth + 1, certainty)
                removed = removed or no_value
                pieces.append(text)
            elif "." in name and name not in PSEUDO_PARAMETERS:
                pieces.append([(self._get_att(name, depth, certainty),)])
            elif name == _NO_VALUE:
                removed = True
            else:
                pieces.append([(self._ref(name, certainty),)])
            if not self._budget.spend():
                return [self._unknowns.over_budget().segments]
        pieces.append([(known(template[position:], Proof.STATED),)])
        if removed:
            return [(self._not_documented("Fn::Sub", pieces),)]
        return self._concatenate(pieces, "Fn::Sub")

    def _join(self, argument: object, depth: int, certainty: Certainty) -> _Alternatives:
        if not (isinstance(argument, (list, tuple)) and len(argument) == 2):
            return [(self._unplaceable(UnknownReason.MALFORMED_INTRINSIC, "Fn::Join"),)]
        delimiter, members = argument
        if not isinstance(delimiter, str):
            return [(self._unplaceable(UnknownReason.MALFORMED_INTRINSIC, "Fn::Join"),)]
        if not isinstance(members, (list, tuple)):
            # The list comes from a function (Fn::Split, a list parameter): its members
            # are not in the template
            return [(self._not_evaluated("Fn::Join", members, depth, certainty),)]

        pieces: list[_Alternatives] = []
        removed = False
        for member in members:
            text, no_value = self._text(member, depth + 1, certainty)
            removed = removed or no_value
            if pieces:
                pieces.append([(known(delimiter, Proof.STATED),)])
            pieces.append(text)
            if self._budget.exhausted:
                return [self._unknowns.over_budget().segments]
        if removed:
            return [(self._not_documented("Fn::Join", pieces),)]
        return self._concatenate(pieces, "Fn::Join")

    def _not_documented(self, function: str, pieces: list[_Alternatives]) -> Unknown:
        """The unknown value of a function that holds ``AWS::NoValue`` where text stands.

        What CloudFormation makes of it is not documented; see the module docstring.
        What the other members read is kept.
        """
        return self._unknowns.part(
            UnknownReason.NOT_DOCUMENTED,
            f"AWS::NoValue inside {function}",
            self._reads_of_pieces(pieces),
        )

    def _text(self, node: object, depth: int, certainty: Certainty) -> tuple[_Alternatives, bool]:
        """Resolve a value that stands where text is expected.

        The second part of the result says that the value is, or under a condition may
        be, ``AWS::NoValue``: what that makes of the text around it is not documented,
        so the caller does not use the alternatives as text, only for what they read.

        Plain text is taken as it is written: a dynamic reference may be put together
        from several members, so it is looked for in the text they make as a whole.
        """
        if depth >= MAX_VALUE_DEPTH:
            self._unplaced += 1
            return [self._unknowns.too_deep().segments], False
        if isinstance(node, str):
            if not self._budget.spend():
                return [self._unknowns.over_budget().segments], False
            return [(known(node, Proof.STATED),)], False
        return self._alternatives(self._resolve(node, depth, certainty))

    def _alternatives(self, value: Value | None) -> tuple[_Alternatives, bool]:
        if value is None:
            return [()], True
        if isinstance(value, Scalar):
            return [value.segments], False
        if isinstance(value, Choice):
            found: dict[tuple[Segment, ...], None] = {}
            removed = False
            for option in value.options:
                # One unit per option: telling it from the others is one lookup
                if not self._budget.spend():
                    return [self._unknowns.over_budget().segments], False
                alternatives, no_value = self._alternatives(option)
                removed = removed or no_value
                for alternative in alternatives:
                    found.setdefault(alternative)
            return list(found), removed
        # A list or a mapping where text is expected
        not_text = self._unknowns.part(
            UnknownReason.MALFORMED_INTRINSIC, "not text", self._reads(value)
        )
        return [(not_text,)], False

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
                too_many = self._unknowns.part(
                    UnknownReason.TOO_MANY_ALTERNATIVES, function, self._reads_of_pieces(pieces)
                )
                return [(too_many,)]
        runs: list[list[Segment]] = [[]]
        for piece in pieces:
            # One unit per segment that is copied: into every run for a piece with one
            # alternative, and every run over again for a piece with several
            if len(piece) == 1:
                copied = len(runs) * (1 + len(piece[0]))
            else:
                copied = len(piece) * sum(len(run) for run in runs) + len(runs) * sum(
                    1 + len(alternative) for alternative in piece
                )
            if not self._budget.spend(copied):
                return [self._unknowns.over_budget().segments]
            if len(piece) == 1:
                for run in runs:
                    run.extend(piece[0])
            else:
                runs = [[*run, *alternative] for run in runs for alternative in piece]
        return [tuple(run) for run in runs]

    def _reads_of_pieces(self, pieces: list[_Alternatives]) -> tuple[Read, ...]:
        """What the alternatives of some pieces of text read, once each; charged per segment."""
        found: dict[Read, None] = {}
        for piece in pieces:
            for alternative in piece:
                if not self._budget.spend(1 + len(alternative)):
                    return ()
                for segment in alternative:
                    if isinstance(segment, NodeAttribute):
                        found.setdefault(segment)
                    elif isinstance(segment, Unknown):
                        for read in segment.reads:
                            found.setdefault(read)
        return tuple(found)

    def _from_alternatives(self, alternatives: _Alternatives) -> Value:
        # At most MAX_ALTERNATIVES of them; see _concatenate
        scalars = unique_values(self._finished(scalar(alternative)) for alternative in alternatives)
        if len(scalars) == 1:
            return scalars[0]
        return Choice(scalars)

    def _finished(self, value: Scalar) -> Scalar:
        """Mark the dynamic references in the text of a scalar as unknown.

        A reference that stands whole in literal text becomes one unknown segment, and
        the text around it stays. One that is put together from parts that are not all
        literal (``{{resolve:ssm:`` joined with a parameter) cannot be placed, so the
        scalar as a whole is then one unknown segment that reads what the scalar reads.
        """
        if not any(
            isinstance(segment, Literal) and _DYNAMIC_OPEN in segment.text
            for segment in value.segments
        ):
            return value
        segments: list[Segment] = []
        for segment in value.segments:
            if not isinstance(segment, Literal) or _DYNAMIC_OPEN not in segment.text:
                segments.append(segment)
                continue
            position = 0
            for match in _DYNAMIC_REFERENCE.finditer(segment.text):
                if not self._budget.spend():
                    return self._unknowns.over_budget()
                segments.append(known(segment.text[position : match.start()], Proof.STATED))
                segments.append(
                    self._unknowns.part(UnknownReason.DYNAMIC_REFERENCE, match.group(1))
                )
                position = match.end()
            rest = segment.text[position:]
            if _DYNAMIC_OPEN in rest:
                # Opened in this text and closed elsewhere, or not at all
                return self._unknowns.scalar(
                    UnknownReason.DYNAMIC_REFERENCE, "", self._reads(value)
                )
            segments.append(known(rest, Proof.STATED))
        return scalar(segments)

    # -- Fn::If and everything that is not evaluated -----------------------------------------

    def _if(self, argument: object, depth: int) -> Value | None:
        if not (isinstance(argument, (list, tuple)) and len(argument) == 3):
            return Scalar((self._unplaceable(UnknownReason.MALFORMED_INTRINSIC, "Fn::If"),))
        condition, when_true, when_false = argument
        # Each option once. Values keep their hash, so an option is told from the others
        # by one lookup and not by comparing it with each of them: long branches that
        # differ only at their end cost what it costs to resolve them
        options: dict[Value | None, None] = {}
        nested = False
        for branch in (when_true, when_false):
            option = self._resolve(branch, depth + 1, Certainty.CONDITIONAL)
            # A nested Fn::If adds its options to this one
            nested = nested or isinstance(option, Choice)
            members = option.options if isinstance(option, Choice) else (option,)
            if not self._budget.spend(len(members)):
                return self._unknowns.over_budget()
            for member in members:
                options.setdefault(member)
        if len(options) == 1 and None in options:
            # AWS::NoValue in both branches
            return absent(Complete.NO_VALUE)
        if isinstance(condition, str) and condition and not nested and len(options) == 2:
            # The two branches as they are, in order: the choice is the condition's
            # (ir.Choice.condition), and another Fn::If on it falls the same way. A
            # nested one, or two equal branches, is a choice of its own, as before
            return Choice(tuple(options), condition)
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
        reads = self._reads(inner)
        if function == "Fn::ImportValue":
            export = inner.text if isinstance(inner, Scalar) else None
            return self._unknowns.part(UnknownReason.IMPORT_VALUE, export or "", reads)
        if function == "Fn::FindInMap":
            name = argument[0] if isinstance(argument, (list, tuple)) and argument else None
            return self._unknowns.part(
                UnknownReason.FIND_IN_MAP, name if isinstance(name, str) else "", reads
            )
        return self._unknowns.part(UnknownReason.UNSUPPORTED_INTRINSIC, function, reads)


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


# -- One template: the resolution of every resource it states -----------------------------------


@dataclass
class TemplateResolution:
    """What ``resolve_template`` works out for one template."""

    # The resolution of every resource the template states, by logical id, in order
    resources: dict[str, Resolution]
    # What the template holds beyond them, and how much work resolution did
    unit: UnitResolution


# The type of the resource whose trust policy can let the AgentCore service in
_IAM_ROLE: Final = "AWS::IAM::Role"


def holds_agentcore(template: Mapping[str, Any]) -> bool:
    """Whether ``Resources`` states an AgentCore resource; see ``_states_a_type``."""
    return _states_a_type(template, lambda stated: stated.startswith(CLOUDFORMATION_PREFIX))


def holds_iam_role(template: Mapping[str, Any]) -> bool:
    """Whether ``Resources`` states an IAM role; see ``_states_a_type``."""
    return _states_a_type(template, lambda stated: stated == _IAM_ROLE)


def _states_a_type(template: Mapping[str, Any], accepts: Callable[[str], bool]) -> bool:
    """Whether ``Resources`` states a resource of a type that ``accepts`` takes.

    Only where a resource type can stand is looked at: the ``Type`` of every entry,
    one that 1.0.0 skips included, and the entries of the body of every
    ``Fn::ForEach`` loop, loops nested in it included. A ``Type`` key inside the
    properties of a resource is no resource. Each body is looked at once, however often
    it is shared.
    """
    stack: list[object] = [template.get("Resources")]
    seen: set[int] = set()
    while stack:
        entries = stack.pop()
        if not isinstance(entries, Mapping) or id(entries) in seen:
            continue
        seen.add(id(entries))
        for logical_id, definition in entries.items():
            if isinstance(logical_id, str) and logical_id.startswith(FOR_EACH_PREFIX):
                # [identifier, collection, body]; every mapping of a malformed loop counts
                if isinstance(definition, (list, tuple)):
                    stack.extend(part for part in definition if isinstance(part, Mapping))
                continue
            stated = definition.get("Type") if isinstance(definition, Mapping) else None
            if isinstance(stated, str) and accepts(stated):
                return True
    return False


def resolve_template(
    template: Mapping[str, Any],
    budget_limit: int | None = None,
    only: Callable[[str, Mapping[str, Any]], bool] | None = None,
) -> TemplateResolution:
    """Resolve every resource a template states, from the template as written.

    The template is read as it is, never as a parser translated it: a parameter is
    unknown whatever its default, and an ``Fn::If`` is a choice whatever the defaults make
    of its condition.

    What the template cannot show is reported, not guessed:

    - a resource whose properties a transform or macro writes is unknown as a whole, or
      open where only unstated properties are affected; see ``template_transforms``;
    - a resource whose ``Properties`` are not a mapping is unknown as a whole, with the
      reason "malformed_input";
    - the gaps list, each with a typed reason, what the template holds beyond the
      resources that were resolved (resources that ``Fn::ForEach`` or a macro generates
      are not in the template) and which resources could not be read;
    - a resource with a ``Condition`` exists only when the condition holds: its
      ``existence`` is conditional and ``condition`` names the condition;
    - when the resolution budget runs out, the unit is truncated and every resource that
      was not resolved in full has ``truncated`` set.

    ``budget_limit`` replaces the resolution budget that is sized by the template, in
    units; see ``threatcode.ir._build``. ``only``, given the logical id and the
    definition of an entry, picks the resources that are resolved; the others are left
    out of ``resources``, and each picked one is resolved as it is without ``only``
    (the role-only gate, ``access_scope.may_hold_execution_role``).
    """
    budget = budget_for(template, budget_limit)
    resolver = TemplateResolver(template, budget)
    transforms = template_transforms(template)
    gaps = _template_gaps(transforms)
    written = _written_by_serverless(resolver, transforms, template)
    block = template.get("Resources")
    entries = block.items() if isinstance(block, Mapping) else ()

    resources: dict[str, Resolution] = {}
    malformed: list[str] = []
    unreadable: list[str] = []
    for logical_id, definition in entries:
        if isinstance(logical_id, str) and logical_id.startswith(FOR_EACH_PREFIX):
            gaps.append(
                Gap(
                    GapReason.FOR_EACH_GENERATED,
                    f"Resources holds {logical_id}: the resources it generates are not in "
                    "the template and were not analyzed",
                    detail=logical_id,
                )
            )
            continue
        if logical_id == TRANSFORM_KEY:
            # A transform over the Resources section is not a resource; what it means for
            # the resources is in ``transforms``
            continue
        address = str(logical_id)
        if not isinstance(definition, Mapping):
            # Not a resource that can be read; 1.0.0 skips it, and the gap says so
            unreadable.append(address)
            continue
        if only is not None and not only(address, definition):
            continue
        resolved = _resolve_resource(
            resolver,
            transforms,
            definition,
            address,
            linked=written is None or logical_id in written,
        )
        unresolved = whole_unknown(resolved)
        if unresolved is not None and unresolved.reason is UnknownReason.MALFORMED_INPUT:
            malformed.append(address)
        condition = definition.get("Condition")
        resources[address] = Resolution(
            address=address,
            resolved=resolved,
            reads=collect_references(resolved),
            dependencies=_depends_on(definition),
            # The stack creates the resource only when its condition holds, whatever the
            # parameter defaults make of the condition
            existence=Certainty.DEFINITE if condition is None else Certainty.CONDITIONAL,
            condition=condition if isinstance(condition, str) else "",
            truncated=budget.exhausted,
        )
    gaps.extend(_unreadable_gaps(unreadable, malformed, len(resources)))
    unit = UnitResolution(
        format_type="cloudformation",
        gaps=gaps,
        truncated=budget.exhausted,
        steps=budget.spent,
        step_limit=budget.limit,
    )
    return TemplateResolution(resources, unit)


def generated_resolution(address: str, source: Resolution | None) -> Resolution:
    """The resolution of a resource that 1.0.0's expansion of AWS SAM wrote, and that the
    template does not state: what the transform generates is not in the template, so the
    resource is unknown as a whole.

    It exists exactly when ``source``, the resolution of the serverless resource it was
    generated from, does: under the same condition. Without the source it exists only
    conditionally, because nothing shows that it exists.
    """
    return Resolution(
        address=address,
        resolved=Unknowns(address).whole(
            UnknownReason.TRANSFORM, f"generated by {SERVERLESS}, not stated in the template"
        ),
        existence=Certainty.CONDITIONAL if source is None else source.existence,
        condition="" if source is None else source.condition,
    )


def fill_dependency_certainty(resolutions: Mapping[str, Resolution]) -> None:
    """Mark each dependency of a resource whose target exists only under a condition.

    A DependsOn is stated, so it binds for certain; whether it is there at all is
    whether its target is. A target that is not among ``resolutions`` is left definite,
    as what DependsOn says of it is all the template says.
    """
    for resolution in resolutions.values():
        for target in resolution.dependencies:
            found = resolutions.get(target)
            if found is not None and found.existence is Certainty.CONDITIONAL:
                resolution.dependency_certainty[target] = Certainty.CONDITIONAL


def _depends_on(definition: Mapping[str, Any]) -> list[str]:
    value = definition.get("DependsOn", [])
    if isinstance(value, str):
        return [value]
    if isinstance(value, list):
        return [item for item in value if isinstance(item, str)]
    return []


def _unreadable_gaps(unreadable: list[str], malformed: list[str], resolved: int) -> list[Gap]:
    """The gaps for entries that are not resources, and for resources that cannot be read."""
    gaps: list[Gap] = []
    if unreadable:
        gaps.append(
            Gap(
                GapReason.ENTRIES_NOT_RESOURCES,
                f"Resources holds {len(unreadable)} entries that are not a mapping (the "
                f"first is {unreadable[0]}): they are not resources that can be read and "
                "were not analyzed",
                detail=unreadable[0],
                count=len(unreadable),
            )
        )
    if malformed:
        gaps.append(
            Gap(
                GapReason.PROPERTIES_NOT_READABLE,
                f"the Properties of {len(malformed)} of {resolved} resources are not "
                f"a mapping (the first is {malformed[0]}): they cannot be read, so these "
                "resources are reported as unknown, not as resources that set nothing",
                detail=malformed[0],
                count=len(malformed),
            )
        )
    return gaps


def _resolve_resource(
    resolver: TemplateResolver,
    transforms: TemplateTransforms,
    definition: Mapping[str, Any],
    address: str,
    linked: bool = False,
) -> MapValue:
    """The resolved properties of one resource, given what transforms can do to it.

    ``linked`` says that the serverless transform can write into this resource; see
    ``_written_by_serverless``.

    This is where it is decided whether what the properties do not state is "not set".
    That needs proof, and the proof is that every way in which CloudFormation writes
    into a resource was ruled out, one after the other: no transform that rewrites the
    template, no macro over the definition, not a serverless resource (or one that is
    not shown to be ordinary), and not one the serverless transform writes into. Only
    the last line says ``Complete.STATED_IN_FULL``; every other way out is unknown.
    """
    properties = definition.get("Properties")
    if transforms.rewriting:
        return resolver.unknown_properties(
            properties, UnknownReason.TRANSFORM, transforms.rewriting[0], address
        )
    if TRANSFORM_KEY in definition:
        # The macro receives the whole definition, properties included
        name = transform_name(definition[TRANSFORM_KEY])
        return resolver.unknown_properties(definition, UnknownReason.TRANSFORM, name, address)
    cfn_type = definition.get("Type")
    # A type that is not plain text is not shown to be an ordinary one
    if transforms.serverless and (
        not isinstance(cfn_type, str) or cfn_type.startswith(SERVERLESS_TYPES)
    ):
        if transforms.serverless_globals:
            return resolver.unknown_properties(
                properties,
                UnknownReason.TRANSFORM,
                f"{SERVERLESS} with a Globals section",
                address,
            )
        return resolver.resolve_properties(
            properties, address, (UnknownReason.TRANSFORM, SERVERLESS)
        )
    if transforms.serverless and linked:
        detail = f"{SERVERLESS} can write into a resource that a serverless resource refers to"
        return resolver.resolve_properties(
            properties, address, (UnknownReason.TRANSFORM, detail), deep=True
        )
    return resolver.resolve_properties(properties, address, Complete.STATED_IN_FULL)


def _written_by_serverless(
    resolver: TemplateResolver, transforms: TemplateTransforms, template: Mapping[str, Any]
) -> frozenset[str] | None:
    """The ordinary resources that the serverless transform can write into.

    The transform writes into a resource that a serverless resource refers to; see
    ``template_transforms``. The answer is the set of those resources only when the
    template shows all of them: None means that any ordinary resource may be written
    into. Without the serverless transform the set is empty.

    Everything that is not shown to be an ordinary resource counts as a serverless one:
    a resource of a serverless type, an entry that ``Fn::ForEach`` generates resources
    from (their types and what they refer to are built from the loop variable), an
    entry that is not a mapping or has no plain type, and a definition that a macro
    rewrites. The ``Globals`` section is merged into every serverless resource, so what
    it refers to counts as well. As soon as one of these parts does not show everything
    it refers to (``TemplateResolver.named_as_written``), the answer is None.

    If the budget runs out here, every resource is then unknown as a whole for that
    reason, so nothing is hidden.
    """
    if not transforms.serverless or transforms.rewriting:
        return frozenset()
    resources = template.get("Resources")
    parts: list[object] = [template.get("Globals")]
    for logical_id, definition in resources.items() if isinstance(resources, Mapping) else ():
        if not _is_ordinary(logical_id, definition):
            parts.append(definition)
    found: set[str] = set()
    for part in parts:
        named = resolver.named_as_written(part)
        if named is None:
            return None
        found.update(named)
    return frozenset(found)


def _is_ordinary(logical_id: object, definition: object) -> bool:
    """Whether an entry of ``Resources`` is shown to be one resource of an ordinary type."""
    if not isinstance(logical_id, str) or logical_id.startswith(FOR_EACH_PREFIX):
        return False
    if not isinstance(definition, Mapping) or TRANSFORM_KEY in definition:
        return False
    cfn_type = definition.get("Type")
    return isinstance(cfn_type, str) and not cfn_type.startswith(SERVERLESS_TYPES)


def _template_gaps(transforms: TemplateTransforms) -> list[Gap]:
    """What the transforms of a template leave unresolved, each with its reason."""
    gaps: list[Gap] = []
    for name in transforms.rewriting:
        gaps.append(
            Gap(
                GapReason.TEMPLATE_REWRITTEN,
                f"the template is processed by {name}, which can rewrite any part of it: "
                "every resource is reported as unknown, and resources it adds were not "
                "analyzed",
                detail=name,
            )
        )
    if transforms.serverless:
        gaps.append(
            Gap(
                GapReason.SERVERLESS_GENERATED,
                f"{SERVERLESS} replaces every {SERVERLESS_TYPES}* resource by resources it "
                "generates: the generated resources (roles, policies, permissions, stages) "
                "were not analyzed, and what it writes into a resource that a serverless "
                "resource refers to (the notification configuration of a bucket, for one) is "
                "reported as unknown",
                detail=SERVERLESS,
            )
        )
    return gaps
