"""Reference resolution for Terraform plan JSON (``terraform show -json``).

A plan describes every resource twice. ``planned_values`` lists the instances that will
exist, with the attribute values Terraform knows at plan time. ``configuration`` lists
the resource blocks as written, where every argument is either a constant or the list of
names its expression refers to. ``PlanResolver`` joins the two, per instance:

- which other instances each argument refers to (``references``), and from that the
  dependencies of the instance;
- the attributes as a resolved value (see ``threatcode.ir.values``), in which an
  attribute that is unknown at plan time is unknown, not absent
  (``resource_changes[].change.after_unknown``).

What the plan JSON holds, and what follows from it:

- An expression is recorded as the names it refers to, never as text. An attribute that
  is unknown at plan time is therefore one ``Unknown`` segment that lists what it reads;
  the literal text around a reference and any function applied to it are not in the plan.
- Addresses in ``configuration`` are relative to their module and carry no instance key.
  References are resolved inside the module instance of the resource that makes them,
  module inputs (``var.x``) are followed to the arguments of the module call, and module
  outputs (``module.m.x``) into the child module.
- Index expressions are not recorded. ``aws_iam_role.agent["billing"]`` keeps its key
  and reaches that instance. ``aws_iam_role.agent[each.key]`` is recorded as
  ``aws_iam_role.agent`` plus ``each.key``: it is paired with the instance of the same
  key, with conditional certainty, because the pairing is inferred. A reference without
  a usable index (a splat, a ``for`` expression, a computed index) reaches every
  instance.
- Local values are not in the plan JSON, so a reference made through one is lost; the
  unknown segment names the local value. Blocks made by ``dynamic`` are not in
  ``configuration`` either.
- A data source is something the plan reads, not something it creates: it is never the
  target of a reference. What its arguments refer to passes through it to the resource
  that uses it. Terraform lists a data source in ``planned_values`` only when it defers
  the read to apply, because an argument is not known yet; those entries are used here
  for their values and are not resources of the plan (see the plan parser).
- An ``aws_iam_policy_document`` that is deferred keeps its statements as arguments. An
  attribute assigned from one and from nothing else is resolved to the document itself,
  in IAM JSON shape; see ``threatcode.parsers.terraform_policy_document``. The plan
  cannot show a function wrapped around that reference, so the document is what the
  attribute holds only if the configuration assigns it unchanged, which is the idiom.
  Any other attribute that is unknown (``jsonencode`` over a computed value, for one)
  stays opaque.

Nothing here raises on input of the wrong shape: a part that cannot be read is skipped.
"""

from __future__ import annotations

import json
from collections.abc import Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass, replace
from typing import Any, Final

from threatcode.ir.values import (
    MAX_VALUE_DEPTH,
    OVER_BUDGET,
    TOO_DEEP,
    Access,
    AttributePath,
    Certainty,
    ListValue,
    MapValue,
    NodeAttribute,
    ResolutionBudget,
    Scalar,
    Unknown,
    UnknownReason,
    Value,
    literal_text,
    size_of,
    text_scalar,
)
from threatcode.parsers.terraform_addresses import (
    Index,
    Key,
    Mode,
    ModulePath,
    PlannedInstance,
    Traversal,
    attribute_of,
    is_expression,
    parse_traversal,
    parse_traversals,
    tokenize,
)
from threatcode.parsers.terraform_policy_document import (
    merge_documents,
    parse_policy_json,
    to_policy_document,
)

# Max nesting depth of Terraform modules that is followed
MAX_MODULE_DEPTH: Final = 50

# How many module inputs, module outputs and data sources one reference is followed
# through before it is dropped
MAX_CHAIN_DEPTH: Final = 32

POLICY_DOCUMENT: Final = "aws_iam_policy_document"

# Nested blocks whose order in planned values is the order of the configuration. Every
# other kind of block is paired by its constant arguments, because the plan lists the
# blocks of a set in hash order.
_ORDERED_BLOCKS: Final = frozenset({(POLICY_DOCUMENT, ("statement",))})

# The arguments through which an aws_iam_policy_document merges other documents
_SOURCE_ARGUMENTS: Final = ("source_policy_documents", "source_json")
_OVERRIDE_ARGUMENTS: Final = ("override_policy_documents", "override_json")


@dataclass(frozen=True)
class InstanceResolution:
    """What ``PlanResolver`` works out for one instance."""

    resolved: MapValue
    references: dict[AttributePath, tuple[NodeAttribute, ...]]
    dependencies: list[str]


# -- Resolution of one expression ----------------------------------------------------------


@dataclass(frozen=True)
class _Scope:
    """Where an expression is written: its module instance and what ``each`` means."""

    module: ModulePath
    key: Key
    for_each: Mapping[str, Any] | None


@dataclass(frozen=True)
class _Reads:
    """What one expression refers to."""

    references: tuple[NodeAttribute, ...] = ()
    # Names that cannot be followed, such as local values
    unresolved: tuple[str, ...] = ()


_NOTHING: Final = _Reads()

# One step of following a reference; the same step twice is a cycle
_Step = tuple[ModulePath, str, str]


def _weaken(reference: NodeAttribute) -> NodeAttribute:
    if reference.certainty is Certainty.CONDITIONAL:
        return reference
    return replace(reference, certainty=Certainty.CONDITIONAL)


def _withattribute_of(reference: NodeAttribute, attribute: str) -> NodeAttribute:
    """Name the attribute when the reference came through a value that was then indexed."""
    if not attribute or reference.attribute:
        return reference
    return replace(reference, attribute=attribute, access=Access.ATTRIBUTE)


def _strongest(references: Iterable[NodeAttribute]) -> tuple[NodeAttribute, ...]:
    """Each reference once, in order of first appearance, definite if it ever is."""
    found: dict[tuple[str, str, Access], NodeAttribute] = {}
    for reference in references:
        identity = (reference.address, reference.attribute, reference.access)
        known = found.get(identity)
        if known is None or (
            known.certainty is Certainty.CONDITIONAL and reference.certainty is Certainty.DEFINITE
        ):
            found[identity] = reference
    return tuple(found.values())


def _select(
    keys: Iterable[Key],
    index: Index | None,
    own_key: Key,
    paired: bool,
    dynamic: bool,
) -> list[tuple[Key, Certainty]]:
    """Pick the instances a reference reaches; see the module docstring."""
    known = list(keys)
    if index is not None:
        return [(index.key, Certainty.DEFINITE)] if index.key in known else []
    if known == [None]:
        return [(None, Certainty.DEFINITE)]
    if paired and own_key is not None and own_key in known:
        return [(own_key, Certainty.CONDITIONAL)]
    certainty = Certainty.CONDITIONAL if dynamic else Certainty.DEFINITE
    return [(key, certainty) for key in known]


class _InstanceWalk:
    """What the walk over the configuration of one instance has found so far."""

    def __init__(self) -> None:
        # Attribute path, in planned values, to what the argument there refers to
        self.references: dict[AttributePath, tuple[NodeAttribute, ...]] = {}
        # Paths that have an argument in the configuration, with the names it could not
        # follow
        self.arguments: dict[AttributePath, tuple[str, ...]] = {}
        # For a path with nested arguments below it: everything they refer to
        self.below: dict[AttributePath, dict[NodeAttribute, None]] = {}
        # Paths assigned from one policy document and nothing else
        self.documents: dict[AttributePath, PlannedInstance] = {}

    def record(self, path: AttributePath, reads: _Reads, conditional: bool) -> None:
        references = reads.references
        if conditional:
            references = tuple(_weaken(reference) for reference in references)
        if path in self.references:
            references = _strongest((*self.references[path], *references))
        if references:
            self.references[path] = references
        self.arguments[path] = (*self.arguments.get(path, ()), *reads.unresolved)
        for length in range(1, len(path)):
            below = self.below.setdefault(path[:length], {})
            for reference in references:
                below.setdefault(reference)

    def reads_at(self, path: AttributePath) -> tuple[tuple[NodeAttribute, ...], str] | None:
        """What an unknown value at ``path`` is computed from; None if no argument is.

        The argument is the one at the path or at the nearest path above it (a map or an
        attribute written as one expression); failing that, the arguments below it.
        """
        for length in range(len(path), -1, -1):
            prefix = path[:length]
            if prefix in self.arguments:
                unresolved = self.arguments[prefix]
                detail = (
                    "reads " + ", ".join(dict.fromkeys(unresolved)) + ", which the plan "
                    "JSON does not carry"
                    if unresolved
                    else ""
                )
                return self.references.get(prefix, ()), detail
        if path in self.below:
            return tuple(self.below[path]), ""
        return None


class PlanResolver:
    """Resolves the references and attribute values of the instances of one plan."""

    def __init__(
        self,
        plan: Mapping[str, Any],
        instances: Sequence[PlannedInstance],
        budget: ResolutionBudget,
    ) -> None:
        self._budget = budget
        self._instances: dict[tuple[ModulePath, Mode, str, str], dict[Key, PlannedInstance]] = {}
        self._module_keys: dict[tuple[ModulePath, str], dict[Key, None]] = {}
        self._under: dict[ModulePath, list[str]] = {}
        for instance in instances:
            identity = (instance.module, instance.mode, instance.type, instance.name)
            self._instances.setdefault(identity, {})[instance.key] = instance
            for depth in range(1, len(instance.module) + 1):
                name, key = instance.module[depth - 1]
                self._module_keys.setdefault((instance.module[: depth - 1], name), {})[key] = None
                if instance.mode != "data":
                    self._under.setdefault(instance.module[:depth], []).append(instance.address)

        self._changes: dict[str, Mapping[str, Any]] = {}
        changes = plan.get("resource_changes")
        for entry in changes if isinstance(changes, list) else ():
            if not isinstance(entry, Mapping) or "deposed" in entry:
                continue
            address, change = entry.get("address"), entry.get("change")
            if isinstance(address, str) and isinstance(change, Mapping):
                self._changes.setdefault(address, change)

        # Module call names from the root, to the configuration of that module
        self._modules: dict[tuple[str, ...], Mapping[str, Any]] = {}
        self._resources: dict[tuple[tuple[str, ...], Mode, str, str], Mapping[str, Any]] = {}
        self._calls: dict[tuple[tuple[str, ...], str], Mapping[str, Any]] = {}
        configuration = plan.get("configuration")
        root = configuration.get("root_module") if isinstance(configuration, Mapping) else None
        if isinstance(root, Mapping):
            self._index_configuration(root)

        # By id(): two entries of planned_values with one address stay two instances.
        # The instances outlive the resolver's use, so their ids are stable.
        self._done: dict[int, InstanceResolution] = {}
        self._in_progress: set[str] = set()
        self._inherited: dict[ModulePath, tuple[str, ...]] = {}
        # Recovered policy documents by the address of their data source. A document is
        # built once and shared by every attribute that is assigned from it.
        self._recovered: dict[str, MapValue | None] = {}

    @property
    def truncated(self) -> bool:
        """Whether the resolution budget ran out, so that some references are missing."""
        return self._budget.exhausted

    def _index_configuration(self, root: Mapping[str, Any]) -> None:
        pending: list[tuple[tuple[str, ...], Mapping[str, Any]]] = [((), root)]
        while pending:
            names, module = pending.pop()
            self._modules[names] = module
            resources = module.get("resources")
            for resource in resources if isinstance(resources, list) else ():
                if not isinstance(resource, Mapping):
                    continue
                kind, name = resource.get("type"), resource.get("name")
                if not isinstance(kind, str) or not isinstance(name, str):
                    continue
                address = resource.get("address")
                is_data = resource.get("mode") == "data" or (
                    isinstance(address, str) and address.startswith("data.")
                )
                mode: Mode = "data" if is_data else "managed"
                self._resources.setdefault((names, mode, kind, name), resource)
            calls = module.get("module_calls")
            for call_name, call in calls.items() if isinstance(calls, Mapping) else ():
                if not isinstance(call_name, str) or not isinstance(call, Mapping):
                    continue
                self._calls[(names, call_name)] = call
                child = call.get("module")
                if isinstance(child, Mapping) and len(names) < MAX_MODULE_DEPTH:
                    pending.append(((*names, call_name), child))

    # -- One instance ----------------------------------------------------------------------

    def resolve(self, instance: PlannedInstance) -> InstanceResolution:
        """Resolve one instance; the result for an address is worked out once."""
        done = self._done.get(id(instance))
        if done is not None:
            return done

        self._in_progress.add(instance.address)
        try:
            resolution = self._resolve(instance)
        finally:
            self._in_progress.discard(instance.address)
        self._done[id(instance)] = resolution
        return resolution

    def _resolve(self, instance: PlannedInstance) -> InstanceResolution:
        names = _names(instance.module)
        config = self._resources.get((names, instance.mode, instance.type, instance.name))
        walk = _InstanceWalk()
        explicit: list[str] = []
        if config is not None:
            scope = _Scope(
                instance.module, instance.key, _mapping(config.get("for_each_expression"))
            )
            self._walk(
                config.get("expressions"), instance.values, (), instance.type, scope, walk, False, 0
            )
            # The meta-arguments are evaluated outside the instance, where "each" has no
            # meaning. An instance made by for_each over another resource exists because
            # of the instance with its key, so that reference is paired by key; count
            # reads the resource as a whole.
            outside = _Scope(instance.module, instance.key, None)
            for meta in ("count", "for_each"):
                expression = config.get(f"{meta}_expression")
                if is_expression(expression):
                    reads = self._expression(expression, outside, (), meta == "for_each")
                    walk.record((meta,), reads, False)
            explicit = self._depends_on(config.get("depends_on"), outside)

        change = self._changes.get(instance.address)
        unknown = change.get("after_unknown") if change is not None else None
        tree = self._build(instance.values, unknown, (), walk, 0)

        dependencies: dict[str, None] = dict.fromkeys(explicit)
        for references in walk.references.values():
            for reference in references:
                dependencies.setdefault(reference.address)
        for address in self._inherited_dependencies(instance.module):
            dependencies.setdefault(address)
        dependencies.pop(instance.address, None)

        return InstanceResolution(
            resolved=tree if isinstance(tree, MapValue) else MapValue(),
            references=walk.references,
            dependencies=list(dependencies),
        )

    # -- Walking the configuration of an instance --------------------------------------------

    def _walk(
        self,
        node: object,
        planned: object,
        path: AttributePath,
        resource_type: str,
        scope: _Scope,
        walk: _InstanceWalk,
        conditional: bool,
        depth: int,
    ) -> None:
        """Record what each argument below ``node`` refers to, at its path in ``planned``."""
        if depth > MAX_VALUE_DEPTH or not self._budget.spend():
            return
        if is_expression(node):
            walk.record(path, self._expression(node, scope, (), False), conditional)
            document = self._document(node, scope, ())
            if document is not None:
                walk.documents[path] = document
        elif isinstance(node, Mapping):
            for key, child in node.items():
                below = planned.get(key) if isinstance(planned, Mapping) else None
                self._walk(
                    child,
                    below,
                    (*path, str(key)),
                    resource_type,
                    scope,
                    walk,
                    conditional,
                    depth + 1,
                )
        elif isinstance(node, list):
            blocks = [block for block in node if isinstance(block, Mapping)]
            if not isinstance(planned, list):
                # The blocks are not in planned values; keep their configuration order
                for index, block in enumerate(blocks):
                    self._walk(
                        block,
                        None,
                        (*path, index),
                        resource_type,
                        scope,
                        walk,
                        conditional,
                        depth + 1,
                    )
                return
            ordered = (resource_type, _block_names(path)) in _ORDERED_BLOCKS
            pairing = self._pairing(blocks, planned, ordered)
            for index, block in enumerate(blocks):
                for target, exact in pairing[index]:
                    self._walk(
                        block,
                        planned[target],
                        (*path, target),
                        resource_type,
                        scope,
                        walk,
                        conditional or not exact,
                        depth + 1,
                    )

    def _pairing(
        self, blocks: Sequence[Mapping[str, Any]], planned: Sequence[object], ordered: bool
    ) -> list[list[tuple[int, bool]]]:
        """For each configuration block, the planned blocks it may describe.

        Each planned block comes with whether the pairing is exact. Planned blocks of a
        set are in hash order, so a block is paired by its constant arguments: with the
        planned block that has the same constants, exactly when no other configuration
        block fits that planned block and the configuration block fits no other. A
        planned block that no configuration block fits (the provider rewrote a constant)
        is described by all of them, inexactly.
        """
        pairs: list[list[tuple[int, bool]]] = [[] for _ in blocks]
        if ordered and len(blocks) == len(planned):
            for index in range(len(blocks)):
                pairs[index].append((index, True))
            return pairs

        # Configuration blocks by the arguments they set to a constant, then by the
        # values of those constants, so that each planned block is looked up, not searched
        shapes: dict[tuple[str, ...], dict[tuple[str, ...], list[int]]] = {}
        for index, block in enumerate(blocks):
            keys = tuple(
                key
                for key, node in block.items()
                if is_expression(node) and node.get("constant_value") is not None
            )
            constants = tuple(_canonical(block[key]["constant_value"], 0) for key in keys)
            shapes.setdefault(keys, {}).setdefault(constants, []).append(index)

        for target, planned_block in enumerate(planned):
            if not self._budget.spend():
                break
            fitting: list[int] = []
            if isinstance(planned_block, Mapping):
                for keys, by_constants in shapes.items():
                    values = tuple(_canonical(planned_block.get(key), 0) for key in keys)
                    fitting.extend(
                        index
                        for index in by_constants.get(values, ())
                        if self._nested_fit(blocks[index], planned_block, 0)
                    )
            if fitting:
                for index in fitting:
                    pairs[index].append((target, len(fitting) == 1))
            elif self._budget.spend(len(blocks)):
                for index in range(len(blocks)):
                    pairs[index].append((target, False))
        return [
            found if len(found) == 1 else [(target, False) for target, _ in found]
            for found in pairs
        ]

    def _nested_fit(self, block: Mapping[str, Any], planned: Mapping[str, Any], depth: int) -> bool:
        """Whether the blocks nested in a configuration block fit a planned block.

        Every nested configuration block needs a planned block of the same name with its
        constants. When the budget runs out the answer is yes: a pairing that cannot be
        ruled out is kept, as an inexact one.
        """
        if depth >= MAX_VALUE_DEPTH:
            return True
        for key, node in block.items():
            if not isinstance(node, list):
                continue
            below = planned.get(key)
            if not isinstance(below, list):
                return False
            for nested in node:
                if not isinstance(nested, Mapping):
                    continue
                if not self._budget.spend(len(below) + 1):
                    return True
                if not any(
                    isinstance(candidate, Mapping)
                    and _constants_fit(nested, candidate)
                    and self._nested_fit(nested, candidate, depth + 1)
                    for candidate in below
                ):
                    return False
        return True

    # -- Expressions -------------------------------------------------------------------------

    def _expression(
        self, expression: Mapping[str, Any], scope: _Scope, steps: tuple[_Step, ...], pair: bool
    ) -> _Reads:
        """Follow every reference of one expression to the instances it reaches.

        ``pair`` says that an unindexed reference to a resource with several instances
        stands for the instance with the key of the scope, as ``each.key`` in the
        expression does.
        """
        traversals = parse_traversals(expression.get("references"))
        if not traversals:
            return _NOTHING
        paired = pair or any(
            traversal.kind in ("each_key", "count_index") for traversal in traversals
        )
        dynamic = paired or any(
            traversal.kind in ("var", "local", "each_value") for traversal in traversals
        )
        found: list[NodeAttribute] = []
        unresolved: list[str] = []
        counted = 0
        for traversal in traversals:
            if not self._budget.spend():
                break
            if traversal.kind == "resource":
                found.extend(self._resource(traversal, scope, steps, paired, dynamic, unresolved))
            elif traversal.kind == "module":
                found.extend(self._module(traversal, scope, steps, paired, dynamic, unresolved))
            elif traversal.kind == "var":
                found.extend(self._variable(traversal, scope, steps, unresolved))
            elif traversal.kind == "each_value":
                found.extend(self._each_value(traversal, scope, steps, unresolved))
            elif traversal.kind == "local":
                unresolved.append(f"local.{traversal.name}")
            self._budget.spend(len(found) - counted)
            counted = len(found)
        return _Reads(_strongest(found), tuple(dict.fromkeys(unresolved)))

    def _resource(
        self,
        traversal: Traversal,
        scope: _Scope,
        steps: tuple[_Step, ...],
        paired: bool,
        dynamic: bool,
        unresolved: list[str],
    ) -> Iterator[NodeAttribute]:
        instances = self._instances.get(
            (scope.module, traversal.mode, traversal.type, traversal.name)
        )
        if traversal.mode == "data":
            yield from self._data_source(
                traversal, instances, scope, steps, paired, dynamic, unresolved
            )
        elif instances:
            attribute = attribute_of(traversal.rest)
            access = Access.ATTRIBUTE if attribute else Access.OBJECT
            for key, certainty in _select(instances, traversal.index, scope.key, paired, dynamic):
                yield NodeAttribute(instances[key].address, attribute, access, certainty)

    def _data_source(
        self,
        traversal: Traversal,
        instances: Mapping[Key, PlannedInstance] | None,
        scope: _Scope,
        steps: tuple[_Step, ...],
        paired: bool,
        dynamic: bool,
        unresolved: list[str],
    ) -> Iterator[NodeAttribute]:
        """Follow a reference to a data source to the resources the data source reads.

        A data source is something the plan reads, not something it creates, so it is
        never the target of a reference; what its arguments refer to passes through it.
        """
        config = self._resources.get((_names(scope.module), "data", traversal.type, traversal.name))
        step: _Step = (scope.module, "data", f"{traversal.type}.{traversal.name}")
        if config is None or step in steps or len(steps) >= MAX_CHAIN_DEPTH:
            return
        if instances:
            # Deferred to apply: its instances and their keys are in the plan
            selected = _select(instances, traversal.index, scope.key, paired, dynamic)
        elif traversal.index is not None:
            selected = [(traversal.index.key, Certainty.DEFINITE)]
        elif paired and scope.key is not None:
            selected = [(scope.key, Certainty.CONDITIONAL)]
        else:
            selected = [(None, Certainty.DEFINITE)]

        arguments = list(self._arguments(config.get("expressions"), 0))
        for_each = _mapping(config.get("for_each_expression"))
        for key, certainty in selected:
            inner = _Scope(scope.module, key, for_each)
            found: list[_Reads] = [
                self._expression(argument, inner, (*steps, step), False) for argument in arguments
            ]
            if is_expression(for_each):
                found.append(
                    self._expression(
                        for_each, _Scope(scope.module, key, None), (*steps, step), True
                    )
                )
            for reads in found:
                unresolved.extend(reads.unresolved)
                for reference in reads.references:
                    yield _weaken(reference) if certainty is Certainty.CONDITIONAL else reference

    def _arguments(self, node: object, depth: int) -> Iterator[Mapping[str, Any]]:
        """Every argument below a node of ``expressions``, nested blocks included."""
        if depth > MAX_VALUE_DEPTH or not self._budget.spend():
            return
        if is_expression(node):
            yield node
        elif isinstance(node, Mapping):
            for child in node.values():
                yield from self._arguments(child, depth + 1)
        elif isinstance(node, list):
            for child in node:
                yield from self._arguments(child, depth + 1)

    def _module(
        self,
        traversal: Traversal,
        scope: _Scope,
        steps: tuple[_Step, ...],
        paired: bool,
        dynamic: bool,
        unresolved: list[str],
    ) -> Iterator[NodeAttribute]:
        """Follow ``module.m.output`` into the child module."""
        call = self._calls.get((_names(scope.module), traversal.name))
        child = call.get("module") if call is not None else None
        outputs = child.get("outputs") if isinstance(child, Mapping) else None
        if not isinstance(outputs, Mapping):
            return
        known = self._module_keys.get((scope.module, traversal.name))
        if known:
            selected = _select(known, traversal.index, scope.key, paired, dynamic)
        elif traversal.index is not None:
            selected = [(traversal.index.key, Certainty.DEFINITE)]
        else:
            # A module without planned instances can still pass a value through
            selected = [(scope.key if paired else None, Certainty.DEFINITE)]

        output = (
            traversal.rest[0] if traversal.rest and isinstance(traversal.rest[0], str) else None
        )
        # With a computed index the plan does not name the output; any of them may be meant
        wanted = [output] if output is not None else [str(name) for name in outputs]
        attribute = attribute_of(traversal.rest[1:]) if output is not None else ""
        for key, certainty in selected:
            inner = _Scope((*scope.module, (traversal.name, key)), None, None)
            for name in wanted:
                declared = outputs.get(name)
                expression = declared.get("expression") if isinstance(declared, Mapping) else None
                step: _Step = (inner.module, "output", name)
                if (
                    not isinstance(expression, Mapping)
                    or step in steps
                    or len(steps) >= MAX_CHAIN_DEPTH
                ):
                    continue
                reads = self._expression(expression, inner, (*steps, step), False)
                unresolved.extend(reads.unresolved)
                for reference in reads.references:
                    reference = _withattribute_of(reference, attribute)
                    inferred = certainty is Certainty.CONDITIONAL or output is None
                    yield _weaken(reference) if inferred else reference

    def _variable(
        self, traversal: Traversal, scope: _Scope, steps: tuple[_Step, ...], unresolved: list[str]
    ) -> Iterator[NodeAttribute]:
        """Follow ``var.x`` to the argument of the module call that sets it."""
        if not scope.module:
            # A root variable has a value at plan time; it refers to nothing
            return
        parent = scope.module[:-1]
        call_name, call_key = scope.module[-1]
        call = self._calls.get((_names(parent), call_name))
        arguments = call.get("expressions") if call is not None else None
        expression = arguments.get(traversal.name) if isinstance(arguments, Mapping) else None
        step: _Step = (scope.module, "var", traversal.name)
        if (
            call is None
            or not is_expression(expression)
            or step in steps
            or len(steps) >= MAX_CHAIN_DEPTH
        ):
            return
        outer = _Scope(parent, call_key, _mapping(call.get("for_each_expression")))
        reads = self._expression(expression, outer, (*steps, step), False)
        unresolved.extend(reads.unresolved)
        attribute = attribute_of(traversal.rest)
        for reference in reads.references:
            yield _withattribute_of(reference, attribute)

    def _each_value(
        self, traversal: Traversal, scope: _Scope, steps: tuple[_Step, ...], unresolved: list[str]
    ) -> Iterator[NodeAttribute]:
        """Follow ``each.value`` to what ``for_each`` iterates over, paired by key."""
        if scope.for_each is None or len(steps) >= MAX_CHAIN_DEPTH:
            return
        outside = _Scope(scope.module, scope.key, None)
        step: _Step = (scope.module, "each", "value")
        reads = self._expression(scope.for_each, outside, (*steps, step), True)
        unresolved.extend(reads.unresolved)
        attribute = attribute_of(traversal.rest)
        for reference in reads.references:
            yield _weaken(_withattribute_of(reference, attribute))

    # -- Dependencies ------------------------------------------------------------------------

    def _depends_on(self, entries: object, scope: _Scope) -> list[str]:
        """The instances a ``depends_on`` list names, in the module instance of ``scope``."""
        found: list[str] = []
        counted = 0
        for entry in entries if isinstance(entries, list) else ():
            tokens = tokenize(entry) if isinstance(entry, str) else None
            if not tokens or not self._budget.spend():
                continue
            traversal = parse_traversal(tokens)
            if traversal.kind == "resource" and traversal.mode != "data":
                instances = self._instances.get(
                    (scope.module, traversal.mode, traversal.type, traversal.name)
                )
                for key, _ in _select(instances or (), traversal.index, None, False, False):
                    if instances is not None:
                        found.append(instances[key].address)
            elif traversal.kind == "module":
                known = self._module_keys.get((scope.module, traversal.name), {})
                for key, _ in _select(known, traversal.index, None, False, False):
                    found.extend(self._under.get((*scope.module, (traversal.name, key)), ()))
            self._budget.spend(len(found) - counted)
            counted = len(found)
        return found

    def _inherited_dependencies(self, module: ModulePath) -> tuple[str, ...]:
        """What the ``depends_on`` of the enclosing module calls adds to every instance."""
        if not module:
            return ()
        known = self._inherited.get(module)
        if known is not None:
            return known
        found: dict[str, None] = {}
        for depth in range(1, len(module) + 1):
            parent = module[: depth - 1]
            name, key = module[depth - 1]
            call = self._calls.get((_names(parent), name))
            if call is not None:
                for address in self._depends_on(call.get("depends_on"), _Scope(parent, key, None)):
                    found.setdefault(address)
        self._inherited[module] = tuple(found)
        return self._inherited[module]

    # -- Policy documents --------------------------------------------------------------------

    def _document(
        self, expression: Mapping[str, Any], scope: _Scope, steps: tuple[_Step, ...]
    ) -> PlannedInstance | None:
        """The policy document an expression stands for, if it refers to nothing else."""
        found = self._documents(expression, scope, steps)
        return found[0] if found is not None and len(found) == 1 else None

    def _documents(
        self, expression: Mapping[str, Any], scope: _Scope, steps: tuple[_Step, ...]
    ) -> list[PlannedInstance] | None:
        """The policy documents an expression refers to; None if it reads anything else.

        The documents are deferred ``aws_iam_policy_document`` instances, referred to by
        their ``json``, directly or through module inputs and outputs.
        """
        traversals = parse_traversals(expression.get("references"))
        real = [
            traversal
            for traversal in traversals
            if traversal.kind not in ("each_key", "count_index")
        ]
        paired = len(real) != len(traversals)
        documents: list[PlannedInstance] = []
        for traversal in real:
            if not self._budget.spend() or len(steps) >= MAX_CHAIN_DEPTH:
                return None
            if traversal.kind == "resource":
                instances = self._instances.get(
                    (scope.module, "data", traversal.type, traversal.name)
                )
                if (
                    traversal.mode != "data"
                    or traversal.type != POLICY_DOCUMENT
                    or not instances
                    or attribute_of(traversal.rest) not in ("json", "minified_json", "")
                ):
                    return None
                selected = _select(instances, traversal.index, scope.key, paired, paired)
                if len(selected) != 1:
                    return None
                documents.append(instances[selected[0][0]])
            elif traversal.kind == "var" and scope.module and not traversal.rest:
                parent = scope.module[:-1]
                call_name, call_key = scope.module[-1]
                call = self._calls.get((_names(parent), call_name))
                arguments = call.get("expressions") if call is not None else None
                argument = arguments.get(traversal.name) if isinstance(arguments, Mapping) else None
                step: _Step = (scope.module, "var", traversal.name)
                if call is None or not is_expression(argument) or step in steps:
                    return None
                outer = _Scope(parent, call_key, _mapping(call.get("for_each_expression")))
                inner = self._documents(argument, outer, (*steps, step))
                if inner is None:
                    return None
                documents.extend(inner)
            elif (
                traversal.kind == "module"
                and len(traversal.rest) == 1
                and isinstance(traversal.rest[0], str)
            ):
                call = self._calls.get((_names(scope.module), traversal.name))
                child = call.get("module") if call is not None else None
                outputs = child.get("outputs") if isinstance(child, Mapping) else None
                declared = outputs.get(traversal.rest[0]) if isinstance(outputs, Mapping) else None
                output = declared.get("expression") if isinstance(declared, Mapping) else None
                known = self._module_keys.get((scope.module, traversal.name), {})
                selected = _select(known, traversal.index, scope.key, paired, paired)
                step = ((*scope.module, (traversal.name, None)), "output", traversal.rest[0])
                if not isinstance(output, Mapping) or len(selected) != 1 or step in steps:
                    return None
                inside = _Scope((*scope.module, (traversal.name, selected[0][0])), None, None)
                inner = self._documents(output, inside, (*steps, step))
                if inner is None:
                    return None
                documents.extend(inner)
            else:
                return None
        return documents

    def _recover(self, document: PlannedInstance, depth: int) -> MapValue | None:
        """The IAM document a deferred policy document data source will render.

        None when it cannot be told from the plan: the data source merges a document
        that is not recoverable, or statements whose ``Sid`` decides the result.
        """
        if document.address in self._recovered:
            return self._recovered[document.address]
        if (
            document.address in self._in_progress
            or depth >= MAX_CHAIN_DEPTH
            or len(self._in_progress) >= MAX_CHAIN_DEPTH
        ):
            return None
        recovered = self._recover_once(document, depth)
        if recovered is not None and not self._budget.spend(size_of(recovered)):
            recovered = None
        self._recovered[document.address] = recovered
        return recovered

    def _recover_once(self, document: PlannedInstance, depth: int) -> MapValue | None:
        arguments = self.resolve(document).resolved
        own = to_policy_document(arguments)
        names = _names(document.module)
        config = self._resources.get((names, "data", document.type, document.name))
        expressions = config.get("expressions") if config is not None else None
        scope = _Scope(
            document.module,
            document.key,
            _mapping(config.get("for_each_expression")) if config is not None else None,
        )

        merged: list[list[MapValue]] = []
        for group in (_SOURCE_ARGUMENTS, _OVERRIDE_ARGUMENTS):
            documents: list[MapValue] = []
            for argument in group:
                value = arguments.get(argument)
                if value is None:
                    continue
                expression = expressions.get(argument) if isinstance(expressions, Mapping) else None
                found = self._merged(value, expression, scope, depth)
                if found is None:
                    return None
                documents.extend(found)
            merged.append(documents)
        return merge_documents(merged[0], own, merged[1])

    def _merged(
        self, value: Value, expression: object, scope: _Scope, depth: int
    ) -> list[MapValue] | None:
        """The documents one source or override argument holds; None if one is not known."""
        members = value.items if isinstance(value, ListValue) else (value,)
        documents: list[MapValue] = []
        unknown = 0
        for member in members:
            text = member.text if isinstance(member, Scalar) else None
            if text is None:
                unknown += 1
                continue
            parsed = parse_policy_json(text, self._budget)
            if parsed is None:
                return None
            documents.append(parsed)
        if unknown:
            referred = self._documents(expression, scope, ()) if is_expression(expression) else None
            if referred is None or len(referred) != unknown:
                return None
            for instance in referred:
                recovered = self._recover(instance, depth + 1)
                if recovered is None:
                    return None
                documents.append(recovered)
        return documents

    # -- Attribute values --------------------------------------------------------------------

    def _build(
        self, value: object, unknown: object, path: AttributePath, walk: _InstanceWalk, depth: int
    ) -> Value | None:
        """Join a planned value with what ``after_unknown`` says about the same place."""
        if unknown is True:
            return self._unknown(path, walk)
        if value is None:
            if not _any_unknown(unknown, 0):
                return None
            # Nothing is planned here, yet something below is unknown
            value = {} if isinstance(unknown, Mapping) else [None] * len(_sequence(unknown))
        if not self._budget.spend():
            return OVER_BUDGET
        if isinstance(value, (str, bool, int, float)):
            return text_scalar(literal_text(value))
        if depth >= MAX_VALUE_DEPTH:
            return TOO_DEEP
        if isinstance(value, Mapping):
            flags = unknown if isinstance(unknown, Mapping) else {}
            entries: list[tuple[str, Value]] = []
            for key in (*value, *(key for key in flags if key not in value)):
                child = self._build(
                    value.get(key), flags.get(key), (*path, str(key)), walk, depth + 1
                )
                if child is not None:
                    entries.append((str(key), child))
                if self._budget.exhausted:
                    break
            return MapValue(tuple(entries))
        if isinstance(value, list):
            marks = _sequence(unknown)
            aligned = len(marks) == len(value)
            items: list[Value] = []
            for index, member in enumerate(value):
                child = self._build(
                    member, marks[index] if aligned else None, (*path, index), walk, depth + 1
                )
                if child is None:
                    # Terraform writes null for a list member it does not know yet
                    child = self._unknown((*path, index), walk)
                items.append(child)
                if self._budget.exhausted:
                    break
            if not aligned and _any_unknown(unknown, 0):
                items.append(self._unknown(path, walk))
            return ListValue(tuple(items))
        return text_scalar(str(value))

    def _unknown(self, path: AttributePath, walk: _InstanceWalk) -> Value:
        """The value of an attribute that is unknown at plan time."""
        document = walk.documents.get(path)
        detail = ""
        if document is not None:
            recovered = self._recover(document, 0)
            if recovered is not None:
                return recovered
            detail = f"the policy document {document.address} cannot be recovered from the plan"
        if not self._budget.spend():
            return OVER_BUDGET
        reads = walk.reads_at(path)
        if reads is None:
            return _COMPUTED
        references, unresolved = reads
        return Scalar(
            (Unknown(UnknownReason.EXPRESSION_NOT_IN_PLAN, detail or unresolved, references),)
        )


# -- Helpers -------------------------------------------------------------------------------

_COMPUTED: Final = Scalar((Unknown(UnknownReason.COMPUTED),))


def _names(module: ModulePath) -> tuple[str, ...]:
    return tuple(name for name, _ in module)


def _mapping(value: object) -> Mapping[str, Any] | None:
    return value if isinstance(value, Mapping) else None


def _sequence(value: object) -> Sequence[object]:
    return value if isinstance(value, list) else ()


def _block_names(path: AttributePath) -> tuple[str, ...]:
    """The block names of a path, without the indexes between them."""
    return tuple(part for part in path if isinstance(part, str))


def _any_unknown(flags: object, depth: int) -> bool:
    """Whether a part of ``after_unknown`` marks anything as unknown."""
    if flags is True:
        return True
    if depth >= MAX_VALUE_DEPTH:
        return False
    if isinstance(flags, Mapping):
        return any(_any_unknown(flag, depth + 1) for flag in flags.values())
    if isinstance(flags, list):
        return any(_any_unknown(flag, depth + 1) for flag in flags)
    return False


def _constants_fit(block: Mapping[str, Any], planned: Mapping[str, Any]) -> bool:
    """Whether a planned block has the constant arguments of a configuration block."""
    for key, node in block.items():
        if is_expression(node):
            constant = node.get("constant_value")
            if constant is not None and _canonical(constant, 0) != _canonical(planned.get(key), 0):
                return False
    return True


def _canonical(value: object, depth: int) -> str:
    """Text that is equal for a constant argument and the planned value it sets.

    The provider converts a constant to the type of the attribute and orders the members
    of a set by hash, so scalars are compared as text and lists without their order.
    """
    if value is None:
        return "null"
    if isinstance(value, (str, bool, int, float)):
        return json.dumps(literal_text(value))
    if depth >= MAX_VALUE_DEPTH:
        return "?"
    if isinstance(value, list):
        return "[" + ",".join(sorted(_canonical(member, depth + 1) for member in value)) + "]"
    if isinstance(value, Mapping):
        entries = sorted(
            f"{json.dumps(str(key))}:{_canonical(member, depth + 1)}"
            for key, member in value.items()
            if member is not None
        )
        return "{" + ",".join(entries) + "}"
    return "?"
