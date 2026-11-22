"""Find everything a run of the lab created, by name and by tag.

A lab resource is found in two independent ways:

- by name: every service the lab uses is listed, and what starts with the
  run's name prefix is the run's. This also finds what cannot carry the lab's
  tags, such as the log groups AgentCore creates by itself, and the code
  interpreter the pass-role proof creates from inside an agent;
- by tag: the Resource Groups Tagging API is asked for everything that
  carries the project tag and the run id, which catches a resource of a kind
  this module does not list.

A listing that fails is a problem, and an inventory with a problem never
reports "nothing remains": it could not look.

The tagging API can go on listing a resource for a while after it was deleted.
For the kinds this module lists by name, the listing by name therefore decides
whether a resource exists, and a tag-only entry of such a kind is shown as a
note. A tagged resource of any other kind counts as existing.

Only names are shown. ARNs hold the account id and stay inside the process.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any, Final

from labkit import naming
from labkit.runner import Aws, CommandFailedError

STACK: Final = "cloudformation-stack"
RUNTIME: Final = "agentcore-runtime"
MEMORY: Final = "agentcore-memory"
INTERPRETER: Final = "agentcore-code-interpreter"
WORKLOAD_IDENTITY: Final = "agentcore-workload-identity"
REPOSITORY: Final = "ecr-repository"
SECRET: Final = "secret"
ROLE: Final = "iam-role"
LOG_GROUP: Final = "log-group"
TAGGED: Final = "tagged-resource"

GONE_STACK_STATUSES: Final = frozenset({"DELETE_COMPLETE"})
# What the ARN of a kind that is listed by name looks like
_LISTED_BY_NAME: Final = (
    ":stack/",
    ":runtime/",
    ":memory/",
    ":code-interpreter-custom/",
    "/workload-identity/",
    ":repository/",
    ":secret:",
    ":role/",
    ":log-group:",
)


@dataclass(frozen=True)
class Found:
    """One lab resource that exists."""

    kind: str
    name: str
    identifier: str
    """What the service's delete call takes: an id, a name or an ARN."""
    arn: str = ""
    detail: str = ""


@dataclass
class Inventory:
    found: list[Found] = field(default_factory=list)
    problems: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)

    @property
    def clean(self) -> bool:
        """Nothing was found, and every place was looked at."""
        return not self.found and not self.problems

    def of_kind(self, kind: str) -> list[Found]:
        return [item for item in self.found if item.kind == kind]


def _items(answer: Any, key: str) -> list[dict[str, Any]]:
    values = answer.get(key) if isinstance(answer, dict) else None
    return [value for value in values or [] if isinstance(value, dict)]


def _text(item: dict[str, Any], key: str) -> str:
    value = item.get(key)
    return value if isinstance(value, str) else ""


def _bare(arn: str) -> str:
    return arn[:-2] if arn.endswith(":*") else arn


@dataclass
class Collector:
    """Lists the lab's resources of one run, or of every run when ``names`` is None."""

    aws: Aws
    names: naming.Names | None

    def _mine(self, name: str) -> bool:
        if not name:
            return False
        if self.names is None:
            return naming.is_lab_name(name)
        return name.startswith(self.names.prefix)

    def _my_stack(self, name: str) -> bool:
        if self.names is None:
            return name.startswith(f"{naming.STACK_PREFIX}-")
        return name == self.names.stack

    def _my_log_group(self, name: str) -> bool:
        if not name.startswith(naming.LOG_GROUP_PREFIX):
            return False
        return self._mine(name[len(naming.LOG_GROUP_PREFIX) :])

    # Each lister returns what it found; an error it cannot explain is raised

    def stacks(self) -> list[Found]:
        if self.names is not None:
            answer = self.aws.run_or_none(
                "cloudformation", "describe-stacks", "--stack-name", self.names.stack
            )
        else:
            answer = self.aws.run("cloudformation", "describe-stacks")
        return [
            Found(
                STACK,
                _text(stack, "StackName"),
                _text(stack, "StackName"),
                _text(stack, "StackId"),
                _text(stack, "StackStatus"),
            )
            for stack in _items(answer or {}, "Stacks")
            if self._my_stack(_text(stack, "StackName"))
            and _text(stack, "StackStatus") not in GONE_STACK_STATUSES
        ]

    def runtimes(self) -> list[Found]:
        answer = self.aws.run("bedrock-agentcore-control", "list-agent-runtimes")
        return [
            Found(
                RUNTIME,
                _text(item, "agentRuntimeName"),
                _text(item, "agentRuntimeId"),
                _text(item, "agentRuntimeArn"),
                _text(item, "status"),
            )
            for item in _items(answer, "agentRuntimes")
            if self._mine(_text(item, "agentRuntimeName"))
            or self._mine(_text(item, "agentRuntimeId"))
        ]

    def memories(self) -> list[Found]:
        answer = self.aws.run("bedrock-agentcore-control", "list-memories")
        return [
            Found(
                MEMORY,
                _text(item, "id"),
                _text(item, "id"),
                _text(item, "arn"),
                _text(item, "status"),
            )
            for item in _items(answer, "memories")
            if self._mine(_text(item, "id"))
        ]

    def interpreters(self) -> list[Found]:
        answer = self.aws.run(
            "bedrock-agentcore-control", "list-code-interpreters", "--type", "CUSTOM"
        )
        return [
            Found(
                INTERPRETER,
                _text(item, "name") or _text(item, "codeInterpreterId"),
                _text(item, "codeInterpreterId"),
                _text(item, "codeInterpreterArn"),
                _text(item, "status"),
            )
            for item in _items(answer, "codeInterpreterSummaries")
            if (self._mine(_text(item, "name")) or self._mine(_text(item, "codeInterpreterId")))
            and _text(item, "status") != "DELETED"
        ]

    def workload_identities(self) -> list[Found]:
        answer = self.aws.run("bedrock-agentcore-control", "list-workload-identities")
        return [
            Found(
                WORKLOAD_IDENTITY,
                _text(item, "name"),
                _text(item, "name"),
                _text(item, "workloadIdentityArn"),
            )
            for item in _items(answer, "workloadIdentities")
            if self._mine(_text(item, "name"))
        ]

    def repositories(self) -> list[Found]:
        answer = self.aws.run("ecr", "describe-repositories")
        return [
            Found(
                REPOSITORY,
                _text(item, "repositoryName"),
                _text(item, "repositoryName"),
                _text(item, "repositoryArn"),
            )
            for item in _items(answer, "repositories")
            if self._mine(_text(item, "repositoryName"))
        ]

    def secrets(self) -> list[Found]:
        answer = self.aws.run("secretsmanager", "list-secrets", "--include-planned-deletion")
        return [
            Found(
                SECRET,
                _text(item, "Name"),
                _text(item, "ARN"),
                _text(item, "ARN"),
                "scheduled for deletion" if item.get("DeletedDate") else "",
            )
            for item in _items(answer, "SecretList")
            if self._mine(_text(item, "Name"))
        ]

    def roles(self) -> list[Found]:
        answer = self.aws.run("iam", "list-roles")
        return [
            Found(ROLE, _text(item, "RoleName"), _text(item, "RoleName"), _text(item, "Arn"))
            for item in _items(answer, "Roles")
            if self._mine(_text(item, "RoleName"))
        ]

    def log_groups(self) -> list[Found]:
        prefix = (
            self.names.log_group_prefix
            if self.names
            else naming.LOG_GROUP_PREFIX + naming.NAME_PREFIX
        )
        answer = self.aws.run("logs", "describe-log-groups", "--log-group-name-prefix", prefix)
        return [
            Found(
                LOG_GROUP,
                _text(item, "logGroupName"),
                _text(item, "logGroupName"),
                _bare(_text(item, "arn")),
            )
            for item in _items(answer, "logGroups")
            if self._my_log_group(_text(item, "logGroupName"))
        ]

    def tagged(self) -> list[Found]:
        filters = [f"Key={naming.PROJECT_TAG_KEY},Values={naming.PROJECT_TAG_VALUE}"]
        if self.names is not None:
            filters.append(f"Key={naming.RUN_TAG_KEY},Values={self.names.run_id}")
        answer = self.aws.run(
            "resourcegroupstaggingapi", "get-resources", "--tag-filters", *filters
        )
        found = []
        for item in _items(answer, "ResourceTagMappingList"):
            arn = _text(item, "ResourceARN")
            if arn:
                # The last part of an ARN is a name; the account id in front of it is not shown
                found.append(Found(TAGGED, arn.rsplit(":", 1)[-1], arn, arn))
        return found

    def listers(self) -> list[tuple[str, Callable[[], list[Found]]]]:
        return [
            (STACK, self.stacks),
            (RUNTIME, self.runtimes),
            (MEMORY, self.memories),
            (INTERPRETER, self.interpreters),
            (WORKLOAD_IDENTITY, self.workload_identities),
            (REPOSITORY, self.repositories),
            (SECRET, self.secrets),
            (ROLE, self.roles),
            (LOG_GROUP, self.log_groups),
            (TAGGED, self.tagged),
        ]

    def collect(self) -> Inventory:
        inventory = Inventory()
        for kind, lister in self.listers():
            try:
                items = lister()
            except CommandFailedError as exc:
                code = exc.code or "error"
                inventory.problems.append(f"could not list {kind}: {code}")
                continue
            known = {_bare(item.arn) for item in inventory.found if item.arn}
            for item in items:
                if kind != TAGGED:
                    inventory.found.append(item)
                elif _bare(item.arn) in known:
                    continue  # already found by name
                elif any(marker in item.arn for marker in _LISTED_BY_NAME):
                    inventory.notes.append(
                        f"the tagging API still lists {item.name}, which the service itself "
                        "no longer lists; this is usual for some minutes after a delete"
                    )
                else:
                    inventory.found.append(item)
        return inventory


def collect(aws: Aws, names: naming.Names | None) -> Inventory:
    return Collector(aws, names).collect()


def render(inventory: Inventory, scope: str) -> str:
    lines = []
    if inventory.found:
        lines.append(f"Lab resources that exist ({scope}):")
        width = max(len(item.kind) for item in inventory.found)
        for item in sorted(inventory.found, key=lambda found: (found.kind, found.name)):
            detail = f"  [{item.detail}]" if item.detail else ""
            lines.append(f"  {item.kind.ljust(width)}  {item.name}{detail}")
    else:
        lines.append(f"No lab resource found ({scope}).")
    for note in inventory.notes:
        lines.append(f"  note: {note}")
    for problem in inventory.problems:
        lines.append(f"  PROBLEM: {problem}")
    if inventory.problems:
        lines.append("The inventory is incomplete, so it does not confirm that nothing remains.")
    return "\n".join(lines)
