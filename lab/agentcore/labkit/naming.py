"""Names and tags of everything the lab creates.

The CloudFormation templates and the Terraform configurations spell the same
names; ``tests/test_lab`` holds them to this module. Every name starts with the
prefix and the run id, so one account can hold several runs and a script can
tell a lab resource from any other by its name alone.

AgentCore names allow letters, digits and underscores only, which is why the
names use underscores. A CloudFormation stack name allows no underscore, so
the stack name uses hyphens.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Final

PROJECT_TAG_KEY: Final = "Project"
PROJECT_TAG_VALUE: Final = "threatcode-agentcore-lab"
RUN_TAG_KEY: Final = "RunId"
EXPIRY_TAG_KEY: Final = "ExpiresUtc"
"""When the run is to be torn down by. Set by the deploy scripts, on every resource they create."""

NAME_PREFIX: Final = "tc_aclab"
STACK_PREFIX: Final = "tc-aclab"
LOG_GROUP_PREFIX: Final = "/aws/bedrock-agentcore/runtimes/"

BOUNDARY_POLICY_NAME: Final = "tc_aclab_permissions_boundary"
"""The permissions boundary every lab role carries. An administrator creates it once, from
``iam/lab-permissions-boundary.json``; the lab identity cannot create or change it."""
SERVICE_LINKED_ROLE: Final = "AWSServiceRoleForBedrockAgentCoreRuntimeIdentity"
"""AWS creates this role with the first runtime of an account. It belongs to no run."""
SERVICE_LINKED_ROLE_SERVICE: Final = "runtime-identity.bedrock-agentcore.amazonaws.com"

# Three to ten characters, a letter first: short enough that every name stays
# under the 48 characters AgentCore allows, and no character that a shell, a
# regular expression or an ARN gives a meaning to.
RUN_ID_PATTERN: Final = "[a-z][a-z0-9]{2,9}"
_RUN_ID = re.compile(RUN_ID_PATTERN)

PROOF_COUNT: Final = 7
MEMORY_PROOFS: Final = ("memory-read", "memory-write")
"""The proofs that go through an AgentCore Memory. ``proofs`` derives the same two from the
capabilities of its table, and ``tests/test_lab`` holds the two together."""


def proof_coverage(memory: bool) -> str:
    """How many of the proofs a run can run, in the words every summary uses."""
    if memory:
        return f"All {PROOF_COUNT} proofs can run in this run."
    return (
        f"{PROOF_COUNT - len(MEMORY_PROOFS)} of {PROOF_COUNT} proofs can run in this run; "
        f"{' and '.join(MEMORY_PROOFS)} are not run: this run has no memory."
    )


VARIANTS: Final = ("vulnerable", "fixed")
DIALECTS: Final = ("cloudformation", "terraform")
AGENTS: Final = ("agent_a", "agent_b")


class NamingError(ValueError):
    """A run id that is not a run id."""


def check_run_id(run_id: str) -> str:
    if not isinstance(run_id, str) or _RUN_ID.fullmatch(run_id) is None:
        raise NamingError(
            "the run id must be 3 to 10 characters, lower-case letters and digits, "
            "starting with a letter (for example r1a)"
        )
    return run_id


def other_agent(agent: str) -> str:
    if agent not in AGENTS:
        raise NamingError(f"not an agent of the lab: {agent!r}")
    return AGENTS[1 - AGENTS.index(agent)]


@dataclass(frozen=True)
class Names:
    """Every name of one run."""

    run_id: str

    def __post_init__(self) -> None:
        check_run_id(self.run_id)

    @property
    def prefix(self) -> str:
        """What every resource name of this run starts with."""
        return f"{NAME_PREFIX}_{self.run_id}_"

    @property
    def stack(self) -> str:
        return f"{STACK_PREFIX}-{self.run_id}"

    def runtime(self, agent: str) -> str:
        other_agent(agent)
        return f"{self.prefix}{agent}"

    def repository(self, agent: str) -> str:
        other_agent(agent)
        return f"{self.prefix}{agent}"

    def memory(self, agent: str) -> str:
        other_agent(agent)
        return f"{self.prefix}memory_{agent[-1]}"

    @property
    def interpreter(self) -> str:
        return f"{self.prefix}interpreter"

    @property
    def passrole_interpreter(self) -> str:
        """The code interpreter the pass-role proof creates from inside an agent."""
        return f"{self.prefix}passrole_ci"

    @property
    def interpreter_secret(self) -> str:
        return f"{self.prefix}interpreter_secret"

    @property
    def passrole_secret(self) -> str:
        return f"{self.prefix}passrole_secret"

    @property
    def shared_role(self) -> str:
        """The one execution role of both agents; exists in the vulnerable stack only."""
        return f"{self.prefix}shared_role"

    def agent_role(self, agent: str) -> str:
        """The execution role of one agent; exists in the fixed stack only."""
        other_agent(agent)
        return f"{self.prefix}{agent}_role"

    @property
    def interpreter_role(self) -> str:
        return f"{self.prefix}interpreter_role"

    @property
    def passrole_target_role(self) -> str:
        return f"{self.prefix}passrole_target_role"

    @property
    def log_group_prefix(self) -> str:
        """Log groups AgentCore creates by itself for the runtimes of this run."""
        return f"{LOG_GROUP_PREFIX}{self.prefix}"

    @property
    def tags(self) -> dict[str, str]:
        return {PROJECT_TAG_KEY: PROJECT_TAG_VALUE, RUN_TAG_KEY: self.run_id}

    def carried_by(self, tags: object) -> bool:
        """Whether ``tags`` (a mapping of tag keys to values) hold both tags of this run."""
        return isinstance(tags, dict) and all(
            tags.get(key) == value for key, value in self.tags.items()
        )

    @property
    def roles(self) -> tuple[str, ...]:
        """Every role either stack creates."""
        return (
            self.shared_role,
            *(self.agent_role(agent) for agent in AGENTS),
            self.interpreter_role,
            self.passrole_target_role,
        )

    def secret_marker(self, which: str) -> str:
        """The value the deploy script stores in a lab secret. It is not a secret.

        The proofs never read it back: they ask for the name of the secret only.
        """
        return f"threatcode agentcore lab marker for {self.run_id} {which}, not a secret"


def owns(name: str, run_id: str) -> bool:
    """Whether ``name`` (a resource name, or an id that starts with the name) is of this run."""
    return name.startswith(Names(run_id).prefix)


def is_lab_name(name: str) -> bool:
    """Whether ``name`` belongs to any run of the lab."""
    return re.match(rf"{NAME_PREFIX}_{RUN_ID_PATTERN}_", name) is not None
