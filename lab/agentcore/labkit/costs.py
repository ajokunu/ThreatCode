"""What the lab creates and what it costs, as the deploy scripts print it.

The prices are list prices in US dollars for US East (N. Virginia), read from
AWS's public pricing pages on the day in ``PRICES_CHECKED``. ``COSTS.md`` shows
the same numbers with the arithmetic; ``tests/test_lab`` holds the two
together. The estimate is an estimate: check the pricing pages again before a
run, and the bill afterwards.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Final

PRICES_CHECKED: Final = "2026-11-21"
HOURS_PER_MONTH: Final = 730


@dataclass(frozen=True)
class Price:
    what: str
    usd: float
    unit: str
    source: str


AGENTCORE_PRICING: Final = "https://aws.amazon.com/bedrock/agentcore/pricing/"
SECRETS_PRICING: Final = "https://aws.amazon.com/secrets-manager/pricing/"
ECR_PRICING: Final = "https://aws.amazon.com/ecr/pricing/"
CLOUDWATCH_PRICING: Final = "https://aws.amazon.com/cloudwatch/pricing/"

RUNTIME_CPU: Final = Price("AgentCore Runtime v1 CPU", 0.0895, "vCPU-hour", AGENTCORE_PRICING)
RUNTIME_MEMORY: Final = Price("AgentCore Runtime v1 memory", 0.00945, "GB-hour", AGENTCORE_PRICING)
RUNTIME_V2_CPU: Final = Price("AgentCore Runtime v2 CPU", 0.1276, "vCPU-hour", AGENTCORE_PRICING)
RUNTIME_V2_MEMORY: Final = Price(
    "AgentCore Runtime v2 memory", 0.0169, "GB-hour", AGENTCORE_PRICING
)
INTERPRETER_CPU: Final = Price(
    "AgentCore Code Interpreter CPU", 0.0895, "vCPU-hour", AGENTCORE_PRICING
)
INTERPRETER_MEMORY: Final = Price(
    "AgentCore Code Interpreter memory", 0.00945, "GB-hour", AGENTCORE_PRICING
)
MEMORY_INGESTION: Final = Price(
    "AgentCore short-term memory ingestion", 1.00, "GB, 12 KB minimum per event", AGENTCORE_PRICING
)
SECRET_MONTH: Final = Price("Secrets Manager secret", 0.40, "secret-month", SECRETS_PRICING)
ECR_STORAGE: Final = Price("ECR storage", 0.10, "GB-month", ECR_PRICING)
LOG_INGESTION: Final = Price("CloudWatch Logs ingestion", 0.50, "GB", CLOUDWATCH_PRICING)

PRICES: Final = (
    RUNTIME_CPU,
    RUNTIME_MEMORY,
    RUNTIME_V2_CPU,
    RUNTIME_V2_MEMORY,
    INTERPRETER_CPU,
    INTERPRETER_MEMORY,
    MEMORY_INGESTION,
    SECRET_MONTH,
    ECR_STORAGE,
    LOG_INGESTION,
)

# Assumptions of the estimate
SECRETS: Final = 2
IMAGE_GB_PER_REPOSITORY: Final = 0.07
REPOSITORIES: Final = 2
SESSIONS_PER_PROOF_RUN: Final = 26
"""Runtime and interpreter sessions that all seven proofs start, in both directions:
thirteen per entry agent, counting the sessions started in the other runtime."""
MEMORY_PROOF_SESSIONS: Final = 8
"""Of those, the sessions of the two memory proofs: two per entry agent for each proof. A run
without memory does not start them."""
SESSION_CAP_SECONDS: Final = 300
"""MaxLifetime of a runtime session and the timeout of an interpreter session."""


def idle_usd_per_hour() -> float:
    """What the stack costs while it exists and nothing is asked of it.

    Runtimes, memories and the code interpreter bill by use, so an idle stack
    pays for two secrets and for the image in two repositories.
    """
    secrets = SECRETS * SECRET_MONTH.usd / HOURS_PER_MONTH
    images = REPOSITORIES * IMAGE_GB_PER_REPOSITORY * ECR_STORAGE.usd / HOURS_PER_MONTH
    return secrets + images


def idle_usd_per_day() -> float:
    return idle_usd_per_hour() * 24


def proof_sessions(memory: bool = True) -> int:
    """The sessions one run of every proof it can run starts."""
    return SESSIONS_PER_PROOF_RUN - (0 if memory else MEMORY_PROOF_SESSIONS)


def proof_run_usd_typical(memory: bool = True) -> float:
    """One run of all seven proofs: sessions of about 90 s at 0.5 GB with 5 s of CPU."""
    per_session = 90 / 3600 * 0.5 * RUNTIME_MEMORY.usd + 5 / 3600 * RUNTIME_CPU.usd
    return proof_sessions(memory) * per_session


def proof_run_usd_ceiling(memory: bool = True) -> float:
    """The same run if every session ran to its cap at a full vCPU and 1 GB, at v2 prices."""
    per_session = SESSION_CAP_SECONDS / 3600 * (RUNTIME_V2_CPU.usd + RUNTIME_V2_MEMORY.usd)
    return proof_sessions(memory) * per_session


@dataclass(frozen=True)
class Planned:
    kind: str
    names: tuple[str, ...]
    note: str = ""


def planned_resources(variant: str, prefix: str, memory: bool = True) -> tuple[Planned, ...]:
    """What a deploy of ``variant`` creates, by the names it will have."""
    if variant == "vulnerable":
        agent_roles = Planned(
            "IAM role",
            (f"{prefix}shared_role",),
            "ONE role for both agents: the toolkit's original cross-agent statements, plus "
            "the lab's runtime command and pass-role create statements",
        )
    else:
        agent_roles = Planned(
            "IAM role",
            (f"{prefix}agent_a_role", f"{prefix}agent_b_role"),
            "one role per agent, scoped to its own repository, memory and log groups",
        )
    memories = (
        Planned(
            "AgentCore memory",
            (f"{prefix}memory_a", f"{prefix}memory_b"),
            "short-term only, 7 day event retention",
        ),
    )
    return (
        Planned("ECR repository", (f"{prefix}agent_a", f"{prefix}agent_b"), "one image each"),
        *(memories if memory else ()),
        Planned(
            "Secrets Manager secret",
            (f"{prefix}interpreter_secret", f"{prefix}passrole_secret"),
            "hold a marker text, not a secret; deleted without a recovery window",
        ),
        agent_roles,
        Planned(
            "IAM role",
            (f"{prefix}interpreter_role", f"{prefix}passrole_target_role"),
            "each may read one of the two marker secrets",
        ),
        Planned(
            "AgentCore code interpreter",
            (f"{prefix}interpreter",),
            "public network mode, with the interpreter role attached",
        ),
        Planned(
            "AgentCore runtime",
            (f"{prefix}agent_a", f"{prefix}agent_b"),
            "public network mode, IAM inbound auth, idle timeout 60 s, session cap 300 s",
        ),
    )


def render_plan(variant: str, prefix: str, memory: bool = True) -> str:
    lines = [f"Resources of the {variant} stack:"]
    for planned in planned_resources(variant, prefix, memory):
        lines.append(f"  {planned.kind}: {', '.join(planned.names)}")
        if planned.note:
            lines.append(f"      {planned.note}")
    lines.append(
        "  Created outside the stack: one log group per runtime, by AgentCore itself; "
        "teardown deletes them."
    )
    return "\n".join(lines)


def render_cost(memory: bool = True) -> str:
    proofs = "all seven proofs" if memory else "the five proofs that need no memory"
    # Without the memory proofs the typical figure is under one cent, so it is shown to a tenth
    # of a cent (three decimals); COSTS.md and the runbook write it so
    places = 2 if memory else 3
    typical = f"{proof_run_usd_typical(memory):.{places}f}"
    return "\n".join(
        [
            f"Estimated cost (list prices, US East, checked {PRICES_CHECKED}; see COSTS.md):",
            f"  while the stack exists and is idle: about ${idle_usd_per_hour():.4f} per hour, "
            f"${idle_usd_per_day():.3f} per day",
            "      two secrets and the image in two repositories; runtimes, memories and the "
            "code interpreter bill by use only",
            f"  one run of {proofs}: about ${typical}, and at most "
            f"about ${proof_run_usd_ceiling(memory):.2f} if every session ran to its cap",
            "  not included: taxes, and anything else in the account",
        ]
    )
