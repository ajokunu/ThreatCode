"""``ListSessions`` and ``ListActors`` do not read another agent's memory (decision 6B-5).

``memory.read`` says "Read the conversations and the extracted records another agent
keeps". The two list actions return the identifiers of sessions and actors, not what
was said or stored: the same ruling as for ``DeleteMemory`` under
``control.self_modify``. A role that holds only them on other agents' memories raises
no ``memory.read`` finding; one with ``ListEvents`` still does. Which actions count is
the catalog's, the same for every dialect.
"""

from __future__ import annotations

from typing import Any

import pytest

from tests.test_agentcore.test_access_findings import (
    STACK,
    allow,
    memory,
    role,
    runtime,
    scan,
    sub,
    template,
)
from threatcode.agentcore import capabilities
from threatcode.engine.hybrid import HybridEngine
from threatcode.models.report import ThreatReport

AC = "bedrock-agentcore:"
LISTS = [AC + "ListSessions", AC + "ListActors"]


@pytest.fixture(scope="module")
def engine() -> HybridEngine:
    return HybridEngine()


def stack(*actions: str) -> dict[str, Any]:
    """An agent whose role holds ``actions`` on every memory, and a memory it does not own."""
    return template(
        Memory=memory(),
        Role=role(allow(list(actions), sub(STACK + "memory/*"))),
        Agent=runtime("Role"),
    )


def memory_reads(report: ThreatReport) -> list[str]:
    return sorted(
        threat.rule_id
        for threat in report.threats
        if threat.metadata.get("capability") == "memory.read"
    )


class TestTheListActions:
    def test_they_are_not_counted(self) -> None:
        counted = capabilities.capability("memory.read").actions
        assert not set(LISTS) & set(counted)
        assert AC + "ListEvents" in counted

    def test_a_role_with_only_them_raises_no_finding(self, engine: HybridEngine) -> None:
        report = scan(engine, stack(*LISTS))

        assert memory_reads(report) == []
        (radius,) = report.agent_blast_radius
        assert not [row for row in radius.reach if row.capability == "memory.read"]

    def test_one_with_list_events_still_does(self, engine: HybridEngine) -> None:
        report = scan(engine, stack(*LISTS, AC + "ListEvents"))

        assert memory_reads(report) == [
            "AGENTCORE_PATH_MEMORY_READ",
            "AGENTCORE_UNSCOPED_MEMORY_READ",
        ]

    def test_the_catalog_says_why(self) -> None:
        (caveat,) = [
            text
            for text in capabilities.capability("memory.read").caveats
            if "ListSessions" in text
        ]
        assert "raises no finding" in caveat
