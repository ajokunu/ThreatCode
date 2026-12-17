"""The ``live-proven`` tag of the capability catalog rests on a proof the lab defines.

A capability can be tagged ``live-proven`` only if a proof of the lab kit defines it
(``labkit.proofs``). That a proof was performed in a run is held by the exact set in
tests/test_agentcore/test_capabilities.py, not here: the kit also defines proofs that a
run did not perform. The scanner's package does not import the lab, so the tie is held
here: every ``live-proven`` capability, or the family it belongs to, is the capability of
a proof of the kit.
"""

from __future__ import annotations

from threatcode.agentcore import capabilities
from threatcode.agentcore.capabilities import Provenance


def proof_capabilities() -> set[str]:
    from labkit import proofs

    return {proof.capability for proof in proofs.PROOFS}


def test_every_live_proven_capability_is_the_capability_of_a_proof_of_the_kit() -> None:
    performed = proof_capabilities()
    proven = [
        item for item in capabilities.CAPABILITIES if item.provenance is Provenance.LIVE_PROVEN
    ]

    assert proven
    for item in proven:
        assert item.id in performed or item.family_id in performed, (
            f"{item.id} is tagged live-proven and no proof of the lab kit performs it"
        )


def test_the_scanner_package_does_not_import_the_lab() -> None:
    from pathlib import Path

    root = Path(capabilities.__file__).resolve().parents[1]
    sources = list(root.rglob("*.py"))

    assert root.name == "threatcode"
    assert len(sources) > 100
    for source in sources:
        text = source.read_text(encoding="utf-8")
        assert "labkit" not in text, source.relative_to(root).as_posix()
