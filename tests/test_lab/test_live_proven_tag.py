"""The ``live-proven`` tag of the capability catalog rests on a proof the lab defines.

A capability is tagged ``live-proven`` only when the lab performed it, and what the lab
performs is what its proofs define (``labkit.proofs``). The scanner's package does not
import the lab, so the tie is held here: every ``live-proven`` capability, or the family
it belongs to, is the capability of a proof of the kit.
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


def test_a_proof_that_names_a_family_proves_no_member_the_lab_did_not_create() -> None:
    """The pass-role proof creates a code interpreter only, so only that member is tagged."""
    performed = proof_capabilities()
    members = [
        item for item in capabilities.CAPABILITIES if item.family_id in performed and item.family
    ]

    assert members
    assert {item.id for item in members if item.provenance is Provenance.LIVE_PROVEN} == {
        "iam.pass_role_create.code_interpreter"
    }


def test_the_scanner_package_does_not_import_the_lab() -> None:
    from pathlib import Path

    root = Path(capabilities.__file__).resolve().parent
    for source in root.glob("*.py"):
        text = source.read_text(encoding="utf-8")
        assert "labkit" not in text, source.name
