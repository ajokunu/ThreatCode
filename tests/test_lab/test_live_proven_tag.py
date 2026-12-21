"""The ``live-proven`` tag of the capability catalog rests on a proof the lab defines.

A capability can be tagged ``live-proven`` only if a proof of the lab kit defines it
(``labkit.proofs``). That a proof was performed in a run is held by the exact set in
tests/test_agentcore/test_capabilities.py, not here: the kit also defines proofs that a
run did not perform. The scanner's package does not import the lab, so the tie is held
here: every ``live-proven`` capability, or the family it belongs to, is the capability of
a proof of the kit, and no module of the scanner imports a module of the lab, by an import
statement or by the name of one in a string.
"""

from __future__ import annotations

import ast
from pathlib import Path

from tests.test_lab.conftest import LAB_DIR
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


def lab_module_names() -> set[str]:
    """What the lab puts on the module path: the two directories ``conftest`` adds, and ``lab``."""
    names = {"lab"}
    for directory in (LAB_DIR, LAB_DIR / "agent"):
        names.update(path.stem for path in directory.glob("*.py"))
        names.update(path.name for path in directory.iterdir() if (path / "__init__.py").is_file())
    return names


def first_parts_of_absolute_imports(tree: ast.AST) -> set[str]:
    parts: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            parts.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
            parts.add(node.module.split(".")[0])
    return parts


def test_the_scanner_package_does_not_import_the_lab() -> None:
    root = Path(capabilities.__file__).resolve().parents[1]
    sources = list(root.rglob("*.py"))
    names = lab_module_names()

    assert root.name == "threatcode"
    assert len(sources) > 100
    assert {"labkit", "labctl", "proof_agent", "lab_whoami"} <= names
    for source in sources:
        where = source.relative_to(root).as_posix()
        text = source.read_text(encoding="utf-8")
        imported = first_parts_of_absolute_imports(ast.parse(text, filename=where))
        assert not imported & names, f"{where} imports {sorted(imported & names)}"
        # An import by string, as importlib.import_module("labkit") does, is no import
        # statement: a name of the lab, other than the common word "lab", may not appear
        for name in sorted(names - {"lab"}):
            assert name not in text, f"{where} names {name}"
