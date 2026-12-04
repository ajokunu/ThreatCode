"""The matcher writes into no object of another module.

On the branch before the port the matcher asked ``InfraNode.holds_not_collected`` of every
node, a cache the node kept of whether its resolved tree held a value not collected, and
three tests held that cache. The port uses 1.0.0's three-valued matcher instead
(step 10 of the port to 1.0.0): a snapshot's value not collected is a ``values.Unknown`` in
the properties a rule reads, and a property a snapshot does not hold is unknown by the
node's evidence (``values.missing_is_unknown``), so the matcher reads no resolved tree and
the cache and its tests are gone. What stays is that the matcher keeps no state on objects
it is given.
"""

from __future__ import annotations

import ast
from pathlib import Path

from threatcode.engine.rules import matcher


def test_the_matcher_writes_into_no_object_of_another_module() -> None:
    """No ``__dict__``, ``setattr`` or attribute assignment on anything but a local name."""
    tree = ast.parse(Path(matcher.__file__).read_text(encoding="utf-8"))
    for found in ast.walk(tree):
        if isinstance(found, ast.Attribute):
            assert found.attr != "__dict__", found.lineno
        if isinstance(found, ast.Call) and isinstance(found.func, ast.Name):
            assert found.func.id not in ("setattr", "vars"), found.lineno
        if isinstance(found, (ast.Assign, ast.AugAssign, ast.AnnAssign)):
            targets = found.targets if isinstance(found, ast.Assign) else [found.target]
            for target in targets:
                assert not isinstance(target, (ast.Attribute, ast.Subscript)) or (
                    isinstance(target, ast.Subscript) and isinstance(target.value, ast.Name)
                ), found.lineno
