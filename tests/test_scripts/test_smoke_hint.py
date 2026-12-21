"""The wheel smoke script and the collector's install hint agree on the hint's shape.

``scripts/smoke_test_wheel.sh`` greps the error of ``threatcode agentcore snapshot`` for the
install command. No pytest runs that script (CI does, after a build), so this test reads the
grep pattern out of the script and checks it against ``INSTALL_HINT``, so the two cannot
drift apart unseen.
"""

from __future__ import annotations

import re
from pathlib import Path

from threatcode.agentcore.collector.aws import INSTALL_HINT

SCRIPT = Path(__file__).resolve().parents[2] / "scripts" / "smoke_test_wheel.sh"
PATTERN_LINE = re.compile(r'grep -q "(?P<pattern>[^"]*)" "\$WORK/snapshot\.err"')


def test_smoke_script_pattern_matches_install_hint() -> None:
    matches = PATTERN_LINE.findall(SCRIPT.read_text(encoding="utf-8"))
    assert len(matches) == 1, "expected exactly one grep of snapshot.err in the smoke script"
    # The script's pattern is in double quotes, where a backslash before [ stays a backslash.
    assert re.search(matches[0], INSTALL_HINT) is not None
