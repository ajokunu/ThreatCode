"""The wheel and the sdist carry every AgentCore data file the package reads at run time.

setuptools puts the files that ``[tool.setuptools.package-data]`` matches into the wheel,
and its sdist adds the same files (``build_py`` hands them to ``sdist``), unless a
``global-exclude`` of MANIFEST.in removes them. So the two rules below decide what both
archives hold; ``scripts/smoke_test_wheel.sh`` builds them and checks the result, which is
too slow for every test run.
"""

from __future__ import annotations

import fnmatch
import glob
import sys
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[2]
PACKAGE = REPO_ROOT / "src" / "threatcode"
DATA = PACKAGE / "agentcore" / "data"


def _pyproject() -> dict[str, Any]:
    if sys.version_info >= (3, 11):
        import tomllib
    else:
        import tomli as tomllib
    with (REPO_ROOT / "pyproject.toml").open("rb") as handle:
        loaded: dict[str, Any] = tomllib.load(handle)
    return loaded


def packaged(package: Path, patterns: list[str]) -> set[str]:
    """The files under ``package`` that the package-data patterns match, as setuptools globs."""
    found: set[str] = set()
    for pattern in patterns:
        for name in glob.glob(pattern, root_dir=package, recursive=True):
            if (package / name).is_file():
                found.add(Path(name).as_posix())
    return found


def excluded(path: str, manifest: str) -> bool:
    """Whether a ``global-exclude`` of ``manifest`` matches a part of ``path``."""
    patterns = [
        pattern
        for raw in manifest.splitlines()
        if raw.split("#", 1)[0].strip().startswith("global-exclude ")
        for pattern in raw.split("#", 1)[0].split()[1:]
    ]
    return any(fnmatch.fnmatch(part, pattern) for pattern in patterns for part in path.split("/"))


def test_every_agentcore_data_file_is_package_data_and_reaches_the_sdist() -> None:
    patterns = _pyproject()["tool"]["setuptools"]["package-data"]["threatcode"]
    shipped = packaged(PACKAGE, patterns)
    files = sorted(p.relative_to(PACKAGE).as_posix() for p in DATA.rglob("*") if p.is_file())
    files = [name for name in files if "__pycache__" not in name]
    assert len(files) >= 90, "the vendored data and the fact registry"
    assert "agentcore/data/facts.json" in files
    assert "agentcore/data/snapshots/manifest.json" in files
    assert [name for name in files if name not in shipped] == []
    manifest = (REPO_ROOT / "MANIFEST.in").read_text(encoding="utf-8")
    assert [name for name in files if excluded(name, manifest)] == []


def test_the_gate_notices_a_file_no_pattern_matches_and_an_excluded_one(tmp_path: Path) -> None:
    data = tmp_path / "agentcore" / "data" / "snapshots" / "aws"
    data.mkdir(parents=True)
    (data / "a.json").write_text("{}", encoding="utf-8")
    (data / "b.yaml").write_text("x: 1", encoding="utf-8")
    (tmp_path / "agentcore" / "data" / "facts.json").write_text("{}", encoding="utf-8")
    shipped = packaged(tmp_path, ["agentcore/data/*.json", "agentcore/data/snapshots/**/*.json"])
    assert shipped == {"agentcore/data/facts.json", "agentcore/data/snapshots/aws/a.json"}
    manifest = "global-exclude *.py[cod]  # compiled\nglobal-exclude *.json\n"
    assert excluded("agentcore/data/facts.json", manifest)
    assert not excluded("agentcore/data/facts.yaml", manifest)
