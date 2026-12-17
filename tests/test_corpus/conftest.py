"""Fixtures for the tests of ``corpus/agentcore``: a small manifest and an empty cache.

No test here uses the network or a container.
"""

from __future__ import annotations

import copy
from pathlib import Path
from typing import Any

import pytest

from tests.test_corpus.loading import load_corpus_script

common = load_corpus_script("corpus_common")

COMMIT = "0123456789abcdef0123456789abcdef01234567"


def unit_entry(kind: str, path: str, outcome: dict[str, Any] | None = None) -> dict[str, Any]:
    entry: dict[str, Any] = {
        "id": common.unit_id(kind, path),
        "path": path,
        "kind": kind,
        "input": {"method": common.METHOD_OF_KIND[kind]},
        "checkout": ["."],
        "agentcore": ["AWS::BedrockAgentCore::Runtime"],
    }
    if outcome is not None:
        entry["outcome"] = outcome
    return entry


def manifest_data(units: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    """A manifest with one repository, valid against the schema."""
    if units is None:
        units = [unit_entry(common.KIND_CLOUDFORMATION, "template.yaml")]
    return copy.deepcopy(
        {
            "schema_version": 1,
            "checked": "2026-11-22",
            "search": {
                "method": "a test",
                "api": "https://api.github.com/search/repositories",
                "query": "agentcore org:{organization}",
                "organizations": ["awslabs", "aws-samples"],
                "candidates": 2,
                "content_test": {"description": "a test", "patterns": {"terraform": "x"}},
                "qualifying": 1,
                "selection": {"rule": "all", "seed": "1", "drawn": 0, "drawn_from": 0},
                "population_file": "population.json",
            },
            "repositories": [
                {
                    "id": "awslabs/example-samples",
                    "url": "https://github.com/awslabs/example-samples",
                    "commit": COMMIT,
                    "commit_date": "2026-11-20T00:00:00Z",
                    "license": {"spdx": "Apache-2.0", "file": "LICENSE"},
                    "checked": "2026-11-22",
                    "selected_by": "organization",
                    "submodules": [],
                    "units": units,
                }
            ],
            "excluded": [],
        }
    )


@pytest.fixture
def cache(tmp_path: Path) -> Any:
    return common.Cache(tmp_path / "cache")
