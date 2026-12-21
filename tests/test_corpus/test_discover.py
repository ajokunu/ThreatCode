"""Tests for ``corpus/agentcore/corpus_discover.py``. Nothing is searched or fetched."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

import pytest

from tests.test_corpus.loading import CORPUS_DIR, load_corpus_script

common = load_corpus_script("corpus_common")
discover = load_corpus_script("corpus_discover")

SEARCH = json.loads((CORPUS_DIR / "manifest.json").read_text(encoding="utf-8"))["search"]
PATTERNS = discover.compile_patterns(SEARCH)


@pytest.fixture(autouse=True)
def no_process_and_no_request(monkeypatch: pytest.MonkeyPatch) -> None:
    def refuse(*args: Any, **kwargs: Any) -> None:
        raise AssertionError(f"a test reached outside: {args}")

    monkeypatch.setattr(discover.subprocess, "run", refuse)
    monkeypatch.setattr(discover.urllib.request, "urlopen", refuse)


class TestSearch:
    def test_one_query_per_organization_from_the_manifest(self) -> None:
        url = discover.search_url(SEARCH["api"], SEARCH["query"], "awslabs", 3)
        assert url.startswith("https://api.github.com/search/repositories?q=agentcore")
        assert "org%3Aawslabs" in url and "page=3" in url and "per_page=100" in url
        assert "{organization}" not in url

    @pytest.mark.parametrize(
        "api",
        [
            "https://example.org/search/repositories",
            "http://api.github.com/search/repositories",
            "https://api.github.com.example.org/search",
            "https://token@api.github.com/search/repositories",
        ],
    )
    def test_the_search_goes_to_one_host_only(self, api: str) -> None:
        with pytest.raises(common.CorpusError, match="only ever sent"):
            discover.search_url(api, SEARCH["query"], "awslabs", 1)

    def test_the_script_names_no_other_host_and_sends_no_credential(self) -> None:
        text = (CORPUS_DIR / "corpus_discover.py").read_text(encoding="utf-8")
        assert set(re.findall(r"https?://([A-Za-z0-9.-]+)", text)) <= {"api.github.com"}
        assert discover.SEARCH_HOST == "api.github.com"
        assert common.ALLOWED_HOST == "github.com"
        assert not re.search(r"Authorization|GITHUB_TOKEN|GH_TOKEN|os\.environ", text)


class TestContentTest:
    def test_which_files_are_read(self) -> None:
        assert discover.wanted("infra/main.tf", False)
        assert discover.wanted("deploy/template.yaml", False)
        assert discover.wanted("stack.template.json", False)
        assert not discover.wanted("lib/stack.ts", False)
        assert discover.wanted("lib/stack.ts", True)
        assert not discover.wanted("node_modules/x/main.tf", True)
        assert not discover.wanted("cdk.out/Stack.template.json", True)
        assert not discover.wanted("package-lock.json", True)
        assert not discover.wanted("README.md", True)

    @pytest.mark.parametrize(
        ("path", "text", "kind"),
        [
            ("main.tf", 'resource "aws_bedrockagentcore_agent_runtime" "a" {}', "terraform"),
            ("main.tf", 'resource "awscc_bedrockagentcore_runtime" "a" {}', "terraform"),
            ("lib/stack.ts", "import * as ac from 'aws-cdk-lib/aws-bedrockagentcore';", "cdk"),
            (
                "lib/stack.ts",
                "import {\n  aws_bedrockagentcore as ac,\n} from 'aws-cdk-lib';",
                "cdk",
            ),
            ("stack.py", "from aws_cdk import (\n    aws_bedrockagentcore as ac,\n)", "cdk"),
            ("stack.py", "import aws_cdk.aws_bedrock_agentcore_alpha as ac", "cdk"),
            ("lib/a.ts", "import { Runtime } from '@aws-cdk/aws-bedrock-agentcore-alpha';", "cdk"),
            (
                "lib/a.ts",
                "new CfnResource(this, 'R', { type: 'AWS::BedrockAgentCore::Runtime' })",
                "cdk",
            ),
            ("Stack.cs", "using Amazon.CDK.AWS.BedrockAgentCore;", "cdk"),
            (
                "t.yaml",
                "Resources:\n  R:\n    Type: AWS::BedrockAgentCore::Runtime\n",
                "cloudformation",
            ),
        ],
    )
    def test_what_counts_as_agentcore_infrastructure(self, path: str, text: str, kind: str) -> None:
        hit = discover.match_file(path, text.encode(), PATTERNS)
        assert hit is not None and hit["kind"] == kind and hit["names"]
        assert discover.qualifies([hit])

    @pytest.mark.parametrize(
        ("path", "text"),
        [
            ("main.tf", 'resource "aws_bedrockagent_agent" "a" {}'),
            ("app.py", "from bedrock_agentcore.runtime import BedrockAgentCoreApp"),
            ("app.py", "client = boto3.client('bedrock-agentcore')"),
            ("A.java", "import software.amazon.awssdk.services.bedrockagentcore.Client;"),
            ("A.cs", "using Amazon.BedrockAgentCore;"),
            ("t.yaml", "Resources:\n  R:\n    Type: AWS::Bedrock::Agent\n"),
        ],
    )
    def test_what_does_not_count(self, path: str, text: str) -> None:
        assert discover.match_file(path, text.encode(), PATTERNS) is None

    def test_a_file_that_names_a_type_without_resources_does_not_qualify(self) -> None:
        hit = discover.match_file(
            "api-2.json", b'{"shapes": {"T": "AWS::BedrockAgentCore::Runtime"}}', PATTERNS
        )
        assert hit is not None and hit["has_resources"] is False
        assert not discover.qualifies([hit])

    def test_a_repository_outside_the_searched_organizations_is_not_read(
        self, tmp_path: Path
    ) -> None:
        prober = discover.Prober(SEARCH["organizations"], tmp_path)
        for name in ("someone/project", "awslabs/../x", "https://github.com/awslabs/x", "awslabs"):
            with pytest.raises(common.CorpusError, match="not a repository of a searched"):
                prober.probe(name, PATTERNS)

    def test_the_last_row_of_a_repository_wins_and_an_error_never_replaces_a_result(
        self, tmp_path: Path
    ) -> None:
        path = tmp_path / "probe.jsonl"
        rows = [
            {"repo": "awslabs/a", "error": "timeout"},
            {"repo": "awslabs/a", "head": "1", "hits": []},
            {"repo": "awslabs/a", "error": "again"},
            {"repo": "awslabs/b", "error": "timeout"},
        ]
        path.write_text("".join(json.dumps(row) + "\n" for row in rows), encoding="utf-8")
        found = {row["repo"]: row for row in discover.read_probe(path)}
        assert found["awslabs/a"]["head"] == "1" and "error" in found["awslabs/b"]


class TestSelection:
    def test_every_repository_outside_aws_samples_and_a_seeded_draw_from_it(self) -> None:
        qualifying = ["awslabs/x", "aws/y", *(f"aws-samples/s{number}" for number in range(40))]
        selected, order = discover.select(qualifying, "20261122", 5)
        assert selected[:2] == ["aws/y", "awslabs/x"]
        assert selected[2:] == order[:5] and len(order) == 40
        more, _ = discover.select(qualifying, "20261122", 9)
        assert more[: len(selected)] == selected
        assert discover.select(qualifying, "another seed", 5)[0] != selected

    def test_the_committed_corpus_is_what_the_selection_gives(self) -> None:
        population = json.loads((CORPUS_DIR / "population.json").read_text(encoding="utf-8"))
        manifest = json.loads((CORPUS_DIR / "manifest.json").read_text(encoding="utf-8"))
        qualifying = [entry["id"] for entry in population["qualifying"]]
        selection = SEARCH["selection"]
        selected, _ = discover.select(qualifying, selection["seed"], selection["drawn"])
        in_manifest = {repo["id"] for repo in manifest["repositories"]}
        excluded = {entry["id"] for entry in manifest["excluded"]}
        assert set(selected) == in_manifest | excluded
        assert all(entry["reason"] for entry in manifest["excluded"])
