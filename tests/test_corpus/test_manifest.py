"""Tests for the corpus manifest, its schema and the checks in ``corpus_common.py``."""

from __future__ import annotations

import json
import re
from typing import Any

import pytest

from tests.test_corpus.conftest import COMMIT, manifest_data, unit_entry
from tests.test_corpus.loading import CORPUS_DIR, load_corpus_script

common = load_corpus_script("corpus_common")

MANIFEST = json.loads((CORPUS_DIR / "manifest.json").read_text(encoding="utf-8"))
SCHEMA = json.loads((CORPUS_DIR / "manifest.schema.json").read_text(encoding="utf-8"))
POPULATION = json.loads((CORPUS_DIR / "population.json").read_text(encoding="utf-8"))


class TestCommittedManifest:
    def test_it_validates_against_the_schema(self) -> None:
        assert common.schema_errors(MANIFEST, SCHEMA) == []

    def test_a_reference_validator_agrees(self) -> None:
        jsonschema = pytest.importorskip("jsonschema")
        validator = jsonschema.Draft202012Validator(SCHEMA)
        jsonschema.Draft202012Validator.check_schema(SCHEMA)
        assert [error.message for error in validator.iter_errors(MANIFEST)] == []

    def test_it_passes_the_checks_a_schema_cannot_make(self) -> None:
        assert common.manifest_errors(MANIFEST) == []
        assert len(common.load_manifest().repositories) == len(MANIFEST["repositories"])

    def test_every_repository_is_on_github_in_an_official_organization(self) -> None:
        organizations = set(MANIFEST["search"]["organizations"])
        for repo in MANIFEST["repositories"]:
            assert repo["url"] == f"https://github.com/{repo['id']}"
            assert repo["id"].split("/")[0] in organizations
            assert re.fullmatch(r"[0-9a-f]{40}", repo["commit"])
            assert repo["license"]["spdx"]
            assert repo["submodules"] == []

    def test_every_unit_ended_in_exactly_one_state(self) -> None:
        for repo in MANIFEST["repositories"]:
            for unit in repo["units"]:
                outcome = unit.get("outcome")
                assert outcome is not None, f"{repo['id']} {unit['path']} has no outcome"
                assert outcome["state"] in common.STATES
                if outcome["state"] == common.STATE_SKIPPED:
                    assert outcome["reason"]
                if outcome["state"] == common.STATE_FAILED:
                    assert outcome["error"]

    def test_a_template_is_used_as_it_is_and_the_rest_is_synthesized(self) -> None:
        for repo in MANIFEST["repositories"]:
            for unit in repo["units"]:
                state = unit["outcome"]["state"]
                if unit["input"]["method"] == common.METHOD_AS_IS:
                    assert state in (common.STATE_AS_IS, common.STATE_FAILED)
                    assert unit["outcome"]["inputs"] in ([unit["path"]], [])
                else:
                    assert state != common.STATE_AS_IS

    def test_the_search_numbers_match_the_population_file(self) -> None:
        search = MANIFEST["search"]
        qualifying = {entry["id"]: entry for entry in POPULATION["qualifying"]}
        assert len(qualifying) == search["qualifying"]
        assert len(qualifying) + len(POPULATION["not_qualifying"]) == search["candidates"]
        in_corpus = {repo["id"] for repo in MANIFEST["repositories"]}
        excluded = {entry["id"] for entry in MANIFEST["excluded"]}
        assert {name for name, entry in qualifying.items() if entry["status"] == "corpus"} == (
            in_corpus
        )
        assert {name for name, entry in qualifying.items() if entry["status"] == "excluded"} == (
            excluded
        )
        drawn = [
            entry
            for entry in qualifying.values()
            if entry["draw_rank"] is not None and entry["draw_rank"] <= search["selection"]["drawn"]
        ]
        assert len(drawn) == search["selection"]["drawn"]
        assert all(entry["status"] != "not-drawn" for entry in drawn)
        pool = [entry for entry in qualifying.values() if entry["draw_rank"] is not None]
        assert len(pool) == search["selection"]["drawn_from"]

    def test_the_draw_is_the_documented_hash_order(self) -> None:
        import hashlib

        seed = MANIFEST["search"]["selection"]["seed"]
        pool = [entry for entry in POPULATION["qualifying"] if entry["draw_rank"] is not None]
        ordered = sorted(
            pool, key=lambda entry: hashlib.sha256(f"{seed}:{entry['id']}".encode()).hexdigest()
        )
        assert [entry["draw_rank"] for entry in ordered] == list(range(1, len(pool) + 1))

    def test_no_file_content_of_a_repository_is_stored(self) -> None:
        # the schema allows identifiers, paths, dates and short texts only; an error text
        # is the one free-form field, and it is capped
        for repo in MANIFEST["repositories"]:
            for unit in repo["units"]:
                assert len(unit["outcome"].get("error", "")) <= 2000
                assert "\n" not in unit["outcome"].get("error", "")


class TestReadme:
    text = (CORPUS_DIR / "README.md").read_text(encoding="utf-8")

    def count(self, kind: str, state: str | None = None) -> int:
        return sum(
            1
            for repo in MANIFEST["repositories"]
            for unit in repo["units"]
            if unit["kind"] == kind and (state is None or unit["outcome"]["state"] == state)
        )

    def test_the_numbers_in_the_readme_are_those_of_the_manifest(self) -> None:
        search = MANIFEST["search"]
        selected = len(MANIFEST["repositories"]) + len(MANIFEST["excluded"])
        units = sum(len(repo["units"]) for repo in MANIFEST["repositories"])
        for row in (
            f"| Candidate repositories from the search | {search['candidates']} |",
            f"| Repositories that passed the content test | {search['qualifying']} |",
            f"| Repositories selected | {selected} |",
            f"| Repositories in the corpus | {len(MANIFEST['repositories'])} |",
            f"| Units of IaC | {units} |",
        ):
            assert row in self.text, row
        for name, kind in (
            ("CloudFormation template", "cloudformation-template"),
            ("SAM template", "sam-template"),
        ):
            row = (
                f"| {name} | {self.count(kind)} | {self.count(kind, 'as_is')} | - | - "
                f"| {self.count(kind, 'failed')} |"
            )
            assert row in self.text, row
        for name, kind in (
            ("CDK app", "cdk-app"),
            ("Terraform root module", "terraform-root-module"),
        ):
            row = (
                f"| {name} | {self.count(kind)} | - | {self.count(kind, 'synthesized')} "
                f"| {self.count(kind, 'skipped')} | {self.count(kind, 'failed')} |"
            )
            assert row in self.text, row

    def test_every_script_is_named_in_the_readme(self) -> None:
        for path in sorted(CORPUS_DIR.glob("*.py")):
            assert f"`{path.name}`" in self.text, path.name
        for name in ("manifest.json", "manifest.schema.json", "population.json", "LABELLING.md"):
            assert f"`{name}`" in self.text


class TestSchemaCheck:
    def test_a_valid_manifest_has_no_error(self) -> None:
        assert common.manifest_errors(manifest_data()) == []

    @pytest.mark.parametrize(
        ("change", "message"),
        [
            (lambda data: data.pop("search"), "'search' is missing"),
            (lambda data: data.update(schema_version=2), "expected 1"),
            (lambda data: data.update(extra=1), "'extra' is not a property"),
            (lambda data: data["repositories"][0].update(commit="abc"), "does not match"),
            (lambda data: data["repositories"][0].update(units=[]), "fewer than 1 items"),
            (lambda data: data["repositories"][0]["units"][0].update(kind="helm"), "is not one of"),
            (lambda data: data.update(repositories="none"), "expected array"),
        ],
    )
    def test_a_broken_manifest_is_reported(self, change: Any, message: str) -> None:
        data = manifest_data()
        change(data)
        assert any(message in error for error in common.manifest_errors(data))

    def test_a_keyword_the_check_does_not_know_is_an_error_not_a_pass(self) -> None:
        with pytest.raises(common.CorpusError, match="does not know"):
            common.schema_errors({}, {"type": "object", "minProperties": 1})

    def test_a_boolean_is_not_an_integer(self) -> None:
        assert common.schema_errors(True, {"type": "integer"}) != []
        assert common.schema_errors(3, {"type": "integer"}) == []


class TestManifestChecks:
    @pytest.mark.parametrize(
        "path", ["../x.yaml", "/etc/passwd", "a//b.yaml", "a/./b.yaml", "a\\b.yaml", ""]
    )
    def test_a_path_that_leaves_the_repository_is_refused(self, path: str) -> None:
        assert not common.is_safe_relative_path(path)
        if path:
            data = manifest_data([unit_entry(common.KIND_CLOUDFORMATION, path)])
            assert any("not a path inside" in error for error in common.manifest_errors(data))

    def test_the_url_must_be_the_one_the_id_stands_for(self) -> None:
        data = manifest_data()
        data["repositories"][0]["url"] = "https://github.com/awslabs/other"
        assert any("the url is not" in error for error in common.manifest_errors(data))

    def test_an_organization_outside_the_search_is_refused(self) -> None:
        data = manifest_data()
        data["repositories"][0].update(
            id="someone/example-samples", url="https://github.com/someone/example-samples"
        )
        assert any("organization" in error for error in common.manifest_errors(data))

    def test_a_kind_has_one_way_to_become_scanner_input(self) -> None:
        unit = unit_entry(common.KIND_CDK, "infra")
        unit["input"]["method"] = common.METHOD_AS_IS
        errors = common.manifest_errors(manifest_data([unit]))
        assert any("becomes scanner input by cdk-synth" in error for error in errors)

    @pytest.mark.parametrize(
        ("kind", "outcome", "message"),
        [
            ("cdk-app", {"state": "skipped", "inputs": []}, "needs its reason"),
            ("cdk-app", {"state": "failed", "inputs": []}, "needs its error text"),
            ("cdk-app", {"state": "synthesized", "inputs": []}, "needs at least one"),
            ("cdk-app", {"state": "as_is", "inputs": ["a.json"]}, "does not go with"),
            (
                "cloudformation-template",
                {"state": "synthesized", "inputs": ["a.json"]},
                "does not go with",
            ),
            ("cdk-app", {"state": "failed", "inputs": ["a.json"], "error": "x"}, "no scanner"),
            ("cdk-app", {"state": "synthesized", "inputs": ["../a.json"]}, "not a relative"),
        ],
    )
    def test_an_outcome_must_be_consistent(
        self, kind: str, outcome: dict[str, Any], message: str
    ) -> None:
        outcome = {"date": "2026-11-22", **outcome}
        path = "template.yaml" if kind.endswith("template") else "infra"
        errors = common.manifest_errors(manifest_data([unit_entry(kind, path, outcome)]))
        assert any(message in error for error in errors), errors

    def test_unit_ids_are_stable_safe_and_distinct(self) -> None:
        first = common.unit_id("cdk-app", "a/b c")
        assert first == common.unit_id("cdk-app", "a/b c")
        assert re.fullmatch(r"[A-Za-z0-9._-]+", first)
        assert first != common.unit_id("cdk-app", "a/b_c")
        assert first != common.unit_id("terraform-root-module", "a/b c")
        assert len(common.unit_id("cdk-app", "x/" * 200)) <= 140

    def test_the_cache_is_never_inside_the_checkout(self) -> None:
        with pytest.raises(common.CorpusError, match="outside the checkout"):
            common.cache_from(str(common.REPO_ROOT / "corpus" / "cache"))

    def test_parse_gives_repositories_and_units(self) -> None:
        manifest = common.parse_manifest(manifest_data())
        (repo,) = manifest.repositories
        assert (repo.owner, repo.name, repo.commit) == ("awslabs", "example-samples", COMMIT)
        assert [unit.method for unit in manifest.units()] == [common.METHOD_AS_IS]
        assert repo.checkout == (".",)
