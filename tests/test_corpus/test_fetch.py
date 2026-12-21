"""Tests for ``corpus/agentcore/corpus_fetch.py``. git is never started here."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any

import pytest

from tests.test_corpus.conftest import COMMIT, manifest_data, unit_entry
from tests.test_corpus.loading import load_corpus_script

common = load_corpus_script("corpus_common")
fetch = load_corpus_script("corpus_fetch")

ON_MANIFEST = "https://github.com/awslabs/example-samples"


@pytest.fixture
def manifest() -> Any:
    return common.parse_manifest(manifest_data())


@pytest.fixture(autouse=True)
def no_process(monkeypatch: pytest.MonkeyPatch) -> list[list[str]]:
    """Any attempt to start a program fails the test, and is recorded."""
    started: list[list[str]] = []

    def refuse(command: list[str], *args: Any, **kwargs: Any) -> None:
        started.append(list(command))
        raise AssertionError(f"a test started a program: {command}")

    monkeypatch.setattr(fetch.subprocess, "run", refuse)
    return started


class TestRefusal:
    def test_a_url_that_is_not_on_the_manifest_is_refused(
        self, manifest: Any, cache: Any, no_process: list[list[str]]
    ) -> None:
        fetcher = fetch.Fetcher(manifest, cache)
        with pytest.raises(common.RefusedError, match="not a repository of the manifest"):
            fetcher.fetch("https://github.com/awslabs/another-repository")
        assert no_process == []
        assert not cache.root.exists()

    @pytest.mark.parametrize(
        "url",
        [
            "https://gitlab.com/awslabs/example-samples",
            "https://github.com.evil.example/awslabs/example-samples",
            "https://evil.example/github.com/awslabs/example-samples",
            "https://raw.githubusercontent.com/awslabs/example-samples",
            "https://GITHUB.com/awslabs/example-samples",
            "https://github.com@evil.example/awslabs/example-samples",
            "https://evil.example\\@github.com/awslabs/example-samples",
        ],
    )
    def test_a_host_other_than_github_is_refused(
        self, url: str, manifest: Any, cache: Any, no_process: list[list[str]]
    ) -> None:
        with pytest.raises(common.RefusedError):
            fetch.Fetcher(manifest, cache).fetch(url)
        assert no_process == []

    @pytest.mark.parametrize(
        "url",
        [
            "http://github.com/awslabs/example-samples",
            "ssh://git@github.com/awslabs/example-samples",
            "git@github.com:awslabs/example-samples.git",
            "git://github.com/awslabs/example-samples",
            "file:///tmp/example-samples",
            "https://token@github.com/awslabs/example-samples",
            "https://user:password@github.com/awslabs/example-samples",
            "https://github.com:8443/awslabs/example-samples",
            "https://github.com/awslabs/example-samples.git",
            "https://github.com/awslabs/example-samples/",
            "https://github.com/awslabs/example-samples/tree/main",
            "https://github.com/awslabs/example-samples?ref=main",
            "https://github.com/awslabs/example-samples#readme",
            "https://github.com/awslabs/../awslabs/example-samples",
            "ext::sh -c 'echo x'",
            "",
        ],
    )
    def test_any_other_shape_of_url_is_refused(
        self, url: str, manifest: Any, cache: Any, no_process: list[list[str]]
    ) -> None:
        with pytest.raises(common.RefusedError):
            fetch.Fetcher(manifest, cache).fetch(url)
        assert no_process == []

    def test_a_manifest_cannot_name_another_host_itself(self) -> None:
        data = manifest_data()
        data["repositories"][0]["url"] = "https://gitlab.com/awslabs/example-samples"
        with pytest.raises(common.CorpusError, match="not a valid manifest"):
            common.parse_manifest(data)

    def test_the_command_line_checks_every_url_before_it_fetches_one(
        self,
        tmp_path: Path,
        no_process: list[list[str]],
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        manifest_path = tmp_path / "manifest.json"
        manifest_path.write_text(common.render_manifest(manifest_data()), encoding="utf-8")
        arguments = ["--manifest", str(manifest_path), "--cache", str(tmp_path / "cache")]
        code = fetch.main([*arguments, "--url", ON_MANIFEST, "--url", "https://example.org/a/b"])
        assert code == 2
        assert "example.org" in capsys.readouterr().err
        assert no_process == []
        assert not (tmp_path / "cache").exists()

    def test_a_pinned_submodule_on_another_host_is_refused(
        self, cache: Any, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        data = manifest_data()
        data["repositories"][0]["submodules"] = [
            {"path": "vendor/x", "url": "https://example.org/a/b", "commit": COMMIT}
        ]
        fetcher = fetch.Fetcher(common.parse_manifest(data), cache)
        monkeypatch.setattr(fetcher, "_clone", lambda *args: None)
        with pytest.raises(common.RefusedError, match="submodule"):
            fetcher.fetch(ON_MANIFEST)


class TestGitIsCalledSafely:
    def test_the_environment_holds_no_credential_and_asks_for_none(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        for name in ("GITHUB_TOKEN", "GH_TOKEN", "GIT_ASKPASS", "SSH_AUTH_SOCK", "AWS_PROFILE"):
            monkeypatch.setenv(name, "something")
        monkeypatch.setenv("HTTPS_PROXY", "http://proxy.example:3128")
        environment = fetch.git_environment(tmp_path)
        assert environment["GIT_TERMINAL_PROMPT"] == "0"
        assert environment["HOME"] == str(tmp_path) == environment["XDG_CONFIG_HOME"]
        assert environment["GIT_CONFIG_GLOBAL"] == os.devnull == environment["GIT_CONFIG_SYSTEM"]
        assert environment["HTTPS_PROXY"] == "http://proxy.example:3128"
        for name in environment:
            assert not any(word in name for word in ("TOKEN", "ASKPASS", "SSH", "AWS", "PASSWORD"))

    def test_every_command_carries_the_fixed_configuration(self) -> None:
        command = fetch.git_command("fetch", "origin", git_dir=Path("/x/y.git"))
        settings = {command[i + 1] for i, word in enumerate(command) if word == "-c"}
        assert {
            f"core.hooksPath={os.devnull}",
            "credential.helper=",
            "protocol.allow=never",
            "protocol.https.allow=always",
            "http.followRedirects=false",
            "core.symlinks=false",
            "fetch.recurseSubmodules=false",
            "submodule.recurse=false",
        } <= settings
        assert command[0] == "git"
        assert command[-2:] == ["fetch", "origin"]
        assert command.index("--git-dir") < command.index("fetch")

    def test_sparse_patterns_name_exact_paths(self) -> None:
        assert fetch.sparse_patterns([".", "a"]) is None
        patterns = fetch.sparse_patterns(["infra/cdk", "a [draft]/x*.yaml"])
        assert patterns is not None
        assert "/infra/cdk" in patterns
        assert "/a \\[draft\\]/x\\*.yaml" in patterns
        assert set(fetch.LICENCE_PATTERNS) <= set(patterns)


class FakeGit:
    """Stands in for ``Fetcher._git``: records commands and plays a remote."""

    def __init__(self, files: list[str], head: str = COMMIT) -> None:
        self.files = files
        self.head = head
        self.commands: list[tuple[str, ...]] = []

    def __call__(self, *arguments: str, git_dir: Path, work_tree: Path | None = None) -> str:
        self.commands.append(arguments)
        if arguments[0] == "init":
            git_dir.mkdir(parents=True, exist_ok=True)
        if arguments[0] == "checkout" and work_tree is not None:
            for name in self.files:
                target = work_tree / name
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_text("x", encoding="utf-8")
        return self.head if arguments[0] == "rev-parse" else ""


class TestFetch:
    def fetcher(self, cache: Any, monkeypatch: pytest.MonkeyPatch, git: FakeGit) -> Any:
        units = [
            unit_entry(common.KIND_CLOUDFORMATION, "template.yaml"),
            unit_entry(common.KIND_CDK, "infra"),
        ]
        fetcher = fetch.Fetcher(common.parse_manifest(manifest_data(units)), cache)
        monkeypatch.setattr(fetcher, "_git", git)
        return fetcher

    def test_it_fetches_the_pinned_commit_shallow_and_records_sizes(
        self, cache: Any, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        git = FakeGit(["template.yaml", "infra/cdk.json"])
        fetcher = self.fetcher(cache, monkeypatch, git)
        record = fetcher.fetch(ON_MANIFEST)
        (fetched,) = [command for command in git.commands if command[0] == "fetch"]
        assert {"--depth=1", "--filter=blob:none", "--no-tags", "--no-recurse-submodules"} <= set(
            fetched
        )
        assert fetched[-2:] == ("origin", COMMIT)
        assert ("checkout", "--quiet", "--detach", COMMIT) in git.commands
        assert record["commit"] == COMMIT and record["verified"] and record["fetched_now"]
        assert record["files"] == 2 and record["worktree_bytes"] == 2
        assert not any(command[0] in ("submodule", "clone", "pull") for command in git.commands)

    def test_a_second_fetch_finds_the_clone_current(
        self, cache: Any, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        git = FakeGit(["template.yaml", "infra/cdk.json"])
        fetcher = self.fetcher(cache, monkeypatch, git)
        fetcher.fetch(ON_MANIFEST)
        before = len(git.commands)
        assert fetcher.fetch(ON_MANIFEST)["fetched_now"] is False
        assert [command[0] for command in git.commands[before:]] == ["rev-parse"]

    def test_another_commit_than_the_pinned_one_is_an_error_and_leaves_nothing(
        self, cache: Any, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        git = FakeGit(["template.yaml", "infra/cdk.json"], head="f" * 40)
        fetcher = self.fetcher(cache, monkeypatch, git)
        with pytest.raises(common.CorpusError, match="was given"):
            fetcher.fetch(ON_MANIFEST)
        repo = fetcher.manifest.repositories[0]
        assert not cache.worktree(repo).exists()
        assert not cache.git_dir(repo).exists()

    def test_a_pin_without_a_unit_path_is_an_error(
        self, cache: Any, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        fetcher = self.fetcher(cache, monkeypatch, FakeGit(["template.yaml"]))
        with pytest.raises(common.CorpusError, match="holds no directory 'infra'"):
            fetcher.fetch(ON_MANIFEST)
