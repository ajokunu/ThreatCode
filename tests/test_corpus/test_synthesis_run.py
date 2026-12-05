"""Tests for how ``corpus_synthesize.py run`` brings units to their state.

A stand-in for the container runtime plays what the two container runs of a unit do:
their exit, their console output and the files they leave in the work volume, which
the real reading path then copies out and checks. No container is started and no
program is run.
"""

from __future__ import annotations

import contextlib
import io
import json
import random
import tarfile
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

from tests.test_corpus.conftest import manifest_data, unit_entry
from tests.test_corpus.loading import CONTAINER_DIR, load_corpus_script

common = load_corpus_script("corpus_common")
synthesize = load_corpus_script("corpus_synthesize")
driver = load_corpus_script("unit_driver", CONTAINER_DIR)

IMAGE_ID = "sha256:" + "ab" * 32
DEPS, SYNTH = "deps", "synth"


@pytest.fixture(autouse=True)
def no_process(monkeypatch: pytest.MonkeyPatch) -> None:
    def refuse(command: Any, *args: Any, **kwargs: Any) -> None:
        raise AssertionError(f"a test started a program: {command}")

    monkeypatch.setattr(synthesize.subprocess, "run", refuse)
    monkeypatch.setattr(synthesize.subprocess, "Popen", refuse)


def outcome_file(outcome: Any) -> bytes:
    return json.dumps(outcome).encode()


class FakeDocker(synthesize.Docker):  # type: ignore[misc, name-defined]
    """Plays a script: for each unit path and phase, how the run ends and what it leaves."""

    def __init__(self, root: Path, script: dict[tuple[str, str], Any]) -> None:
        super().__init__(root / "config")
        self.script = script
        self.runs: list[tuple[str, str]] = []
        self.volumes: list[str] = []
        self.files: dict[str, bytes] = {}
        self.image = IMAGE_ID
        self.copy_error: Exception | None = None

    def require(self) -> str:
        return "29.0"

    def image_id(self, tag: str) -> str | None:
        return self.image

    def remove_stale(self) -> None:
        pass

    @contextlib.contextmanager
    def work_volume(self, volume: str, image: str, limits: Any) -> Iterator[str]:
        self.volumes.append(volume)
        self.files = {}
        try:
            yield "holder"
        finally:
            self.volumes.remove(volume)

    def run(self, command: Any, timeout: int, console_bytes: int) -> Any:
        phase = DEPS if synthesize.ENTRY in command else SYNTH
        unit = command[-1]
        self.runs.append((unit, phase))
        played = self.script.get((unit, phase), {})
        self.files.update(played.get("files", {}))
        return played.get("finished", synthesize.Finished(0, ""))

    def copy_out(self, holder: str, destination: Path, limits: Any) -> str | None:
        if self.copy_error is not None:
            raise self.copy_error
        buffer = io.BytesIO()
        with tarfile.open(fileobj=buffer, mode="w") as archive:
            archive.addfile(_directory("out"))
            for name, content in sorted(self.files.items()):
                info = tarfile.TarInfo(f"out/{name}")
                info.size = len(content)
                archive.addfile(info, io.BytesIO(content))
        buffer.seek(0)
        return synthesize.extract_output(buffer, destination, limits)


def _directory(name: str) -> tarfile.TarInfo:
    info = tarfile.TarInfo(name)
    info.type = tarfile.DIRTYPE
    return info


class Corpus:
    """A manifest with two CDK apps and a template, its cache, and a passed self-test."""

    def __init__(self, root: Path) -> None:
        self.path = root / "manifest.json"
        units = [
            unit_entry("cdk-app", "first"),
            unit_entry("cdk-app", "second"),
            unit_entry("cloudformation-template", "template.yaml"),
        ]
        self.path.write_text(
            common.render_manifest(manifest_data(units)), encoding="utf-8", newline="\n"
        )
        self.manifest = common.load_manifest(self.path)
        self.cache = common.Cache(root / "cache")
        repo = self.manifest.repositories[0]
        (self.cache.worktree(repo)).mkdir(parents=True)
        (self.cache.worktree(repo) / "template.yaml").write_text(
            "Resources: {}\n", "utf-8", newline="\n"
        )
        synthesize.record_selftest(self.cache, synthesize.image_tag(), IMAGE_ID, True)
        self.units = list(self.manifest.units())

    def run(self, docker: FakeDocker, units: Any = None) -> dict[str, int]:
        counts: dict[str, int] = synthesize.run_units(
            self.manifest,
            self.cache,
            self.units if units is None else units,
            limits=synthesize.Limits(),
            force=True,
            retry_failed=False,
            verbose=False,
            docker=docker,
        )
        return counts

    def outcome(self, index: int) -> Any:
        return synthesize.cached_outcome(self.cache, self.units[index])


GOOD = {
    ("first", SYNTH): {
        "files": {
            "outcome.json": outcome_file(
                {"state": "synthesized", "inputs": ["cdk.out/A.template.json"], "notes": []}
            ),
            "cdk.out/A.template.json": b"{}",
        }
    },
    ("second", SYNTH): {
        "files": {
            "outcome.json": outcome_file(
                {"state": "synthesized", "inputs": ["cdk.out/B.template.json"]}
            ),
            "cdk.out/B.template.json": b"{}",
        }
    },
}


@pytest.fixture
def corpus(tmp_path: Path) -> Corpus:
    return Corpus(tmp_path)


class TestTheSelfTestGate:
    def test_a_run_needs_a_passed_self_test_for_the_image(
        self, corpus: Corpus, tmp_path: Path
    ) -> None:
        (corpus.cache.root / synthesize.SELFTEST_RECORD).unlink()
        docker = FakeDocker(tmp_path, GOOD)
        with pytest.raises(common.CorpusError, match="self-test has not passed"):
            corpus.run(docker)
        assert docker.runs == []

    def test_a_rebuilt_image_with_the_same_tag_needs_it_again(
        self, corpus: Corpus, tmp_path: Path
    ) -> None:
        docker = FakeDocker(tmp_path, GOOD)
        docker.image = "sha256:" + "cd" * 32
        with pytest.raises(common.CorpusError, match="self-test has not passed"):
            corpus.run(docker)
        docker.image = None
        with pytest.raises(common.CorpusError, match="not built"):
            corpus.run(docker)

    def test_a_failed_self_test_removes_the_pass(self, corpus: Corpus, tmp_path: Path) -> None:
        tag = synthesize.image_tag()
        synthesize.record_selftest(corpus.cache, tag, IMAGE_ID, False)
        assert tag not in synthesize.selftest_record(corpus.cache)

    def test_templates_alone_need_no_container(self, corpus: Corpus, tmp_path: Path) -> None:
        (corpus.cache.root / synthesize.SELFTEST_RECORD).unlink()
        docker = FakeDocker(tmp_path, {})
        assert corpus.run(docker, corpus.units[2:]) == {"as_is": 1}

    def test_with_the_pass_every_unit_gets_its_state(self, corpus: Corpus, tmp_path: Path) -> None:
        docker = FakeDocker(tmp_path, GOOD)
        assert corpus.run(docker) == {"synthesized": 2, "as_is": 1}
        assert corpus.outcome(0)["inputs"] == ["synth/cdk.out/A.template.json"]
        assert corpus.outcome(0)["tools"]["image"] == synthesize.image_tag()
        assert docker.runs == [
            ("first", DEPS),
            ("first", SYNTH),
            ("second", DEPS),
            ("second", SYNTH),
        ]
        assert docker.volumes == []


class TestTheDependencyPhase:
    def test_an_outcome_of_the_dependency_phase_ends_the_unit(
        self, corpus: Corpus, tmp_path: Path
    ) -> None:
        skipped = {"state": "skipped", "reason": "java apps are not supported"}
        script = {**GOOD, ("first", DEPS): {"files": {"outcome.json": outcome_file(skipped)}}}
        docker = FakeDocker(tmp_path, script)
        corpus.run(docker, corpus.units[:1])
        assert docker.runs == [("first", DEPS)]
        assert corpus.outcome(0)["state"] == "skipped"

    def test_the_dependency_phase_cannot_claim_a_synthesis(
        self, corpus: Corpus, tmp_path: Path
    ) -> None:
        claimed = {"state": "synthesized", "inputs": ["plan.json"]}
        script = {
            ("first", DEPS): {"files": {"outcome.json": outcome_file(claimed), "plan.json": b"{}"}}
        }
        docker = FakeDocker(tmp_path, script)
        corpus.run(docker, corpus.units[:1])
        assert docker.runs == [("first", DEPS)]
        outcome = corpus.outcome(0)
        assert outcome["state"] == "failed" and outcome["inputs"] == []
        assert "not one the dependency phase ends in" in outcome["error"]


class TestHostileOutput:
    @pytest.mark.parametrize(
        ("content", "said"),
        [
            (outcome_file({"state": "failed", "notes": 5}), "notes are not a list"),
            (outcome_file({"state": "synthesized", "inputs": 7}), "inputs are not a list"),
            (b"[" * 200_001, "larger than"),
            (b"[" * 150_000, "not JSON (RecursionError)"),
            (b"\xff\xfe", "not JSON"),
            (outcome_file(["state", "synthesized"]), "not a JSON object"),
        ],
    )
    def test_a_malformed_outcome_fails_its_unit_and_the_run_goes_on(
        self, corpus: Corpus, tmp_path: Path, content: bytes, said: str
    ) -> None:
        script = {**GOOD, ("first", SYNTH): {"files": {"outcome.json": content}}}
        docker = FakeDocker(tmp_path, script)
        assert corpus.run(docker) == {"failed": 1, "synthesized": 1, "as_is": 1}
        outcome = corpus.outcome(0)
        assert outcome["state"] == "failed" and said in outcome["error"]
        assert corpus.outcome(1)["state"] == "synthesized"
        # the recorded outcomes go into the manifest
        assert synthesize.record(corpus.manifest, corpus.cache) == (3, 0)

    def test_a_failure_while_reading_back_fails_only_that_unit(
        self, corpus: Corpus, tmp_path: Path
    ) -> None:
        docker = FakeDocker(tmp_path, GOOD)
        docker.copy_error = ValueError("odd")
        assert corpus.run(docker) == {"failed": 2, "as_is": 1}
        assert "could not be read (ValueError)" in corpus.outcome(0)["error"]

    def test_too_much_console_output_fails_the_unit(self, corpus: Corpus, tmp_path: Path) -> None:
        noisy = synthesize.Finished(None, "x", too_much_output=True)
        script = {**GOOD, ("first", DEPS): {"finished": noisy}}
        corpus.run(FakeDocker(tmp_path, script), corpus.units[:1])
        assert "bytes to its console in the dependency phase" in corpus.outcome(0)["error"]

    def test_running_out_of_time_or_memory_fails_the_unit(
        self, corpus: Corpus, tmp_path: Path
    ) -> None:
        script = {**GOOD, ("first", SYNTH): {"finished": synthesize.Finished(None, "", True)}}
        script[("second", SYNTH)] = {"finished": synthesize.Finished(137, "")}
        corpus.run(FakeDocker(tmp_path, script))
        assert corpus.outcome(0)["error"] == "timed out after 600 s in the synthesis phase"
        assert "exit code 137 in the synthesis phase: out of memory" in corpus.outcome(1)["error"]

    def test_a_full_work_volume_is_named(self, corpus: Corpus, tmp_path: Path) -> None:
        full = {"state": "failed", "error": "npm ERR! ENOSPC: no space left on device, write"}
        script = {**GOOD, ("first", DEPS): {"files": {"outcome.json": outcome_file(full)}}}
        corpus.run(FakeDocker(tmp_path, script), corpus.units[:1])
        assert corpus.outcome(0)["error"].startswith("the work volume of 3g is full: ")

    def test_a_runtime_that_cannot_start_a_container_stops_the_run_without_an_outcome(
        self, corpus: Corpus, tmp_path: Path
    ) -> None:
        script = {("first", DEPS): {"finished": synthesize.Finished(125, "daemon error")}}
        docker = FakeDocker(tmp_path, script)
        with pytest.raises(common.CorpusError, match="could not start"):
            corpus.run(docker)
        assert corpus.outcome(0) is None and docker.volumes == []

    def test_an_outcome_in_the_cache_that_the_manifest_would_refuse_is_not_kept(
        self, corpus: Corpus
    ) -> None:
        unit = corpus.units[0]
        path = corpus.cache.output(unit) / synthesize.OUTCOME_FILE
        path.parent.mkdir(parents=True)
        for bad in BAD_RECORDED:
            # as an earlier version of the script, or a hand, may have left it
            path.write_text(json.dumps(bad), encoding="utf-8")
            assert synthesize.cached_outcome(corpus.cache, unit) is None
            assert synthesize.record(corpus.manifest, corpus.cache) == (0, 3)

    def test_an_outcome_the_manifest_would_refuse_is_never_written(self, corpus: Corpus) -> None:
        unit = corpus.units[0]
        for bad in BAD_RECORDED:
            written = synthesize.write_outcome(corpus.cache, unit, bad)
            assert written["state"] == "failed" and "not valid" in written["error"]
            assert synthesize.cached_outcome(corpus.cache, unit) == written
        assert synthesize.record(corpus.manifest, corpus.cache) == (1, 2)


BAD_RECORDED = (
    {"state": "synthesized", "date": "2026-11-22", "inputs": []},
    {"state": "failed", "date": "2026-11-22", "inputs": [], "error": "x", "notes": 5},
    {"state": "as_is", "date": "2026-11-22", "inputs": ["x"]},
    {"state": "skipped", "date": "2026-11-22", "inputs": [], "reason": "a\udfffb"},
    {"state": "failed", "date": "2026-11-22", "inputs": [], "error": "e", "notes": ["\x1b[2J"]},
    {"state": "failed", "date": "2026-11-22", "inputs": [], "error": "e\u202e", "tools": {}},
)


def random_value(generator: random.Random, depth: int = 0) -> Any:
    """A random JSON value, biased towards the keys and values an outcome has."""
    choice = generator.randrange(9 if depth < 4 else 5)
    if choice == 0:
        return None
    if choice == 1:
        return generator.choice([True, False, 0, -1, 2**70, 1.5])
    if choice in (2, 3):
        return generator.choice(
            ["", "synthesized", "skipped", "failed", "as_is", "plan.json", "../x", "/etc/passwd",
             "x" * 6000, "cdk.out/A.template.json", chr(0x1F600)]
        )  # fmt: skip
    if choice == 4:
        return generator.choice(["state", "inputs", "notes", "reason", "error", "tools"])
    if choice in (5, 6):
        return [random_value(generator, depth + 1) for _ in range(generator.randrange(4))]
    keys = ["state", "inputs", "notes", "reason", "error", "tools", "extra"]
    return {
        generator.choice(keys): random_value(generator, depth + 1)
        for _ in range(generator.randrange(6))
    }


class TestFuzz:
    def test_whatever_an_outcome_holds_the_recorded_one_is_valid(self, tmp_path: Path) -> None:
        manifest = common.parse_manifest(manifest_data([unit_entry("cdk-app", "infra")]))
        (unit,) = manifest.units()
        output = tmp_path / "out"
        (output / "cdk.out").mkdir(parents=True)
        (output / "cdk.out" / "A.template.json").write_text("{}", encoding="utf-8")
        (output / "plan.json").write_text("{}", encoding="utf-8")
        generator = random.Random(20261122)
        states = set()
        for _ in range(4000):
            written = random_value(generator)
            if generator.random() < 0.5:
                written = {"state": generator.choice(["synthesized", "skipped", "failed"]), **(
                    written if isinstance(written, dict) else {})}  # fmt: skip
            if generator.random() < 0.1:
                written = {
                    "state": "synthesized",
                    "inputs": generator.sample(["plan.json", "cdk.out/A.template.json", "x"], 2),
                    "notes": [random_value(generator) for _ in range(generator.randrange(3))],
                }
            for phase in (synthesize.PHASE_DEPS, synthesize.PHASE_SYNTH):
                outcome = synthesize.final_outcome(written, output, "fallback", phase=phase)
                assert synthesize.recorded_outcome_errors(outcome, unit) == [], (written, outcome)
                states.add(outcome["state"])
        assert states == {"synthesized", "skipped", "failed"}

    def test_whatever_bytes_an_outcome_file_holds_reading_it_never_raises(
        self, tmp_path: Path
    ) -> None:
        generator = random.Random(7)
        samples = [b"", b"{", b"[" * 100_000, b"{}" * 50, b'{"a":' * 30_000, b"\x00\xff"]
        samples += [bytes(generator.randrange(256) for _ in range(64)) for _ in range(200)]
        for content in samples:
            (tmp_path / "outcome.json").write_bytes(content)
            written, problem = synthesize.read_container_outcome(tmp_path)
            assert problem is not None or written is not None


class TestStsStandIn:
    def test_the_caller_identity_is_the_documentation_account(self) -> None:
        body = b"Action=GetCallerIdentity&Version=2011-06-15"
        status, kind, answer = driver.sts_reply({"Content-Type": "x"}, body)
        assert status == 200 and kind == "text/xml"
        assert b"<Account>123456789012</Account>" in answer
        assert b"arn:aws:iam::123456789012:" in answer

    def test_the_json_protocol_is_answered_too(self) -> None:
        headers = {"X-Amz-Target": "AWSSecurityTokenServiceV20110615.GetCallerIdentity"}
        status, _kind, answer = driver.sts_reply(headers, b"{}")
        assert status == 200 and json.loads(answer)["Account"] == "123456789012"

    @pytest.mark.parametrize(
        ("headers", "body"),
        [
            ({}, b"Action=AssumeRole&RoleArn=x"),
            ({}, b""),
            ({"x-amz-target": "AWSSecurityTokenServiceV20110615.GetSessionToken"}, b"{}"),
        ],
    )
    def test_every_other_call_is_refused(self, headers: dict[str, str], body: bytes) -> None:
        status, _kind, answer = driver.sts_reply(headers, body)
        assert status == 400 and b"InvalidAction" in answer

    def test_only_the_aws_provider_is_pointed_at_it_on_the_loopback(self) -> None:
        text = driver.override_text(
            'provider "aws" {}\nprovider "aws" {\n  alias = "b"\n}\n', awscc=True
        )
        assert driver.STS_ENDPOINT == "http://127.0.0.1:47135"
        assert text.count('    sts = "http://127.0.0.1:47135"') == 2
        awscc = text[text.index('provider "awscc"') :]
        assert "endpoints" not in awscc and "sts" not in awscc

    def test_a_unit_says_when_the_stand_in_answered(self) -> None:
        stand_in = object.__new__(driver.StsStandIn)
        stand_in.actions = []
        assert stand_in.notes() == []
        stand_in.actions = ["GetCallerIdentity", "GetCallerIdentity", "AssumeRole"]
        first, second = stand_in.notes()
        assert "documentation account 123456789012 (2 requests)" in first
        assert second == "the STS stand-in refused: AssumeRole"
