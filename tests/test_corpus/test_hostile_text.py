"""Hostile text, end to end: from what a container or a scan of a downloaded repository
gives back, through ``run``, ``record``, a second ``run``, ``status``, the scan of
``corpus_run.py`` and every file of ``corpus_label.py``.

Every text field and every file name gets lone surrogates, controls, bidirectional
overrides, NUL, very long lines and invalid UTF-8. Whatever they hold, no unit stops
the run, nothing cached can stop a later run, and everything written or printed is
UTF-8 text with no character that could steer a terminal.

No container is started and no program is run: the container runtime and the scanner
are stand-ins.
"""

from __future__ import annotations

import json
import random
import subprocess
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

from tests.test_corpus.loading import load_corpus_script
from tests.test_corpus.test_synthesis_run import DEPS, GOOD, SYNTH, Corpus, FakeDocker

common = load_corpus_script("corpus_common")
synthesize = load_corpus_script("corpus_synthesize")
corpus_run = load_corpus_script("corpus_run")
label = load_corpus_script("corpus_label")

HOSTILE = (
    "a\udfffb",
    "\ud800",
    "nul\x00here",
    "\x1b[2J\x1b]0;title\x07",
    "bell\x07 and DEL \x7f and C1 \x85\x9b",
    "file\u202etxt.exe",
    "\u2066isolate\u2069 \u200e\u200f \u061c",
    "line\u2028separator\u2029",
    "\ufeffbom",
    "progress 10%\rprogress 99%, printed over",
    "line one\n  at stack: throw new Error('quoted source') | line two\r\n",
    "y" * 4999,
    "z\n" * 2400,
)


@pytest.fixture(autouse=True)
def no_process(monkeypatch: pytest.MonkeyPatch) -> None:
    def refuse(command: Any, *args: Any, **kwargs: Any) -> None:
        raise AssertionError(f"a test started a program: {command}")

    for module in (synthesize, corpus_run):
        monkeypatch.setattr(module.subprocess, "run", refuse)
        monkeypatch.setattr(module.subprocess, "Popen", refuse)


def printable(text: str) -> bool:
    """UTF-8 text with no character that ``is_safe_text`` refuses."""
    text.encode("utf-8")
    return common.is_safe_text(text)


def written_files(root: Path) -> Iterator[Path]:
    """Every file the scripts wrote under ``root``; not what was copied out of a
    container, which is the container's own data."""
    for path in sorted(root.rglob("*")):
        if path.is_file() and synthesize.CONTAINER_OUTPUT not in path.relative_to(root).parts:
            yield path


def assert_clean_files(root: Path) -> None:
    for path in written_files(root):
        text = path.read_bytes().decode("utf-8")  # strict: invalid UTF-8 raises
        assert printable(text), path


def assert_one_short_line(outcome: dict[str, Any]) -> None:
    """What a manifest outcome holds that came from a container: short single lines."""
    for name, limit in (("reason", 2000), ("error", 2000)):
        if name in outcome:
            assert "\n" not in outcome[name] and len(outcome[name]) <= limit
    for note in outcome.get("notes", []):
        assert "\n" not in note and 0 < len(note) <= 300
    assert len(outcome.get("notes", [])) <= 10
    for key, value in outcome.get("tools", {}).items():
        assert "\n" not in key + value and len(key) <= 40 and len(value) <= 200


def hostile_script(text: str, name: str) -> dict[tuple[str, str], Any]:
    """The first unit is skipped with hostile text everywhere; the second is
    synthesized, with one hostile input file beside a good one; the template is as it
    is."""
    skipped = {
        "state": "skipped",
        "reason": text,
        "notes": [text, text[:300], "fine"],
        "tools": {text[:40]: text[:200], "cdk": text[:200]},
    }
    synthesized = {
        "state": "synthesized",
        "inputs": [name, "cdk.out/B.template.json"],
        "notes": [text],
        "tools": {"terraform": text[:200]},
    }
    return {
        ("first", DEPS): {"finished": synthesize.Finished(0, text)},
        ("first", SYNTH): {"files": {"outcome.json": json.dumps(skipped).encode()}},
        ("second", SYNTH): {
            "files": {
                "outcome.json": json.dumps(synthesized).encode(),
                name: b"{}",
                "cdk.out/B.template.json": b"{}",
            }
        },
    }


def tar_name(text: str) -> str:
    """A file name made of ``text`` that a tar stream can carry: a lone surrogate of a
    name read from a stream is always one that stands for a byte of invalid UTF-8."""
    part = text[:60].replace("/", "_").replace("\n", "_")
    part = "".join(
        "\udcff" if 0xD800 <= ord(char) <= 0xDFFF and not 0xDC80 <= ord(char) <= 0xDCFF else char
        for char in part
    )
    return f"cdk.out/{part}.json"


class FakeScanner:
    """Plays ``threatcode``: a report whose every text is ``text``, and a console of
    invalid UTF-8 and controls."""

    def __init__(self, text: str, broken: bool = False) -> None:
        self.text = text
        self.broken = broken

    def __call__(self, command: list[str], *args: Any, **kwargs: Any) -> Any:
        if command[-1] == "--version":
            return subprocess.CompletedProcess(command, 0, b"threatcode \xff\x1b[2J 1.0", b"")
        output = Path(command[command.index("--output") + 1])
        text = self.text
        threats = [
            {
                "id": f"{text}-{number}",
                "rule_id": text,
                "title": text,
                "severity": text,
                "source": source,
                "resource_type": resource_type,
                "resource_address": text,
                "path": {"certainty": text},
                text[:20]: text,
            }
            for number, (source, resource_type) in enumerate(
                [
                    ("path", text),
                    ("rule", "AWS::BedrockAgentCore::Runtime" + text),
                    ("rule", "AWS::IAM::Role"),
                ]
            )
        ]
        report = {
            "threats": threats,
            "scanned_resources": 3,
            "not_evaluable": [{"kind": text, "reason": text}],
            "agent_blast_radius": {text: text},
        }
        if self.broken:
            output.write_bytes(b"{\xff\xfe" + text.encode("utf-8", "surrogatepass"))
        else:
            output.write_text(json.dumps(report), encoding="utf-8")
        return subprocess.CompletedProcess(command, 1, b"", b"\xff\xfe\x1b[31m" + b"e" * 3000)


def run_everything(
    root: Path,
    text: str,
    name: str,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
    *,
    broken_report: bool = False,
) -> dict[str, Any]:
    """The whole pipeline on hostile output; returns the recorded manifest."""
    corpus = Corpus(root)
    docker = FakeDocker(root, hostile_script(text, name))
    counts = corpus.run(docker)
    assert sum(counts.values()) == 3
    assert synthesize.record(corpus.manifest, corpus.cache) == (3, 0)
    # the kept path: what the first run cached is read again and printed again
    synthesize.run_units(
        corpus.manifest,
        corpus.cache,
        corpus.units,
        limits=synthesize.Limits(),
        force=False,
        retry_failed=False,
        verbose=False,
        docker=docker,
    )
    synthesize.status(corpus.manifest, corpus.cache)
    manifest_text = corpus.path.read_bytes().decode("utf-8")
    assert printable(manifest_text)
    manifest = common.load_manifest(corpus.path)
    for unit in manifest.units():
        assert unit.outcome is not None
        assert_one_short_line(dict(unit.outcome))

    monkeypatch.setattr(corpus_run.subprocess, "run", FakeScanner(text, broken_report))
    summary = corpus_run.run(manifest, corpus.cache, ["threatcode"], list(manifest.units()))
    assert summary["totals"]["units"] == 3
    print(corpus_run.render_summary(summary))

    labels = root / "labels.jsonl"
    population = label.findings(label.load_results(manifest, corpus.cache))
    meta, drawn = label.draw(population, seed=label.DEFAULT_SEED, size=label.DEFAULT_SIZE)
    labels.write_text(label.render_labels(meta, drawn), encoding="utf-8", newline="\n")
    meta, drawn = label.read_labels(labels)
    for record in drawn:
        record.update(label="true", reason=text, labeller="me", labelled="2026-11-22")
    # as a labeller's tool may write it: JSON escapes, which read_labels decodes
    labels.write_text(
        "".join(json.dumps(r) + "\n" for r in [meta, *drawn]), encoding="utf-8", newline="\n"
    )
    meta, drawn = label.read_labels(labels)
    print("\n".join(label.label_errors(meta, drawn) + label.draw_errors(meta, drawn, population)))
    print(label.render_estimate(label.estimate(meta, drawn, population)))

    assert_clean_files(root)
    printed = capsys.readouterr()
    assert printable(printed.out) and printable(printed.err)
    return json.loads(manifest_text)  # type: ignore[no-any-return]


class TestHostileText:
    @pytest.mark.parametrize("text", HOSTILE, ids=range(len(HOSTILE)))
    def test_hostile_text_in_every_field_goes_through_every_script(
        self,
        tmp_path: Path,
        capsys: pytest.CaptureFixture[str],
        monkeypatch: pytest.MonkeyPatch,
        text: str,
    ) -> None:
        name = tar_name(text)
        recorded = run_everything(tmp_path, text, name, capsys, monkeypatch)
        first, second, template = recorded["repositories"][0]["units"]
        assert first["outcome"]["state"] == "skipped"
        assert second["outcome"]["state"] == "synthesized"
        assert template["outcome"]["state"] == "as_is"
        # an input whose name is not printable text was never written by the host
        if not common.is_safe_text(name):
            assert second["outcome"]["inputs"] == ["synth/cdk.out/B.template.json"]

    @pytest.mark.parametrize(
        "name",
        [
            "cdk.out/a\udcffb.json",  # invalid UTF-8 in the tar stream
            "cdk.out/nul\x00.json",
            "cdk.out/\x1b[2J.json",
            "cdk.out/\u202enosj.exe",
            "cdk.out/" + "n" * 300 + ".json",
            "/".join(["d"] * 70) + "/deep.json",
        ],
    )
    def test_a_file_name_that_is_not_printable_or_too_long_is_left_out(
        self,
        tmp_path: Path,
        capsys: pytest.CaptureFixture[str],
        monkeypatch: pytest.MonkeyPatch,
        name: str,
    ) -> None:
        recorded = run_everything(tmp_path, "plain", name, capsys, monkeypatch)
        second = recorded["repositories"][0]["units"][1]
        assert second["outcome"]["inputs"] == ["synth/cdk.out/B.template.json"]

    def test_a_report_that_is_not_utf8_is_a_scanner_error(
        self,
        tmp_path: Path,
        capsys: pytest.CaptureFixture[str],
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        run_everything(
            tmp_path, "a\udfffb", "cdk.out/x.json", capsys, monkeypatch, broken_report=True
        )
        summary = json.loads((tmp_path / "cache" / "scan" / "summary.json").read_text("utf-8"))
        assert summary["not_evaluated_by_cause"] == {"scanner error": 2, "synthesis skipped": 1}

    def test_an_outcome_file_of_invalid_utf8_fails_its_unit_only(self, corpus: Corpus) -> None:
        script = {**GOOD, ("first", SYNTH): {"files": {"outcome.json": b'{"state": "\xff"}'}}}
        assert corpus.run(FakeDocker(corpus.path.parent, script)) == {
            "failed": 1,
            "synthesized": 1,
            "as_is": 1,
        }
        assert synthesize.record(corpus.manifest, corpus.cache) == (3, 0)

    def test_random_hostile_outcomes_never_stop_a_run_or_a_later_one(
        self, corpus: Corpus, capsys: pytest.CaptureFixture[str]
    ) -> None:
        generator = random.Random(20261122)
        pieces = [*HOSTILE, "plain", "", "cdk.out/B.template.json"]

        def text() -> str:
            return "".join(
                generator.choice(pieces)[:2000] for _ in range(generator.randrange(1, 4))
            )

        for _ in range(60):
            state = generator.choice(["skipped", "failed", "synthesized"])
            written: dict[str, Any] = {"state": state, "notes": [text(), text()]}
            written["tools"] = {text()[:40]: text()[:200]}
            if state == "skipped":
                written["reason"] = text() or "r"
            elif state == "failed":
                written["error"] = text() or "e"
            else:
                written["inputs"] = [text()[:900], "cdk.out/B.template.json"]
            files = {
                "outcome.json": json.dumps(written).encode(),
                "cdk.out/B.template.json": b"{}",
                "cdk.out/" + text()[:100].replace("/", "_") + ".json": b"{}",
            }
            script = {**GOOD, ("first", SYNTH): {"files": files}}
            docker = FakeDocker(corpus.path.parent, script)
            corpus.run(docker)
            assert synthesize.record(corpus.manifest, corpus.cache) == (3, 0)
            corpus.run(docker, corpus.units)
        assert_clean_files(corpus.cache.root)
        assert printable(corpus.path.read_text(encoding="utf-8"))
        printed = capsys.readouterr()
        assert printable(printed.out) and printable(printed.err)


@pytest.fixture
def corpus(tmp_path: Path) -> Corpus:
    return Corpus(tmp_path)


class TestTheTextCheck:
    @pytest.mark.parametrize("text", [*HOSTILE[:9], "\x9b", "\x0b", "\x0c"])
    def test_what_is_refused_is_replaced_and_nothing_else(self, text: str) -> None:
        assert not common.is_safe_text(text)
        cleaned = common.safe_text(text)
        assert common.is_safe_text(cleaned) and len(cleaned) == len(text)

    @pytest.mark.parametrize(
        "text", ["plain", "tab\tnew\nline", "Korean \ud55c\uad6d\uc5b4", "\ufffd"]
    )
    def test_ordinary_text_is_kept(self, text: str) -> None:
        assert common.is_safe_text(text) and common.safe_text(text) == text

    def test_a_carriage_return_becomes_a_newline(self) -> None:
        assert not common.is_safe_text("a\rb")
        assert common.safe_text("10%\r99%\r\ndone") == "10%\n99%\ndone"

    def test_a_manifest_with_unprintable_text_is_refused(self) -> None:
        from tests.test_corpus.conftest import manifest_data

        data = manifest_data()
        data["repositories"][0]["units"][0]["note"] = "a\u202eb"
        assert any("control or surrogate" in error for error in common.manifest_errors(data))


SOURCE_NOTE = "app.ts:3: throw new Error('quoted source') | Error: boom\n    at main"


class TestOneShortLine:
    """Every note, reason and tool text reaches the manifest as one short line, with the
    line of source a runtime prints in front of an error taken out: the manifest holds
    links and commit ids, not text of the samples."""

    def test_what_the_container_wrote_is_one_lined_before_it_is_cached(
        self, tmp_path: Path
    ) -> None:
        written = {
            "state": "skipped",
            "reason": SOURCE_NOTE,
            "notes": [SOURCE_NOTE, "n" * 4000, " \n "],
            "tools": {"cdk\nx": SOURCE_NOTE},
        }
        outcome = synthesize.final_outcome(written, tmp_path, "fallback")
        assert outcome["reason"] == "app.ts:3: Error: boom at main"
        assert outcome["notes"] == ["app.ts:3: Error: boom at main", "n" * 300]
        assert outcome["tools"] == {"cdk x": "app.ts:3: Error: boom at main"}

    def test_record_one_lines_whatever_the_cache_holds(self, corpus: Corpus) -> None:
        unit = corpus.units[0]
        cached = {
            "state": "skipped",
            "date": "2026-11-22",
            "inputs": [],
            "reason": SOURCE_NOTE,
            "notes": [SOURCE_NOTE, "n" * 4000, *[f"note {n}" for n in range(12)]],
            "tools": {"cdk\nx": SOURCE_NOTE, "k" * 100: "v" * 1000},
        }
        path = corpus.cache.output(unit) / synthesize.OUTCOME_FILE
        path.parent.mkdir(parents=True)
        path.write_text(json.dumps(cached), encoding="utf-8")
        assert synthesize.record(corpus.manifest, corpus.cache) == (1, 2)
        recorded = json.loads(corpus.path.read_text(encoding="utf-8"))
        outcome = recorded["repositories"][0]["units"][0]["outcome"]
        assert_one_short_line(outcome)
        assert outcome["reason"] == "app.ts:3: Error: boom at main"
        assert outcome["notes"][:2] == ["app.ts:3: Error: boom at main", "n" * 300]
        assert len(outcome["notes"]) == 10
        assert outcome["tools"] == {"cdk x": "app.ts:3: Error: boom at main", "k" * 40: "v" * 200}


class TestEachPlaceWhereTextEnters:
    """Each layer on its own: the end-to-end tests above pass while any one layer holds."""

    @pytest.mark.parametrize("text", HOSTILE[:9])
    def test_the_outcome_a_container_wrote_is_made_printable_as_it_is_read(
        self, tmp_path: Path, text: str
    ) -> None:
        written = {"state": "skipped", "reason": text, "notes": [text], "tools": {text: text}}
        (tmp_path / "outcome.json").write_text(json.dumps(written), encoding="utf-8")
        read, problem = synthesize.read_container_outcome(tmp_path)
        assert problem is None and common.unsafe_text_errors(read) == []
        assert read["reason"] == common.safe_text(text)

    @pytest.mark.parametrize("text", HOSTILE)
    def test_one_line_gives_printable_text(self, text: str) -> None:
        line = synthesize.one_line(text)
        assert printable(line) and "\n" not in line and "\t" not in line

    def test_scan_results_are_made_printable_as_they_are_read(self, corpus: Corpus) -> None:
        for unit in corpus.manifest.units():
            path = corpus.cache.scan(unit)
            path.parent.mkdir(parents=True, exist_ok=True)
            threat = {"title": "a\udfffb\x1b", "resource_type": "AWS::IAM::Role", "id": "x"}
            result = {
                "repository": unit.repository,
                "commit": "0" * 40,
                "unit": unit.id,
                "path": unit.path,
                "inputs": [
                    {"input": "i\u202e", "status": "scanned", "report": {"threats": [threat]}}
                ],
            }
            path.write_text(json.dumps(result), encoding="utf-8")
        results = label.load_results(corpus.manifest, corpus.cache)
        assert common.unsafe_text_errors(results) == []
        assert results[0]["inputs"][0]["report"]["threats"][0]["title"] == "a\ufffdb\ufffd"
