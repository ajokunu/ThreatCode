"""Tests for ``corpus/agentcore/corpus_label.py``: the sample and the estimate."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

import pytest

from tests.test_corpus.loading import CORPUS_DIR, load_corpus_script

common = load_corpus_script("corpus_common")
label = load_corpus_script("corpus_label")


def threat(number: int, **fields: Any) -> dict[str, Any]:
    return {
        "id": f"finding-{number}",
        "title": f"finding {number}",
        "rule_id": "RULE",
        "source": "rule",
        "severity": "high",
        "resource_type": "aws_iam_role",
        "resource_address": f"aws_iam_role.r{number}",
        **fields,
    }


def results(threats: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [
        {
            "repository": "awslabs/example-samples",
            "commit": "0123456789abcdef0123456789abcdef01234567",
            "unit": "unit-1",
            "path": "infra",
            "inputs": [
                {"input": "synth/plan.json", "status": "scanned", "report": {"threats": threats}},
                {"input": "synth/other.json", "status": "error", "error": "boom"},
            ],
        }
    ]


def labelled(sample: list[dict[str, Any]], labels: list[str]) -> list[dict[str, Any]]:
    return [
        {**record, "label": value, "reason": "read it", "labeller": "a", "labelled": "2026-11-22"}
        for record, value in zip(sample, labels)
    ]


class TestStrata:
    @pytest.mark.parametrize(
        ("fields", "stratum"),
        [
            ({"source": "path", "resource_type": "aws_iam_role"}, "path"),
            ({"source": "path", "resource_type": "aws_s3_bucket"}, "path"),
            ({"resource_type": "aws_bedrockagentcore_gateway"}, "agentcore"),
            ({"resource_type": "AWS::BedrockAgentCore::Runtime"}, "agentcore"),
            ({"resource_type": "aws_iam_role_policy"}, "iam"),
            ({"resource_type": "AWS::IAM::Role"}, "iam"),
            ({"resource_type": "aws_s3_bucket"}, None),
            ({"resource_type": "aws_iam"}, None),
        ],
    )
    def test_a_finding_falls_in_at_most_one_stratum(
        self, fields: dict[str, Any], stratum: str | None
    ) -> None:
        assert label.stratum_of(threat(1, **fields)) == stratum

    def test_only_findings_of_a_stratum_are_listed_and_each_has_a_key(self) -> None:
        found = label.findings(
            results([threat(1), threat(2, resource_type="aws_s3_bucket"), threat(3)])
        )
        assert [record["key"] for record in found] == [
            "awslabs/example-samples@0123456789ab:unit-1:synth/plan.json:finding-1",
            "awslabs/example-samples@0123456789ab:unit-1:synth/plan.json:finding-3",
        ]
        assert all(record["label"] is None and record["stratum"] == "iam" for record in found)


class TestDraw:
    population = label.findings(results([threat(number) for number in range(200)]))

    def test_the_draw_is_the_hash_order_the_rubric_states(self) -> None:
        meta, sample = label.draw(self.population, seed="20261122", size=50)
        assert meta["strata"]["iam"] == {"population": 200, "sampled": 50}
        assert meta["strata"]["path"] == {"population": 0, "sampled": 0}
        expected = sorted(
            (record["key"] for record in self.population),
            key=lambda key: hashlib.sha256(f"20261122:{key}".encode()).hexdigest(),
        )[:50]
        assert [record["key"] for record in sample] == expected
        assert [record["draw"] for record in sample] == list(range(1, 51))

    def test_the_same_input_gives_the_same_sample_and_order_does_not_matter(self) -> None:
        first = label.draw(self.population, seed="s", size=20)
        second = label.draw(list(reversed(self.population)), seed="s", size=20)
        assert first == second
        assert first != label.draw(self.population, seed="another", size=20)

    def test_a_larger_sample_keeps_what_a_smaller_one_drew(self) -> None:
        _, small = label.draw(self.population, seed="s", size=10)
        _, large = label.draw(self.population, seed="s", size=30)
        assert [record["key"] for record in large[:10]] == [record["key"] for record in small]

    def test_a_small_stratum_is_taken_whole(self) -> None:
        meta, sample = label.draw(self.population[:7], seed="s", size=50)
        assert meta["strata"]["iam"] == {"population": 7, "sampled": 7} and len(sample) == 7

    def test_two_findings_with_one_key_are_an_error(self) -> None:
        with pytest.raises(common.CorpusError, match="same key"):
            label.draw(self.population[:1] * 2, seed="s", size=5)


class TestFile:
    def test_a_labels_file_round_trips(self, tmp_path: Path) -> None:
        meta, sample = label.draw(TestDraw.population, seed="s", size=5)
        path = tmp_path / "labels.jsonl"
        path.write_text(label.render_labels(meta, sample), encoding="utf-8")
        assert label.read_labels(path) == (meta, sample)
        first = json.loads(path.read_text(encoding="utf-8").splitlines()[0])
        assert first["record"] == "meta" and first["format"] == "threatcode-corpus-labels"

    def test_an_unlabelled_file_lists_what_is_missing(self) -> None:
        meta, sample = label.draw(TestDraw.population, seed="s", size=3)
        errors = label.label_errors(meta, sample)
        assert len(errors) == 3 * 4
        done = labelled(sample, ["true", "false", "cannot_tell"])
        assert label.label_errors(meta, done) == []
        done[0]["label"] = "maybe"
        done[1]["reason"] = " "
        assert len(label.label_errors(meta, done)) == 2
        assert any("drew 3" in error for error in label.label_errors(meta, done[:2]))

    def test_sample_refuses_to_overwrite_labels(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        path = tmp_path / "labels.jsonl"
        path.write_text("precious\n", encoding="utf-8")
        assert label.main(["sample", "--output", str(path)]) == 2
        assert path.read_text(encoding="utf-8") == "precious\n"
        assert "not overwritten" in capsys.readouterr().err

    def test_a_file_of_another_format_is_refused(self, tmp_path: Path) -> None:
        path = tmp_path / "labels.jsonl"
        path.write_text('{"record": "finding"}\n', encoding="utf-8")
        with pytest.raises(common.CorpusError, match="meta record"):
            label.read_labels(path)


class TestEstimate:
    @pytest.mark.parametrize(
        ("successes", "trials", "low", "high"),
        [
            (45, 50, 0.7864, 0.9565),
            (50, 50, 0.9287, 1.0),
            (0, 50, 0.0, 0.0713),
            (25, 50, 0.3664, 0.6336),
            (1, 1, 0.2065, 1.0),
        ],
    )
    def test_the_wilson_interval(
        self, successes: int, trials: int, low: float, high: float
    ) -> None:
        found = label.wilson_interval(successes, trials)
        assert found == pytest.approx((low, high), abs=5e-4)

    def test_fifty_findings_give_at_most_fourteen_points_either_side(self) -> None:
        widest = max(
            (high - low) / 2 for low, high in (label.wilson_interval(k, 50) for k in range(51))
        )
        assert 0.13 < widest < 0.14

    def test_no_trial_has_no_interval(self) -> None:
        with pytest.raises(ValueError, match="at least one trial"):
            label.wilson_interval(0, 0)

    def test_precision_leaves_cannot_tell_out_and_shows_what_it_could_change(self) -> None:
        meta, sample = label.draw(TestDraw.population, seed="s", size=10)
        done = labelled(sample, ["true"] * 6 + ["false"] * 2 + ["cannot_tell"] * 2)
        result = label.estimate(meta, done)
        iam = result["strata"]["iam"]
        assert (iam["true"], iam["false"], iam["cannot_tell"]) == (6, 2, 2)
        assert iam["precision"] == pytest.approx(0.75)
        assert iam["interval_95"] == pytest.approx(label.wilson_interval(6, 8))
        assert iam["if_cannot_tell_were_false"] == pytest.approx(0.6)
        assert iam["if_cannot_tell_were_true"] == pytest.approx(0.8)
        assert iam["census"] is False
        assert "precision" not in result["strata"]["path"]
        assert result["all_strata"]["precision"] == pytest.approx(0.75)
        text = label.render_estimate(result)
        assert "0.750" in text and "no finding was decided" in text

    def test_strata_are_weighted_by_their_population(self) -> None:
        population = label.findings(
            results(
                [threat(number) for number in range(90)]
                + [threat(100 + n, resource_type="aws_bedrockagentcore_gateway") for n in range(10)]
            )
        )
        meta, sample = label.draw(population, seed="s", size=10)
        values = {"agentcore": "true", "iam": "false"}
        done = labelled(sample, [values[record["stratum"]] for record in sample])
        result = label.estimate(meta, done)
        assert result["strata"]["agentcore"]["census"] is True
        assert result["all_strata"]["precision"] == pytest.approx(0.1)

    def test_an_incomplete_file_gives_no_estimate(self) -> None:
        meta, sample = label.draw(TestDraw.population, seed="s", size=3)
        with pytest.raises(common.CorpusError, match="not complete"):
            label.estimate(meta, sample)


class TestRubric:
    text = (CORPUS_DIR / "LABELLING.md").read_text(encoding="utf-8")

    def test_the_rubric_states_the_method_the_script_uses(self) -> None:
        assert f"The seed is `{label.DEFAULT_SEED}`." in self.text
        assert f"first {label.DEFAULT_SIZE} findings" in self.text
        for name in (*label.LABELS, *label.STRATA):
            assert f"`{name}`" in self.text
        assert "Wilson score interval" in self.text
