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

    def test_twenty_decided_findings_give_at_most_twenty_one_points_either_side(self) -> None:
        widest = max(
            (high - low) / 2
            for low, high in (label.wilson_interval(k, label.MIN_DECIDED) for k in range(21))
        )
        assert label.MIN_DECIDED == 20 and 0.20 < widest < 0.21
        rubric = (CORPUS_DIR / "LABELLING.md").read_text(encoding="utf-8")
        assert "has at least 20 decided findings" in rubric
        assert "At 20 decided findings the Wilson interval is at most 0.21 either side" in rubric

    def test_no_trial_has_no_interval(self) -> None:
        with pytest.raises(ValueError, match="at least one trial"):
            label.wilson_interval(0, 0)

    def test_precision_leaves_cannot_tell_out_and_a_conservative_figure_counts_it_false(
        self,
    ) -> None:
        meta, sample = label.draw(TestDraw.population, seed="s", size=25)
        done = labelled(sample, ["true"] * 15 + ["false"] * 5 + ["cannot_tell"] * 5)
        result = label.estimate(meta, done, TestDraw.population)
        iam = result["strata"]["iam"]
        assert (iam["true"], iam["false"], iam["cannot_tell"], iam["decided"]) == (15, 5, 5, 20)
        assert iam["precision"]["value"] == pytest.approx(0.75)
        assert iam["precision"]["wilson_95"] == pytest.approx(label.wilson_interval(15, 20))
        assert iam["conservative"]["value"] == pytest.approx(0.6)
        assert iam["conservative"]["wilson_95"] == pytest.approx(label.wilson_interval(15, 25))
        assert iam["if_cannot_tell_were_true"] == pytest.approx(0.8)
        assert iam["census"] is False and iam["repositories"] == 1
        assert "from 1 repository:" in iam["warning"]
        assert "precision" not in result["strata"]["path"]
        text = label.render_estimate(result)
        assert "0.750" in text and "0.600" in text
        # the empty strata have no finding, so the overall figure is the iam one
        assert result["all_strata"]["precision"]["value"] == pytest.approx(0.75)
        assert result["all_strata"]["conservative"]["value"] == pytest.approx(0.6)

    def test_strata_are_weighted_by_their_population(self) -> None:
        population = label.findings(
            results(
                [threat(number) for number in range(90)]
                + [threat(100 + n, resource_type="aws_bedrockagentcore_gateway") for n in range(10)]
            )
        )
        meta, sample = label.draw(population, seed="s", size=20)
        values = {"agentcore": "true", "iam": "false"}
        done = labelled(sample, [values[record["stratum"]] for record in sample])
        result = label.estimate(meta, done, population)
        assert result["strata"]["agentcore"]["census"] is True
        assert result["all_strata"]["precision"]["value"] == pytest.approx(0.1)

    def test_no_overall_figure_when_a_stratum_has_no_decided_finding(self) -> None:
        # the reviewer's case: 5000 path findings all cannot_tell, 60 iam findings all true
        threats = [threat(n, source="path") for n in range(5000)] + [
            threat(10_000 + n) for n in range(60)
        ]
        population = label.findings(results(threats))
        meta, sample = label.draw(population, seed="s", size=50)
        values = {"path": "cannot_tell", "iam": "true"}
        done = labelled(sample, [values[record["stratum"]] for record in sample])
        result = label.estimate(meta, done, population)
        assert "all_strata" not in result
        assert "path" in result["all_strata_refused"]
        text = label.render_estimate(result)
        assert "weighted by population" not in text and "1.000 [0.929" not in text
        assert "no figure for all strata" in text
        # the path stratum still shows its conservative figure: nothing was shown true
        assert result["strata"]["path"]["conservative"]["value"] == 0.0
        assert result["strata"]["iam"]["precision"]["value"] == 1.0

    def test_one_decided_label_in_a_stratum_gives_no_overall_figure(self) -> None:
        # the reviewer's case: one path finding decided true and 49 cannot_tell, 60 iam true
        threats = [threat(n, source="path") for n in range(50)] + [
            threat(10_000 + n) for n in range(60)
        ]
        population = label.findings(results(threats))
        meta, sample = label.draw(population, seed="s", size=50)
        paths = [record for record in sample if record["stratum"] == "path"]
        values = {paths[0]["key"]: "true"}
        done = labelled(
            sample,
            [
                values.get(record["key"], "cannot_tell" if record["stratum"] == "path" else "true")
                for record in sample
            ],
        )
        result = label.estimate(meta, done, population)
        assert result["strata"]["path"]["decided"] == 1
        assert "all_strata" not in result
        assert "fewer than 20 decided findings (1)" in result["all_strata_refused"]
        text = label.render_estimate(result)
        assert "weighted by population" not in text
        assert "all strata: stratum path has fewer than 20" in text
        # the decided count stands beside every estimate
        header, path_row, _agentcore_row, iam_row = text.splitlines()[:4]
        assert "decided" in header
        assert path_row.split()[6:8] == ["49", "1"] and iam_row.split()[6:8] == ["0", "50"]

    @pytest.mark.parametrize(("decided", "given"), [(19, False), (20, True)])
    def test_the_overall_figure_needs_the_minimum_of_decided_labels(
        self, decided: int, given: bool
    ) -> None:
        threats = [threat(n, source="path") for n in range(50)] + [
            threat(10_000 + n) for n in range(60)
        ]
        population = label.findings(results(threats))
        meta, sample = label.draw(population, seed="s", size=50)
        paths = [record["key"] for record in sample if record["stratum"] == "path"]
        chosen = set(paths[:decided])
        done = labelled(
            sample,
            [
                "true" if record["stratum"] == "iam" or record["key"] in chosen else "cannot_tell"
                for record in sample
            ],
        )
        result = label.estimate(meta, done, population)
        assert ("all_strata" in result) is given
        if given:
            assert result["all_strata"]["decided"] == 70
            assert "from 70 decided findings" in label.render_estimate(result)

    def test_a_small_stratum_decided_in_full_allows_the_overall_figure(self) -> None:
        threats = [threat(n, source="path") for n in range(3)] + [
            threat(10_000 + n) for n in range(60)
        ]
        population = label.findings(results(threats))
        meta, sample = label.draw(population, seed="s", size=50)
        done = labelled(sample, ["true"] * len(sample))
        assert "all_strata" in label.estimate(meta, done, population)
        # one cannot_tell in it leaves it short
        done[0]["label"] = "cannot_tell"
        assert done[0]["stratum"] == "path"
        assert "all_strata" not in label.estimate(meta, done, population)

    def test_an_incomplete_file_gives_no_estimate(self) -> None:
        meta, sample = label.draw(TestDraw.population, seed="s", size=3)
        with pytest.raises(common.CorpusError, match="cannot be used"):
            label.estimate(meta, sample, TestDraw.population)


class TestClusters:
    @staticmethod
    def spread(repositories: int, per: int, true_in: int) -> list[dict[str, Any]]:
        """``repositories`` repositories of ``per`` iam findings each; the first
        ``true_in`` repositories hold only true findings, the others only false."""
        found = []
        for index in range(repositories):
            entry = results([threat(index * 1000 + n) for n in range(per)])[0]
            entry["repository"] = f"awslabs/repo-{index}"
            found.append(entry)
        return label.findings(found)

    # 25 repositories with 1 to 5 findings each, from none to all of them true: enough
    # distinct replicate values that the percentiles move with the seed
    MIXED = [(min(i % 4, 1 + i % 5), 1 + i % 5) for i in range(25)]

    def test_the_bootstrap_is_fixed_by_its_seed(self) -> None:
        pinned = label.cluster_bootstrap(self.MIXED, seed="20261122:iam:precision")
        # the interval on every machine and every Python version, for this seed
        assert pinned == pytest.approx((7 / 24, 39 / 68), abs=1e-12)
        assert label.cluster_bootstrap(self.MIXED, seed="20261122:iam:precision") == pinned
        # and the input is one where the seed matters, so the pin can fail
        assert label.cluster_bootstrap(self.MIXED, seed="another") != pinned
        assert label.cluster_bootstrap([(0, 0)], seed="a") is None

    def test_the_estimate_seeds_the_bootstrap_as_the_rubric_says(self) -> None:
        found = []
        for index, (hits, count) in enumerate(self.MIXED):
            entry = results([threat(index * 1000 + n) for n in range(count)])[0]
            entry["repository"] = f"awslabs/repo-{index}"
            found.append(entry)
        population = label.findings(found)
        meta, sample = label.draw(population, seed=label.DEFAULT_SEED, size=100)
        truth = {f"awslabs/repo-{index}": hits for index, (hits, _count) in enumerate(self.MIXED)}
        values = []
        for record in sample:
            number = int(record["key"].rsplit("finding-", 1)[1]) % 1000
            values.append("true" if number < truth[record["repository"]] else "false")
        iam = label.estimate(meta, labelled(sample, values), population)["strata"]["iam"]
        assert iam["decided"] == 75 and iam["repositories"] == 25
        # the repositories enter in draw order, so the interval is not the one above
        assert iam["precision"]["cluster_bootstrap_95"] == pytest.approx(
            [2 / 7, 43 / 75], abs=1e-12
        )
        rubric = (CORPUS_DIR / "LABELLING.md").read_text(encoding="utf-8")
        assert "seeded with the string `<seed>:<stratum>:<figure>`" in rubric

    def test_a_replicate_with_nothing_decided_is_drawn_again_not_counted_as_zero(self) -> None:
        # one repository with a decided true finding, nine with only cannot_tell
        clusters = [(1, 1)] + [(0, 0)] * 9
        assert label.cluster_bootstrap(clusters, seed="x") == (1.0, 1.0)
        # and with repositories that disagree, the pinned lower end
        mixed = [(2, 2), (3, 4), (1, 3)] + [(0, 0)] * 7
        assert label.cluster_bootstrap(mixed, seed="20261122:iam:precision") == pytest.approx(
            (1 / 3, 1.0), abs=1e-12
        )

    def test_clustered_findings_get_a_wider_interval_than_independent_ones(self) -> None:
        population = self.spread(repositories=10, per=5, true_in=7)
        meta, sample = label.draw(population, seed="s", size=50)
        done = labelled(
            sample,
            [
                "true" if int(record["repository"].rsplit("-", 1)[1]) < 7 else "false"
                for record in sample
            ],
        )
        iam = label.estimate(meta, done, population)["strata"]["iam"]["precision"]
        assert iam["value"] == pytest.approx(0.7)
        wilson, bootstrap = iam["wilson_95"], iam["cluster_bootstrap_95"]
        assert bootstrap[1] - bootstrap[0] > wilson[1] - wilson[0]
        assert iam["interval_95"] == [min(wilson[0], bootstrap[0]), max(wilson[1], bootstrap[1])]

    def test_when_every_finding_agrees_the_wilson_interval_still_bounds_it(self) -> None:
        population = self.spread(repositories=3, per=20, true_in=3)
        meta, sample = label.draw(population, seed="s", size=50)
        done = labelled(sample, ["true"] * len(sample))
        iam = label.estimate(meta, done, population)["strata"]["iam"]
        assert iam["precision"]["cluster_bootstrap_95"] == [1.0, 1.0]
        assert iam["precision"]["interval_95"] == pytest.approx(label.wilson_interval(50, 50))
        assert iam["repositories"] == 3 and "3 repositories" in iam["warning"]


class TestDrawCheck:
    def setup_method(self) -> None:
        self.meta, sample = label.draw(TestDraw.population, seed="s", size=5)
        self.done = labelled(sample, ["true"] * 5)

    def test_the_draw_itself_passes(self) -> None:
        assert label.draw_errors(self.meta, self.done, TestDraw.population) == []

    def test_a_finding_swapped_for_another_is_refused(self) -> None:
        drawn = {record["key"] for record in self.done}
        other = next(
            r
            for r in label.findings(results([threat(n) for n in range(200)]))
            if r["key"] not in drawn
        )
        edited = [*self.done[:4], {**self.done[4], "key": other["key"]}]
        assert any(
            "differs from the draw" in e
            for e in label.draw_errors(self.meta, edited, TestDraw.population)
        )
        with pytest.raises(common.CorpusError, match="differs from the draw"):
            label.estimate(self.meta, edited, TestDraw.population)

    def test_a_dropped_reordered_or_edited_finding_is_refused(self) -> None:
        population = TestDraw.population
        assert label.draw_errors(self.meta, self.done[:4], population)
        assert label.draw_errors(self.meta, list(reversed(self.done)), population)
        edited = [{**self.done[0], "repository": "awslabs/other"}, *self.done[1:]]
        assert any("repository" in e for e in label.draw_errors(self.meta, edited, population))

    def test_changed_scan_results_are_refused(self) -> None:
        assert label.draw_errors(self.meta, self.done, TestDraw.population[:100])


class TestRubric:
    text = (CORPUS_DIR / "LABELLING.md").read_text(encoding="utf-8")

    def test_the_rubric_states_the_method_the_script_uses(self) -> None:
        assert f"The seed is `{label.DEFAULT_SEED}`." in self.text
        assert f"first {label.DEFAULT_SIZE} findings" in self.text
        for name in (*label.LABELS, *label.STRATA):
            assert f"`{name}`" in self.text
        assert "Wilson score interval" in self.text
        assert "cluster bootstrap" in self.text
        assert f"{label.BOOTSTRAP_REPLICATES} replicates" in self.text

    def test_the_rubric_counts_drawn_findings_and_its_cap_follows_the_size(self) -> None:
        assert "50 decided" not in self.text
        assert "At most 150 findings are labelled in all." not in self.text
        size = label.DEFAULT_SIZE
        assert f"three times the size per stratum: {3 * size} at the default size" in self.text

    def test_the_rubric_says_what_the_numbers_support(self) -> None:
        assert "## What the numbers support" in self.text
        assert "documentation account" in self.text
