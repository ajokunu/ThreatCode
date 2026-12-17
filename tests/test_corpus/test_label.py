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
        "rule_id": "IAM_WILDCARD_ACTION",
        "source": "rule",
        "severity": "high",
        "resource_type": "aws_iam_role",
        "resource_address": f"aws_iam_role.r{number}",
        **fields,
    }


def path_threat(number: int, **fields: Any) -> dict[str, Any]:
    return threat(
        number,
        **{
            "rule_id": "AGENTCORE_PATH_DATA_READ",
            "source": "path",
            "resource_type": "aws_iam_role",
            **fields,
        },
    )


def resource_threat(number: int, **fields: Any) -> dict[str, Any]:
    return threat(
        number,
        rule_id="AGENTCORE_GATEWAY_NO_CMK",
        resource_type="aws_bedrockagentcore_gateway",
        **fields,
    )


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


def real_shaped_results() -> list[dict[str, Any]]:
    """A scan shaped like the first real run, fields as the scanner wrote them.

    The attack paths, the role-level findings about a wildcard grant and the note that a
    role could not be evaluated all have ``source`` ``path``; the trust-boundary findings
    have an empty rule id, ``source`` ``boundary`` and an IAM resource type.
    """
    threats = (
        [
            path_threat(n, resource_type=("aws_iam_role" if n % 2 else "aws_s3_bucket"))
            for n in range(50)
        ]
        + [
            threat(
                1000 + n,
                rule_id="AGENTCORE_UNSCOPED_DATA_READ",
                source="path",
                resource_type="aws_iam_role",
            )
            for n in range(415)
        ]
        + [
            threat(
                2000 + n,
                rule_id="AGENTCORE_ROLE_NOT_EVALUABLE",
                source="path",
                resource_type="aws_iam_role",
            )
            for n in range(15)
        ]
        + [
            threat(3000 + n, rule_id="", source="boundary", resource_type="aws_iam_role")
            for n in range(192)
        ]
    )
    return results(threats)


class TestStrata:
    @pytest.mark.parametrize(
        ("rule_id", "stratum"),
        [
            ("AGENTCORE_PATH_DATA_READ", "path"),
            ("AGENTCORE_PATH_", "path"),
            ("AGENTCORE_UNSCOPED_MEMORY_WRITE", "unscoped"),
            ("AGENTCORE_ROLE_TRUST_NO_SOURCE_CONDITION", "role"),
            ("AGENTCORE_ROLE_SHARED", "role"),
            ("AGENTCORE_ROLE_NOT_EVALUABLE_AGAIN", "role"),
            ("IAM_WILDCARD_ACTION", "role"),
            ("IAM_OVERPERMISSIVE_ROLE", "role"),
            ("AGENTCORE_GATEWAY_NO_CMK", "resource"),
            ("AGENTCORE_RUNTIME_PUBLIC_NETWORK", "resource"),
            ("AGENTCORE_SOMETHING_NEW", "resource"),
        ],
    )
    def test_the_family_of_a_rule_id_is_its_stratum(self, rule_id: str, stratum: str) -> None:
        assert label.classify(rule_id) == (stratum, "")

    @pytest.mark.parametrize(
        ("fields", "stratum"),
        [
            # nothing but the rule id counts: not the source, not the resource type
            ({"source": "rule", "resource_type": "aws_iam_role"}, "path"),
            ({"source": "path", "resource_type": "aws_s3_bucket"}, "path"),
            ({"source": "boundary", "resource_type": "AWS::BedrockAgentCore::Runtime"}, "path"),
            ({"resource_type": ""}, "path"),
        ],
    )
    def test_the_source_and_the_resource_type_do_not_matter(
        self, fields: dict[str, Any], stratum: str
    ) -> None:
        assert label.stratum_of(threat(1, rule_id="AGENTCORE_PATH_DATA_READ", **fields)) == stratum
        # and an AgentCore resource type does not put a finding of another rule in a stratum
        other = threat(1, rule_id="S3_NO_LOGGING", **fields)
        assert label.stratum_of(other) is None

    def test_the_note_that_a_role_could_not_be_evaluated_is_outside_every_stratum(self) -> None:
        assert label.classify("AGENTCORE_ROLE_NOT_EVALUABLE") == (None, "role not evaluable")
        found = threat(1, rule_id="AGENTCORE_ROLE_NOT_EVALUABLE", source="path")
        assert label.stratum_of(found) is None

    @pytest.mark.parametrize("rule_id", ["", "   ", None, 7, ["AGENTCORE_PATH_X"]])
    def test_a_finding_with_no_usable_rule_id_is_outside_every_stratum(self, rule_id: Any) -> None:
        assert label.classify(rule_id) == (None, "empty rule id")
        assert label.stratum_of({"resource_type": "aws_iam_role"}) is None

    @pytest.mark.parametrize(
        "rule_id",
        [
            "S3_NO_LOGGING",
            "IAM_SOMETHING_NEW",
            "IAM_WILDCARD_ACTION_V2",
            "agentcore_path_data_read",
            "BEDROCK_AGENTCORE_THING",
            "XAGENTCORE_PATH_DATA_READ",
        ],
    )
    def test_an_unknown_rule_id_is_outside_with_its_kind_named(self, rule_id: str) -> None:
        assert label.classify(rule_id) == (None, "other rule")

    def test_every_outside_kind_says_why_it_is_not_measured(self) -> None:
        assert set(label.OUTSIDE_WHY) == set(label.OUTSIDE_KINDS)
        assert all(label.OUTSIDE_WHY[kind] for kind in label.OUTSIDE_KINDS)

    def test_only_findings_of_a_stratum_are_listed_and_each_has_a_key(self) -> None:
        found = label.findings(
            results(
                [
                    threat(1),
                    threat(2, rule_id="S3_NO_LOGGING"),
                    threat(3, rule_id="", source="boundary"),
                    threat(4),
                ]
            )
        )
        assert [record["key"] for record in found] == [
            "awslabs/example-samples@0123456789ab:unit-1:synth/plan.json:finding-1",
            "awslabs/example-samples@0123456789ab:unit-1:synth/plan.json:finding-4",
        ]
        assert all(record["label"] is None and record["stratum"] == "role" for record in found)

    def test_the_certainty_is_read_from_agent_path_and_from_path_before_the_port(self) -> None:
        found = label.findings(
            results(
                [
                    path_threat(1, source="agent_path", agent_path={"certainty": "conditional"}),
                    path_threat(2, path={"certainty": "definite"}),
                    path_threat(3),
                ]
            )
        )
        assert [record["certainty"] for record in found] == ["conditional", "definite", ""]

    def test_a_finding_with_agent_path_and_path_is_read_from_agent_path(self) -> None:
        both = path_threat(
            1, agent_path={"certainty": "conditional"}, path={"certainty": "definite"}
        )
        assert label.agent_path(both) == {"certainty": "conditional"}
        (record,) = label.findings(results([both]))
        assert record["certainty"] == "conditional"

    def test_what_is_outside_the_strata_is_counted_by_kind(self) -> None:
        scan = results(
            [
                threat(1),
                threat(2, rule_id="S3_NO_LOGGING"),
                threat(3, rule_id="KMS_NO_DELETION_PROTECTION"),
                threat(4, rule_id=""),
                threat(5, rule_id="AGENTCORE_ROLE_NOT_EVALUABLE"),
            ]
        )
        assert label.outside_counts(scan) == {
            "role not evaluable": 1,
            "empty rule id": 1,
            "other rule": 2,
        }
        assert label.outside_counts([]) == dict.fromkeys(label.OUTSIDE_KINDS, 0)

    def test_the_path_stratum_holds_the_paths_and_nothing_else(self) -> None:
        # the first real run: 50 paths, 415 unscoped findings and 15 notes that a role
        # could not be evaluated (all of them with source "path"), and 192 trust-boundary
        # findings with an empty rule id on IAM resource types
        population = label.findings(real_shaped_results())
        meta, sample = label.draw(population, seed="20261122", size=50)
        assert meta["strata"]["path"] == {"population": 50, "sampled": 50}
        paths = [record for record in sample if record["stratum"] == "path"]
        assert {record["rule_id"] for record in paths} == {"AGENTCORE_PATH_DATA_READ"}
        assert sorted(record["key"] for record in paths) == sorted(
            record["key"]
            for record in population
            if record["rule_id"].startswith("AGENTCORE_PATH_")
        )
        assert meta["strata"]["unscoped"] == {"population": 415, "sampled": 50}
        assert all(
            record["rule_id"].startswith("AGENTCORE_UNSCOPED_")
            for record in sample
            if record["stratum"] == "unscoped"
        )
        # nothing else is in a stratum: the notes and the empty rule ids are outside
        assert len(population) == 50 + 415

    def test_the_findings_outside_the_strata_of_the_real_shaped_scan_are_counted_by_kind(
        self,
    ) -> None:
        scan = real_shaped_results()
        outside = label.outside_counts(scan)
        meta, _ = label.draw(label.findings(scan), seed="20261122", size=50, outside=outside)
        assert meta["outside"] == {
            "role not evaluable": 15,
            "empty rule id": 192,
            "other rule": 0,
        }


class TestDraw:
    population = label.findings(results([threat(number) for number in range(200)]))

    def test_the_draw_is_the_hash_order_the_rubric_states(self) -> None:
        meta, sample = label.draw(self.population, seed="20261122", size=50)
        assert meta["strata"]["role"] == {"population": 200, "sampled": 50}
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
        assert meta["strata"]["role"] == {"population": 7, "sampled": 7} and len(sample) == 7

    def test_a_stratum_of_the_sample_size_is_drawn_whole_and_one_more_is_not(self) -> None:
        exactly, sample = label.draw(self.population[:50], seed="s", size=50)
        assert exactly["strata"]["role"] == {"population": 50, "sampled": 50}
        assert len(sample) == 50
        one_more, sample = label.draw(self.population[:51], seed="s", size=50)
        assert one_more["strata"]["role"] == {"population": 51, "sampled": 50}
        assert len(sample) == 50

    def test_the_draw_is_reproducible_from_the_seed_on_data_shaped_like_the_real_scan(self) -> None:
        scan = real_shaped_results()
        population = label.findings(scan)
        outside = label.outside_counts(scan)
        first = label.draw(population, seed="20261122", size=50, outside=outside)
        second = label.draw(list(reversed(population)), seed="20261122", size=50, outside=outside)
        assert first == second
        assert first != label.draw(population, seed="another", size=50, outside=outside)
        unscoped = [record["key"] for record in first[1] if record["stratum"] == "unscoped"]
        expected = sorted(
            (record["key"] for record in population if record["stratum"] == "unscoped"),
            key=lambda key: hashlib.sha256(f"20261122:{key}".encode()).hexdigest(),
        )[:50]
        assert unscoped == expected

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

    @pytest.mark.parametrize("command", ["check", "estimate"])
    @pytest.mark.parametrize(
        ("name", "content"),
        [
            ("not-utf8", b'{"record": "meta", "x": "\xff\xfe"}\n'),
            ("utf16-with-bom", '{"record": "meta"}\n'.encode("utf-16")),
            ("utf16-le-no-bom", '{"record": "meta"}\n'.encode("utf-16-le")),
            ("utf16-be-no-bom", '{"record": "meta"}\n'.encode("utf-16-be")),
            ("binary", bytes(range(256))),
            ("empty", b""),
            ("directory", None),
            ("missing", False),
        ],
    )
    def test_a_labels_file_that_cannot_be_read_ends_in_the_tools_own_error(
        self,
        tmp_path: Path,
        capsys: pytest.CaptureFixture[str],
        command: str,
        name: str,
        content: bytes | bool | None,
    ) -> None:
        path = tmp_path / name
        if content is None:
            path.mkdir()
        elif content is not False:
            path.write_bytes(content)
        assert label.main([command, str(path)]) == 2
        captured = capsys.readouterr()
        assert captured.err.startswith("error: ") and captured.out == ""

    @pytest.mark.parametrize("target", ["directory", "missing-parent"])
    def test_sample_that_cannot_write_its_output_ends_in_the_tools_own_error(
        self,
        tmp_path: Path,
        capsys: pytest.CaptureFixture[str],
        monkeypatch: pytest.MonkeyPatch,
        target: str,
    ) -> None:
        monkeypatch.setattr(label, "load_results", lambda manifest, cache: [])
        output = tmp_path / "labels.jsonl"
        if target == "directory":
            output.mkdir()
        else:
            output = tmp_path / "absent" / "labels.jsonl"
        assert label.main(["sample", "--output", str(output), "--force"]) == 2
        assert "cannot be written" in capsys.readouterr().err

    @pytest.mark.parametrize("command", ["check", "estimate"])
    @pytest.mark.parametrize(
        ("name", "content"),
        [
            ("deeply-nested", b"[" * 100_000),
            ("nested-in-a-manifest", b'{"repositories": ' + b"[" * 900 + b"]" * 900 + b"}"),
            ("not-utf8", b"\xff\xfe{}"),
            ("utf16", "{}".encode("utf-16")),
            ("not-json", b"this is not json"),
            ("empty", b""),
            ("list", b"[]"),
            ("number", b"3"),
            ("string", b'"manifest"'),
            ("null", b"null"),
            ("directory", None),
            ("missing", False),
        ],
    )
    def test_a_manifest_that_cannot_be_used_ends_in_the_tools_own_error(
        self,
        tmp_path: Path,
        capsys: pytest.CaptureFixture[str],
        command: str,
        name: str,
        content: bytes | bool | None,
    ) -> None:
        meta, sample = label.draw([], seed="s", size=5)
        labels = tmp_path / "labels.jsonl"
        labels.write_text(label.render_labels(meta, sample), encoding="utf-8")
        manifest = tmp_path / name
        if content is None:
            manifest.mkdir()
        elif content is not False:
            manifest.write_bytes(content)
        arguments = [command, str(labels), "--manifest", str(manifest)]
        assert label.main([*arguments, "--cache", str(tmp_path / "cache")]) == 2
        assert capsys.readouterr().err.startswith("error: ")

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
        iam = result["strata"]["role"]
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
                + [resource_threat(100 + n) for n in range(10)]
            )
        )
        meta, sample = label.draw(population, seed="s", size=20)
        values = {"resource": "true", "role": "false"}
        done = labelled(sample, [values[record["stratum"]] for record in sample])
        result = label.estimate(meta, done, population)
        assert result["strata"]["resource"]["census"] is True
        assert result["all_strata"]["precision"]["value"] == pytest.approx(0.1)

    def test_no_overall_figure_when_a_stratum_has_no_decided_finding(self) -> None:
        # the reviewer's case: 5000 path findings all cannot_tell, 60 iam findings all true
        threats = [path_threat(n) for n in range(5000)] + [threat(10_000 + n) for n in range(60)]
        population = label.findings(results(threats))
        meta, sample = label.draw(population, seed="s", size=50)
        values = {"path": "cannot_tell", "role": "true"}
        done = labelled(sample, [values[record["stratum"]] for record in sample])
        result = label.estimate(meta, done, population)
        assert "all_strata" not in result
        assert "path" in result["all_strata_refused"]
        text = label.render_estimate(result)
        assert "weighted by population" not in text and "1.000 [0.929" not in text
        assert "no figure for all strata" in text
        # the path stratum still shows its conservative figure: nothing was shown true
        assert result["strata"]["path"]["conservative"]["value"] == 0.0
        assert result["strata"]["role"]["precision"]["value"] == 1.0

    def test_one_decided_label_in_a_stratum_gives_no_overall_figure(self) -> None:
        # the reviewer's case: one path finding decided true and 49 cannot_tell, 60 iam true
        threats = [path_threat(n) for n in range(50)] + [threat(10_000 + n) for n in range(60)]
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
        header = text.splitlines()[0]
        path_row, iam_row = (
            next(line for line in text.splitlines() if line.startswith(f"{stratum:10}"))
            for stratum in ("path", "role")
        )
        assert "decided" in header
        assert path_row.split()[6:8] == ["49", "1"] and iam_row.split()[6:8] == ["0", "50"]

    @pytest.mark.parametrize(("decided", "given"), [(19, False), (20, True)])
    def test_the_overall_figure_needs_the_minimum_of_decided_labels(
        self, decided: int, given: bool
    ) -> None:
        threats = [path_threat(n) for n in range(50)] + [threat(10_000 + n) for n in range(60)]
        population = label.findings(results(threats))
        meta, sample = label.draw(population, seed="s", size=50)
        paths = [record["key"] for record in sample if record["stratum"] == "path"]
        chosen = set(paths[:decided])
        done = labelled(
            sample,
            [
                "true" if record["stratum"] == "role" or record["key"] in chosen else "cannot_tell"
                for record in sample
            ],
        )
        result = label.estimate(meta, done, population)
        assert ("all_strata" in result) is given
        if given:
            assert result["all_strata"]["decided"] == 70
            assert "from 70 decided findings" in label.render_estimate(result)

    def test_a_small_stratum_decided_in_full_allows_the_overall_figure(self) -> None:
        threats = [path_threat(n) for n in range(3)] + [threat(10_000 + n) for n in range(60)]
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


class TestCensus:
    """A stratum drawn whole has the exact share and no sampling interval."""

    @staticmethod
    def spread(count: int, repositories: int) -> list[dict[str, Any]]:
        found = []
        for index in range(repositories):
            entry = results(
                [threat(index * 1000 + n) for n in range(count // repositories)]
                + ([threat(900_000 + n) for n in range(count % repositories)] if index == 0 else [])
            )[0]
            entry["repository"] = f"awslabs/repo-{index}"
            found.append(entry)
        return label.findings(found)

    def test_a_stratum_smaller_than_the_sample_gives_the_exact_share_without_a_sampling_interval(
        self,
    ) -> None:
        population = self.spread(30, repositories=10)
        meta, sample = label.draw(population, seed="s", size=50)
        assert meta["strata"]["role"] == {"population": 30, "sampled": 30}
        values = ["true"] * 18 + ["false"] * 6 + ["cannot_tell"] * 6
        entry = label.estimate(meta, labelled(sample, values), population)["strata"]["role"]
        assert entry["census"] is True
        assert (entry["decided"], entry["sampled"], entry["population"]) == (24, 30, 30)
        assert entry["precision"]["value"] == pytest.approx(18 / 24)
        assert entry["conservative"]["value"] == pytest.approx(18 / 30)
        for figure in ("precision", "conservative"):
            assert "wilson_95" not in entry[figure]
            assert entry[figure]["interval_95"] == entry[figure]["cluster_bootstrap_95"]
        # the clustering by repository still applies and is still stated
        assert entry["repositories"] == 10 and "cluster_bootstrap_95" in entry["precision"]

    def test_a_census_from_one_repository_still_warns_and_says_how_it_is_stated(self) -> None:
        population = self.spread(30, repositories=1)
        meta, sample = label.draw(population, seed="s", size=50)
        result = label.estimate(meta, labelled(sample, ["true"] * 30), population)
        entry = result["strata"]["role"]
        assert entry["precision"]["value"] == 1.0
        assert "from 1 repository:" in entry["warning"]
        text = label.render_estimate(result)
        assert "role: all 30 findings were labelled" in text
        assert "exact share among the decided labels" in text
        assert "clustering by repository alone, because nothing was sampled" in text
        assert "warning, role: " in text

    def test_a_stratum_of_exactly_the_sample_size_is_a_census_and_one_more_is_not(self) -> None:
        for count, census in ((50, True), (51, False)):
            population = self.spread(count, repositories=10)
            meta, sample = label.draw(population, seed="s", size=50)
            done = labelled(sample, ["true"] * 40 + ["false"] * 10)
            result = label.estimate(meta, done, population)
            entry = result["strata"]["role"]
            assert entry["census"] is census
            assert ("wilson_95" in entry["precision"]) is (not census)
            assert ("wilson_95" in entry["conservative"]) is (not census)
            assert entry["precision"]["value"] == pytest.approx(0.8)
            assert ("all 50 findings were labelled" in label.render_estimate(result)) is census

    def test_a_stratum_of_more_than_fifty_findings_is_a_census_at_a_size_at_least_as_large(
        self,
    ) -> None:
        population = self.spread(60, repositories=10)
        for size, census in ((60, True), (80, True), (59, False)):
            meta, sample = label.draw(population, seed="s", size=size)
            assert meta["strata"]["role"]["sampled"] == min(60, size)
            done = labelled(sample, ["true"] * (len(sample) - 12) + ["false"] * 12)
            result = label.estimate(meta, done, population)
            entry = result["strata"]["role"]
            assert entry["census"] is census
            for figure in ("precision", "conservative"):
                assert ("wilson_95" in entry[figure]) is (not census)
                assert "cluster_bootstrap_95" in entry[figure]
            if census:
                assert entry["precision"]["value"] == pytest.approx(48 / 60)
                assert "all 60 findings were labelled" in label.render_estimate(result)
                for figure in ("precision", "conservative"):
                    assert entry[figure]["interval_95"] == entry[figure]["cluster_bootstrap_95"]

    def test_the_overall_figure_uses_the_interval_of_a_census_stratum_as_it_is(self) -> None:
        small = self.spread(20, repositories=5)
        large = [
            {**record, "stratum": "resource", "key": record["key"] + "x"}
            for record in self.spread(80, repositories=8)
        ]
        population = small + large
        meta, sample = label.draw(population, seed="s", size=50)
        done = labelled(sample, ["true"] * len(sample))
        result = label.estimate(meta, done, population)
        census = result["strata"]["role"]["precision"]["interval_95"]
        sampled = result["strata"]["resource"]["precision"]["interval_95"]
        assert result["strata"]["role"]["census"] and not result["strata"]["resource"]["census"]
        combined = result["all_strata"]["precision"]["interval_95"]
        assert combined[0] == pytest.approx(0.2 * census[0] + 0.8 * sampled[0])
        assert combined[1] == pytest.approx(0.2 * census[1] + 0.8 * sampled[1])


class TestOutside:
    """What lies outside every stratum is counted, printed and explained."""

    @staticmethod
    def patch_scan(monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(label, "load_results", lambda manifest, cache: real_shaped_results())

    def test_sample_prints_all_for_a_whole_stratum_and_counts_what_is_outside(
        self,
        tmp_path: Path,
        capsys: pytest.CaptureFixture[str],
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        self.patch_scan(monkeypatch)
        output = tmp_path / "labels.jsonl"
        assert label.main(["sample", "--output", str(output)]) == 0
        lines = capsys.readouterr().out.splitlines()
        assert lines[0] == "path       all 50 findings"
        assert lines[1] == "unscoped    50 of 415 findings"
        assert lines[2] == "role         0 of 0 findings"
        assert lines[3] == "resource     0 of 0 findings"
        assert lines[4].startswith("100 findings to label in ")
        assert lines[5] == "outside every stratum, so in no precision figure: 207 findings"
        assert lines[6].startswith("  15 role not evaluable: ")
        assert "claims no defect" in lines[6]
        assert lines[7].startswith("  192 empty rule id: ")
        assert "older feature" in lines[7] and "does not assess" in lines[7]
        assert lines[8].startswith("  0 other rule: ")
        meta, _ = label.read_labels(output)
        assert meta["outside"] == {"role not evaluable": 15, "empty rule id": 192, "other rule": 0}

    def test_estimate_prints_the_same_counts_and_check_refuses_a_file_that_states_others(
        self,
        tmp_path: Path,
        capsys: pytest.CaptureFixture[str],
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        self.patch_scan(monkeypatch)
        scan = real_shaped_results()
        population = label.findings(scan)
        outside = label.outside_counts(scan)
        meta, sample = label.draw(population, seed=label.DEFAULT_SEED, size=50, outside=outside)
        path = tmp_path / "labels.jsonl"
        path.write_text(
            label.render_labels(meta, labelled(sample, ["true"] * len(sample))), encoding="utf-8"
        )
        assert label.main(["estimate", str(path)]) == 0
        text = capsys.readouterr().out
        assert "outside every stratum, so in no precision figure: 207 findings" in text
        assert "15 role not evaluable" in text and "192 empty rule id" in text
        assert label.main(["check", str(path)]) == 0
        capsys.readouterr()
        wrong = {**meta, "outside": {**outside, "empty rule id": 191}}
        path.write_text(
            label.render_labels(wrong, labelled(sample, ["true"] * len(sample))), encoding="utf-8"
        )
        assert label.main(["check", str(path)]) == 1
        assert "counts outside the strata" in capsys.readouterr().out


class TestRender:
    """What the printed estimate says, and where it says it."""

    @staticmethod
    def one_repository_population() -> list[dict[str, Any]]:
        threats = (
            [path_threat(n) for n in range(50)]
            + [resource_threat(1000 + n) for n in range(50)]
            + [threat(2000 + n) for n in range(50)]
        )
        return label.findings(results(threats))

    def test_a_one_repository_warning_stands_under_its_line_and_under_the_overall_line(
        self,
    ) -> None:
        # the reviewer's case: 20 decided true labels per stratum, all from one repository,
        # and 30 cannot_tell
        population = self.one_repository_population()
        meta, sample = label.draw(population, seed="s", size=50)
        seen = {name: 0 for name in label.STRATA}
        values = []
        for record in sample:
            seen[record["stratum"]] += 1
            values.append("true" if seen[record["stratum"]] <= 20 else "cannot_tell")
        result = label.estimate(meta, labelled(sample, values), population)
        assert result["all_strata"]["decided"] == 60
        lines = label.render_estimate(result).splitlines()
        for stratum in ("path", "role", "resource"):
            row = next(i for i, line in enumerate(lines) if line.startswith(f"{stratum:10}"))
            assert lines[row + 1].startswith(f"  warning, {stratum}: ")
            assert "from 1 repository" in lines[row + 1]
        overall = next(i for i, line in enumerate(lines) if line.startswith("all strata, "))
        assert "precision 1.000" in lines[overall]
        assert lines[overall + 1].startswith("  warning: ")
        assert "path, role, resource" in lines[overall + 1]
        # the warnings are not repeated below the figures
        assert sum("from 1 repository" in line for line in lines) == 3

    def test_the_warning_counts_the_repositories_of_the_decided_findings(self) -> None:
        # 20 decided true findings from one repository, and 30 cannot_tell findings from
        # 30 other repositories: 31 repositories in the stratum, one behind the figure
        found = []
        for index in range(31):
            count = 20 if index == 0 else 1
            entry = results([threat(index * 1000 + n) for n in range(count)])[0]
            entry["repository"] = f"awslabs/repo-{index}"
            found.append(entry)
        population = label.findings(found)
        meta, sample = label.draw(population, seed="s", size=50)
        done = labelled(
            sample,
            ["true" if r["repository"] == "awslabs/repo-0" else "cannot_tell" for r in sample],
        )
        result = label.estimate(meta, done, population)
        iam = result["strata"]["role"]
        assert (iam["decided"], iam["repositories"], iam["decided_repositories"]) == (20, 31, 1)
        assert "from 1 repository:" in iam["warning"] and "decided" in iam["warning"]
        lines = label.render_estimate(result).splitlines()
        row = next(i for i, line in enumerate(lines) if line.startswith("role "))
        assert lines[row + 1].startswith("  warning, role: the decided findings come from 1 repos")
        # the resource stratum is empty and prints its line after role
        assert lines[row + 2].startswith("resource ")
        assert lines[row + 3].startswith("all strata, ") and "warning" in lines[row + 4]

    def test_no_warning_stands_under_the_lines_of_a_stratum_from_many_repositories(self) -> None:
        population = TestClusters.spread(repositories=10, per=5, true_in=10)
        meta, sample = label.draw(population, seed="s", size=50)
        done = labelled(sample, ["true"] * len(sample))
        result = label.estimate(meta, done, population)
        assert result["strata"]["role"]["repositories"] == 10
        assert "warning" not in result["strata"]["role"]
        text = label.render_estimate(result)
        assert "warning" not in text
        assert "all strata, " in text

    def test_the_overall_figure_says_that_it_stands_for_no_single_stratum(self) -> None:
        # the reviewer's case: iam at population 20000, all true; path at 30, half wrong
        threats = [path_threat(n) for n in range(30)] + [threat(10_000 + n) for n in range(20_000)]
        population = label.findings(results(threats))
        meta, sample = label.draw(population, seed="s", size=50)
        seen = 0
        values = []
        for record in sample:
            if record["stratum"] == "path":
                seen += 1
                values.append("true" if seen % 2 else "false")
            else:
                values.append("true")
        result = label.estimate(meta, labelled(sample, values), population)
        # the arithmetic is the population-weighted one, unchanged
        assert result["all_strata"]["precision"]["value"] == pytest.approx(0.999, abs=5e-4)
        assert result["strata"]["path"]["precision"]["value"] == pytest.approx(0.5)
        lines = label.render_estimate(result).splitlines()
        rows = {
            stratum: next(i for i, line in enumerate(lines) if line.startswith(f"{stratum:10}"))
            for stratum in label.STRATA
        }
        overall = next(i for i, line in enumerate(lines) if line.startswith("all strata, "))
        # per-stratum lines first
        assert max(rows.values()) < overall
        assert "weighted by population" in lines[overall]
        assert "stands for no single stratum" in lines[overall]

    def test_the_rubric_says_the_same_and_names_the_path_stratum_figure(self) -> None:
        rubric = (CORPUS_DIR / "LABELLING.md").read_text(encoding="utf-8")
        assert "stands for no single stratum" in rubric
        assert "figure for the `path` stratum is the one to quote" in rubric
        assert "20000" in rubric and "0.999" in rubric


class TestLegend:
    def test_the_legend_says_that_a_stratum_drawn_whole_has_no_wilson_interval(self) -> None:
        population = TestCensus.spread(30, repositories=3)
        meta, sample = label.draw(population, seed="s", size=50)
        result = label.estimate(meta, labelled(sample, ["true"] * 30), population)
        text = label.render_estimate(result)
        assert (
            "a cluster bootstrap over repositories, except for a stratum drawn whole, "
            "whose interval is the cluster bootstrap alone." in text
        )
        rubric = (CORPUS_DIR / "LABELLING.md").read_text(encoding="utf-8")
        assert "except in a stratum drawn whole" in rubric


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
        iam = label.estimate(meta, labelled(sample, values), population)["strata"]["role"]
        assert iam["decided"] == 75 and iam["repositories"] == 25
        # the repositories enter in draw order, so the interval is not the one above
        assert iam["precision"]["cluster_bootstrap_95"] == pytest.approx(
            [23 / 79, 33 / 58], abs=1e-12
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
        # 100 findings, so 50 of them are a sample and the Wilson interval applies
        population = self.spread(repositories=10, per=10, true_in=7)
        meta, sample = label.draw(population, seed="s", size=50)
        values = [
            "true" if int(record["repository"].rsplit("-", 1)[1]) < 7 else "false"
            for record in sample
        ]
        done = labelled(sample, values)
        iam = label.estimate(meta, done, population)["strata"]["role"]["precision"]
        assert iam["value"] == pytest.approx(values.count("true") / 50)
        wilson, bootstrap = iam["wilson_95"], iam["cluster_bootstrap_95"]
        assert bootstrap[1] - bootstrap[0] > wilson[1] - wilson[0]
        assert iam["interval_95"] == [min(wilson[0], bootstrap[0]), max(wilson[1], bootstrap[1])]

    def test_when_every_finding_agrees_the_wilson_interval_still_bounds_it(self) -> None:
        population = self.spread(repositories=3, per=20, true_in=3)
        assert len(population) > 50
        meta, sample = label.draw(population, seed="s", size=50)
        done = labelled(sample, ["true"] * len(sample))
        iam = label.estimate(meta, done, population)["strata"]["role"]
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
        assert (
            f"first `--size` findings in that order, {label.DEFAULT_SIZE} by default" in self.text
        )
        for name in (*label.LABELS, *label.STRATA):
            assert f"`{name}`" in self.text
        assert "Wilson score interval" in self.text
        assert "cluster bootstrap" in self.text
        assert f"{label.BOOTSTRAP_REPLICATES} replicates" in self.text

    def test_the_rubric_counts_drawn_findings_and_its_cap_follows_the_size(self) -> None:
        assert "50 decided" not in self.text
        assert "At most 150 findings are labelled in all." not in self.text
        size = label.DEFAULT_SIZE
        assert f"four times the size per stratum: {4 * size} at the default size" in self.text

    def test_the_rubric_says_what_the_numbers_support(self) -> None:
        assert "## What the numbers support" in self.text
        assert "documentation account" in self.text

    def test_the_rubric_describes_the_strata_the_script_uses_and_what_is_outside(self) -> None:
        for prefix in ("AGENTCORE_PATH_", "AGENTCORE_UNSCOPED_", "AGENTCORE_ROLE_"):
            assert f"`{prefix}`" in self.text
        for rule in (
            "AGENTCORE_ROLE_NOT_EVALUABLE",
            "IAM_WILDCARD_ACTION",
            "IAM_OVERPERMISSIVE_ROLE",
        ):
            assert f"`{rule}`" in self.text
        for kind in label.OUTSIDE_KINDS:
            assert f"`{kind}`" in self.text
        assert "outside every stratum, and so outside every precision figure" in self.text
        assert 'the output says "all N" for it' in self.text
        assert "there is no interval from sampling" in self.text
        assert "What each figure may be quoted for" in self.text
        # the strata of the first design are gone
        for old in (
            "`agentcore`",
            "`iam`",
            "three strata",
            "every finding whose `source` is `path`",
        ):
            assert old not in self.text

    def test_rubric_and_readme_state_the_census_rule_the_code_has(self) -> None:
        rubric = (CORPUS_DIR / "LABELLING.md").read_text(encoding="utf-8")
        readme = (CORPUS_DIR / "README.md").read_text(encoding="utf-8")
        assert "at most `--size` findings" in rubric
        assert "at most that many findings is drawn whole" in readme
        rubric_lines = rubric.splitlines()
        assert (
            "  A size at least as large as the largest stratum makes every stratum a census."
            in rubric_lines
        )
        assert (
            "(a census: the stratum has at most `--size` findings,"
            " so every finding of it was labelled)"
        ) in rubric
        assert (
            "At the default size, up to 50 findings are drawn per stratum;"
            " how many of them are decided is known only after labelling,"
            " because `cannot_tell` findings are not decided."
        ) in rubric_lines
        assert "50 or fewer" not in rubric
        assert "50 or fewer" not in readme

    def test_the_readme_names_the_four_strata_and_what_lies_outside(self) -> None:
        readme = (CORPUS_DIR / "README.md").read_text(encoding="utf-8")
        for name in label.STRATA:
            assert f"`{name}`" in readme
        assert "lie outside every stratum, and so outside every precision figure" in readme
        assert 'marks "all N"' in readme
