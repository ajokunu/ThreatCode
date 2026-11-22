#!/usr/bin/env python3
"""Draw the findings to label by hand, and compute the precision estimate from the labels.

Usage::

    python corpus/agentcore/corpus_label.py sample --output labels.jsonl
    python corpus/agentcore/corpus_label.py check labels.jsonl
    python corpus/agentcore/corpus_label.py estimate labels.jsonl

``LABELLING.md`` is the rubric: what ``true``, ``false`` and ``cannot_tell`` mean, how
the sample is drawn and how the estimate is computed. This script is that method as
code.

``sample`` reads the result files that ``corpus_run.py`` wrote, sorts every finding
into a stratum (``path``, ``agentcore``, ``iam``; other findings are counted and not
labelled), and in each stratum takes the first ``--size`` findings in the order of the
SHA-256 of ``<seed>:<finding key>``. The same scan results, seed and size give the
same sample on every machine, and a larger size keeps what a smaller one drew.

``estimate`` gives, per stratum, the precision ``true / (true + false)`` with its
95% Wilson score interval, and the range the precision could take if every
``cannot_tell`` were ``false`` or ``true``.

Standard library only. The script starts no process and opens no connection.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import re
import sys
from collections.abc import Iterable, Mapping, Sequence
from pathlib import Path
from typing import Any, Final

import corpus_common as common
from corpus_common import Cache, CorpusError, Manifest

FORMAT: Final = "threatcode-corpus-labels"
FORMAT_VERSION: Final = 1
DEFAULT_SEED: Final = "20261122"
DEFAULT_SIZE: Final = 50
# z for a two-sided 95% interval
Z_95: Final = 1.959963984540054

LABEL_TRUE: Final = "true"
LABEL_FALSE: Final = "false"
LABEL_CANNOT_TELL: Final = "cannot_tell"
LABELS: Final = (LABEL_TRUE, LABEL_FALSE, LABEL_CANNOT_TELL)

STRATUM_PATH: Final = "path"
STRATUM_AGENTCORE: Final = "agentcore"
STRATUM_IAM: Final = "iam"
STRATA: Final = (STRATUM_PATH, STRATUM_AGENTCORE, STRATUM_IAM)

_IAM_TYPE: Final = re.compile(r"^aws_iam_|^AWS::IAM::")
_DATE: Final = re.compile(r"\d{4}-\d{2}-\d{2}")


def stratum_of(threat: Mapping[str, Any]) -> str | None:
    """The stratum a finding is labelled in, or ``None`` when it is not labelled.

    A path finding is in ``path`` whatever it is about. Any other finding on an
    AgentCore resource type is in ``agentcore``, and any other finding on an IAM
    resource type in ``iam``.
    """
    resource_type = str(threat.get("resource_type", ""))
    if threat.get("source") == "path":
        return STRATUM_PATH
    if "bedrockagentcore" in resource_type.lower():
        return STRATUM_AGENTCORE
    if _IAM_TYPE.search(resource_type):
        return STRATUM_IAM
    return None


def finding_key(result: Mapping[str, Any], scanned_input: str, threat: Mapping[str, Any]) -> str:
    """What names one finding: the pinned repository, the unit, the input, the finding id."""
    return (
        f"{result['repository']}@{str(result['commit'])[:12]}:{result['unit']}"
        f":{scanned_input}:{threat.get('id', '')}"
    )


def findings(results: Iterable[Mapping[str, Any]]) -> list[dict[str, Any]]:
    """Every finding of the scan results that falls in a stratum, as a label record."""
    found = []
    for result in results:
        for entry in result.get("inputs", []):
            report = entry.get("report")
            if not isinstance(report, dict):
                continue
            for threat in report.get("threats", []):
                stratum = stratum_of(threat) if isinstance(threat, dict) else None
                if stratum is None:
                    continue
                path = threat.get("path")
                found.append(
                    {
                        "record": "finding",
                        "key": finding_key(result, entry["input"], threat),
                        "stratum": stratum,
                        "repository": result["repository"],
                        "commit": result["commit"],
                        "unit_path": result["path"],
                        "input": entry["input"],
                        "rule_id": threat.get("rule_id", ""),
                        "source": threat.get("source", ""),
                        "severity": threat.get("severity", ""),
                        "certainty": path.get("certainty", "") if isinstance(path, dict) else "",
                        "resource_type": threat.get("resource_type", ""),
                        "resource_address": threat.get("resource_address", ""),
                        "title": threat.get("title", ""),
                        "label": None,
                        "reason": "",
                        "labeller": "",
                        "labelled": "",
                    }
                )
    return found


def draw_order(seed: str, key: str) -> str:
    return hashlib.sha256(f"{seed}:{key}".encode()).hexdigest()


def draw(
    population: Sequence[Mapping[str, Any]], *, seed: str, size: int
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """Draw the sample: in every stratum, the first ``size`` findings in draw order.

    Returns the meta record and the finding records, strata in a fixed order and
    findings in draw order within a stratum.
    """
    if size < 1:
        raise CorpusError("the sample size per stratum must be at least 1")
    keys = [record["key"] for record in population]
    if len(set(keys)) != len(keys):
        raise CorpusError("two findings have the same key: the scan results are inconsistent")
    strata: dict[str, dict[str, int]] = {}
    sample: list[dict[str, Any]] = []
    for stratum in STRATA:
        members = sorted(
            (record for record in population if record["stratum"] == stratum),
            key=lambda record: draw_order(seed, record["key"]),
        )
        taken = members[:size]
        strata[stratum] = {"population": len(members), "sampled": len(taken)}
        for rank, record in enumerate(taken, 1):
            sample.append({**record, "draw": rank})
    meta = {
        "record": "meta",
        "format": FORMAT,
        "version": FORMAT_VERSION,
        "seed": seed,
        "size_per_stratum": size,
        "strata": strata,
    }
    return meta, sample


def load_results(manifest: Manifest, cache: Cache) -> list[dict[str, Any]]:
    """The result files of ``corpus_run.py``, one per unit of the manifest."""
    results = []
    for unit in manifest.units():
        path = cache.scan(unit)
        if not path.is_file():
            raise CorpusError(f"no scan result for {unit.key}: run corpus_run.py first")
        results.append(json.loads(path.read_text(encoding="utf-8")))
    return results


def render_labels(meta: Mapping[str, Any], sample: Sequence[Mapping[str, Any]]) -> str:
    """A labels file: JSON Lines, the meta record first, one finding per line."""
    return "".join(json.dumps(record, ensure_ascii=False) + "\n" for record in [meta, *sample])


def read_labels(path: Path) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """Read a labels file and check its shape (not yet that every finding is labelled)."""
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except OSError as error:
        raise CorpusError(f"{path} cannot be read: {error}") from error
    records = []
    for number, line in enumerate(lines, 1):
        if not line.strip():
            continue
        try:
            record = json.loads(line)
        except ValueError as error:
            raise CorpusError(f"{path.name} line {number} is not JSON: {error}") from error
        if not isinstance(record, dict):
            raise CorpusError(f"{path.name} line {number} is not a JSON object")
        records.append(record)
    if not records or records[0].get("record") != "meta" or records[0].get("format") != FORMAT:
        raise CorpusError(f"{path.name} does not start with a {FORMAT} meta record")
    if records[0].get("version") != FORMAT_VERSION:
        raise CorpusError(f"{path.name} has format version {records[0].get('version')!r}")
    sample = records[1:]
    for record in sample:
        if record.get("record") != "finding" or record.get("stratum") not in STRATA:
            raise CorpusError(f"{path.name} holds a record that is not a finding of a stratum")
    keys = [record.get("key") for record in sample]
    if len(set(keys)) != len(keys):
        raise CorpusError(f"{path.name} holds the same finding twice")
    return records[0], sample


def label_errors(meta: Mapping[str, Any], sample: Sequence[Mapping[str, Any]]) -> list[str]:
    """What keeps a labels file from being complete: one line per problem."""
    errors = []
    for record in sample:
        where = f"{record.get('key')}"
        if record.get("label") not in LABELS:
            errors.append(f"{where}: label is {record.get('label')!r}, not one of {list(LABELS)}")
        if not str(record.get("reason", "")).strip():
            errors.append(f"{where}: no reason given")
        if not str(record.get("labeller", "")).strip():
            errors.append(f"{where}: no labeller given")
        if _DATE.fullmatch(str(record.get("labelled", ""))) is None:
            errors.append(f"{where}: labelled is not a date like 2026-11-22")
    for stratum, counts in meta.get("strata", {}).items():
        present = sum(1 for record in sample if record["stratum"] == stratum)
        if present != counts.get("sampled"):
            errors.append(
                f"stratum {stratum}: the file holds {present} findings, "
                f"the sample drew {counts.get('sampled')}"
            )
    return errors


def wilson_interval(successes: int, trials: int, z: float = Z_95) -> tuple[float, float]:
    """The Wilson score interval for a proportion.

    With ``p = successes / trials``::

        centre = (p + z^2 / 2n) / (1 + z^2 / n)
        half   = z * sqrt(p (1 - p) / n + z^2 / 4n^2) / (1 + z^2 / n)

    Raises:
        ValueError: when there is no trial, or more successes than trials.
    """
    if trials < 1 or not 0 <= successes <= trials:
        raise ValueError("a proportion needs at least one trial and at most that many successes")
    p = successes / trials
    denominator = 1 + z * z / trials
    centre = (p + z * z / (2 * trials)) / denominator
    half = z * math.sqrt(p * (1 - p) / trials + z * z / (4 * trials * trials)) / denominator
    return max(0.0, centre - half), min(1.0, centre + half)


def estimate(meta: Mapping[str, Any], sample: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    """The precision estimate per stratum and for all strata together.

    Raises:
        CorpusError: when a finding is not labelled, or labelled incompletely.
    """
    errors = label_errors(meta, sample)
    if errors:
        raise CorpusError("the labels are not complete:\n  " + "\n  ".join(errors[:20]))
    strata: dict[str, Any] = {}
    weighted = {"population": 0, "precision": 0.0, "low": 0.0, "high": 0.0}
    for stratum in STRATA:
        counts = meta["strata"].get(stratum, {"population": 0, "sampled": 0})
        labels = [record["label"] for record in sample if record["stratum"] == stratum]
        true, false = labels.count(LABEL_TRUE), labels.count(LABEL_FALSE)
        cannot_tell = labels.count(LABEL_CANNOT_TELL)
        entry: dict[str, Any] = {
            "population": counts["population"],
            "sampled": len(labels),
            "true": true,
            "false": false,
            "cannot_tell": cannot_tell,
            "census": counts["population"] == len(labels),
        }
        decided = true + false
        if decided:
            low, high = wilson_interval(true, decided)
            entry.update(precision=true / decided, interval_95=[low, high])
            for name, value in (("precision", true / decided), ("low", low), ("high", high)):
                weighted[name] += counts["population"] * value
            weighted["population"] += counts["population"]
        if labels:
            entry["if_cannot_tell_were_false"] = true / len(labels)
            entry["if_cannot_tell_were_true"] = (true + cannot_tell) / len(labels)
        strata[stratum] = entry
    result: dict[str, Any] = {"seed": meta["seed"], "strata": strata}
    if weighted["population"]:
        total = weighted["population"]
        result["all_strata"] = {
            "weighted_by": "stratum population",
            "precision": weighted["precision"] / total,
            "interval_95": [weighted["low"] / total, weighted["high"] / total],
        }
    return result


def render_estimate(result: Mapping[str, Any]) -> str:
    lines = [
        f"{'stratum':10}{'population':>11}{'sampled':>9}{'true':>6}{'false':>7}"
        f"{'cannot tell':>13}{'precision':>11}  95% interval"
    ]
    for stratum, entry in result["strata"].items():
        if "precision" in entry:
            low, high = entry["interval_95"]
            tail = f"{entry['precision']:>11.3f}  [{low:.3f}, {high:.3f}]"
        else:
            tail = f"{'-':>11}  no finding was decided"
        lines.append(
            f"{stratum:10}{entry['population']:>11}{entry['sampled']:>9}{entry['true']:>6}"
            f"{entry['false']:>7}{entry['cannot_tell']:>13}{tail}"
        )
    overall = result.get("all_strata")
    if overall:
        low, high = overall["interval_95"]
        lines.append(
            f"all strata, weighted by population: {overall['precision']:.3f}  "
            f"[{low:.3f}, {high:.3f}]"
        )
    return "\n".join(lines)


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    commands = parser.add_subparsers(dest="command", required=True)
    sample = commands.add_parser("sample", help="draw the findings to label")
    sample.add_argument("--manifest", type=Path, default=common.MANIFEST_PATH)
    sample.add_argument("--cache", help=f"cache directory (default: {common.DEFAULT_CACHE})")
    sample.add_argument("--seed", default=DEFAULT_SEED)
    sample.add_argument("--size", type=int, default=DEFAULT_SIZE, help="findings per stratum")
    sample.add_argument("--output", type=Path, required=True)
    sample.add_argument("--force", action="store_true", help="replace an existing labels file")
    for name, text in (
        ("check", "say what is still missing in a labels file"),
        ("estimate", "compute the precision estimate from a complete labels file"),
    ):
        command = commands.add_parser(name, help=text)
        command.add_argument("labels", type=Path)
    arguments = parser.parse_args(argv)

    try:
        if arguments.command == "sample":
            if arguments.output.exists() and not arguments.force:
                raise CorpusError(f"{arguments.output} exists: labels are not overwritten")
            manifest = common.load_manifest(arguments.manifest)
            cache = common.cache_from(arguments.cache)
            population = findings(load_results(manifest, cache))
            meta, drawn = draw(population, seed=arguments.seed, size=arguments.size)
            arguments.output.write_text(render_labels(meta, drawn), encoding="utf-8")
            for stratum, counts in meta["strata"].items():
                print(f"{stratum:10} {counts['sampled']:>4} of {counts['population']} findings")
            print(f"{len(drawn)} findings to label in {arguments.output}")
            return 0
        meta, drawn = read_labels(arguments.labels)
        if arguments.command == "check":
            errors = label_errors(meta, drawn)
            for error in errors:
                print(error)
            print(f"{len(drawn)} findings, {len(errors)} problems")
            return 1 if errors else 0
        print(render_estimate(estimate(meta, drawn)))
    except CorpusError as error:
        print(f"error: {error}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
