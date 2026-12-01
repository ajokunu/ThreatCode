#!/usr/bin/env python3
"""Draw the findings to label by hand, and compute the precision estimate from the labels.

Usage::

    python corpus/agentcore/corpus_label.py sample --output labels.jsonl
    python corpus/agentcore/corpus_label.py check labels.jsonl
    python corpus/agentcore/corpus_label.py estimate labels.jsonl

``LABELLING.md`` is the rubric: what ``true``, ``false`` and ``cannot_tell`` mean, how
the sample is drawn and how the estimate is computed. This script is that method as
code.

``sample`` reads the result files that ``corpus_run.py`` wrote and sorts every finding
into a stratum by its rule id alone: ``path`` (``AGENTCORE_PATH_*``), ``unscoped``
(``AGENTCORE_UNSCOPED_*``), ``role`` (the other ``AGENTCORE_ROLE_*`` rules and the two
``IAM_*`` role rules) and ``resource`` (every other ``AGENTCORE_*`` rule). A finding of
none of these is outside every stratum: it is counted by kind, printed, and not
labelled. In each stratum ``sample`` takes the first ``--size`` findings in the order of
the SHA-256 of ``<seed>:<finding key>``; a stratum with at most ``--size`` findings is
drawn whole (a census). The same scan results, seed and size give the same sample on
every machine, and a larger size keeps what a smaller one drew.

``check`` and ``estimate`` draw the sample again from the scan results and refuse a
labels file that does not hold exactly that draw. ``estimate`` gives, per stratum, the
precision ``true / (true + false)`` and the conservative figure ``true / sampled``,
which counts every ``cannot_tell`` as false, each with a 95% interval that spans the
Wilson score interval and a cluster bootstrap over repositories, and the number of
decided findings beside it. For a stratum drawn whole the figure is the exact share
among the decided labels, and its interval is the cluster bootstrap alone, because
nothing was sampled. A figure for all strata together is given only when every
stratum with findings has at least ``MIN_DECIDED`` decided ones, or all of them when it
has fewer.

Standard library only. The script starts no process and opens no connection.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import random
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
# The cluster bootstrap: how many replicates, and below how many repositories in a
# stratum its interval gets a warning.
BOOTSTRAP_REPLICATES: Final = 4000
FEW_REPOSITORIES: Final = 8
# How many decided labels (true or false) every stratum with findings needs before a
# figure for all strata together is given; a stratum with fewer findings than this
# needs every one of them decided. LABELLING.md says why it is 20.
MIN_DECIDED: Final = 20

LABEL_TRUE: Final = "true"
LABEL_FALSE: Final = "false"
LABEL_CANNOT_TELL: Final = "cannot_tell"
LABELS: Final = (LABEL_TRUE, LABEL_FALSE, LABEL_CANNOT_TELL)

# The strata follow the rule families, and the family comes from the rule id alone.
STRATUM_PATH: Final = "path"
STRATUM_UNSCOPED: Final = "unscoped"
STRATUM_ROLE: Final = "role"
STRATUM_RESOURCE: Final = "resource"
STRATA: Final = (STRATUM_PATH, STRATUM_UNSCOPED, STRATUM_ROLE, STRATUM_RESOURCE)

# What lies outside every stratum, and so outside every precision figure.
OUTSIDE_NOT_EVALUABLE: Final = "role not evaluable"
OUTSIDE_NO_RULE_ID: Final = "empty rule id"
OUTSIDE_OTHER_RULE: Final = "other rule"
OUTSIDE_WHY: Final = {
    OUTSIDE_NOT_EVALUABLE: (
        "AGENTCORE_ROLE_NOT_EVALUABLE says what the scanner could not evaluate and claims no defect"
    ),
    OUTSIDE_NO_RULE_ID: (
        "findings of an older feature of the scanner (trust boundaries) that this study "
        "does not assess"
    ),
    OUTSIDE_OTHER_RULE: (
        "a rule that does not belong to this work: an older feature that this study does not assess"
    ),
}
OUTSIDE_KINDS: Final = tuple(OUTSIDE_WHY)

_PREFIX_PATH: Final = "AGENTCORE_PATH_"
_PREFIX_UNSCOPED: Final = "AGENTCORE_UNSCOPED_"
_PREFIX_ROLE: Final = "AGENTCORE_ROLE_"
_PREFIX_AGENTCORE: Final = "AGENTCORE_"
_RULE_NOT_EVALUABLE: Final = "AGENTCORE_ROLE_NOT_EVALUABLE"
# Since the port onto ThreatCode 1.0.0 these two ids are 1.0.0's rules, which read the
# role's facts its own way: a finding of theirs from a scan before the port is not the
# same claim, and is labelled again (LABELLING.md, "How the sample is drawn").
_IAM_ROLE_RULES: Final = frozenset({"IAM_WILDCARD_ACTION", "IAM_OVERPERMISSIVE_ROLE"})
_DATE: Final = re.compile(r"\d{4}-\d{2}-\d{2}")


def classify(rule_id: object) -> tuple[str | None, str]:
    """Where a finding with this rule id belongs: ``(stratum, "")`` or ``(None, kind)``.

    This is the one place that maps a rule id to a stratum, and it reads nothing but
    the rule id (a prefix, not a list of rules, so a new AgentCore rule needs no change
    here). ``kind`` is one of ``OUTSIDE_KINDS`` and says why a finding is in no stratum.
    A rule id that is not recognised is outside, with its kind named, never in a stratum
    by default.
    """
    text = rule_id if isinstance(rule_id, str) else ""
    if not text.strip():
        return None, OUTSIDE_NO_RULE_ID
    if text == _RULE_NOT_EVALUABLE:
        return None, OUTSIDE_NOT_EVALUABLE
    if text.startswith(_PREFIX_PATH):
        return STRATUM_PATH, ""
    if text.startswith(_PREFIX_UNSCOPED):
        return STRATUM_UNSCOPED, ""
    if text.startswith(_PREFIX_ROLE) or text in _IAM_ROLE_RULES:
        return STRATUM_ROLE, ""
    if text.startswith(_PREFIX_AGENTCORE):
        return STRATUM_RESOURCE, ""
    return None, OUTSIDE_OTHER_RULE


def stratum_of(threat: Mapping[str, Any]) -> str | None:
    """The stratum a finding is labelled in, or ``None`` when it is outside every stratum."""
    return classify(threat.get("rule_id"))[0]


def finding_key(result: Mapping[str, Any], scanned_input: str, threat: Mapping[str, Any]) -> str:
    """What names one finding: the pinned repository, the unit, the input, the finding id."""
    return (
        f"{result['repository']}@{str(result['commit'])[:12]}:{result['unit']}"
        f":{scanned_input}:{threat.get('id', '')}"
    )


def agent_path(threat: Mapping[str, Any]) -> object:
    """The path block of a finding: ``agent_path`` since ThreatCode 1.0.0, ``path`` in the
    reports of the scans before it."""
    found = threat.get("agent_path")
    return found if found is not None else threat.get("path")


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
                path = agent_path(threat)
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


def outside_counts(results: Iterable[Mapping[str, Any]]) -> dict[str, int]:
    """How many findings of the scan results are outside every stratum, by kind."""
    counts = dict.fromkeys(OUTSIDE_KINDS, 0)
    for result in results:
        for entry in result.get("inputs", []):
            report = entry.get("report")
            if not isinstance(report, dict):
                continue
            for threat in report.get("threats", []):
                if not isinstance(threat, dict):
                    continue
                stratum, kind = classify(threat.get("rule_id"))
                if stratum is None:
                    counts[kind] += 1
    return counts


def draw_order(seed: str, key: str) -> str:
    return hashlib.sha256(f"{seed}:{key}".encode()).hexdigest()


def draw(
    population: Sequence[Mapping[str, Any]],
    *,
    seed: str,
    size: int,
    outside: Mapping[str, int] | None = None,
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """Draw the sample: in every stratum, the first ``size`` findings in draw order.

    A stratum with at most ``size`` findings is drawn whole. ``outside`` is how many
    findings lie outside every stratum, by kind (see ``outside_counts``); it is recorded
    in the meta record and plays no part in the draw.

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
        "outside": dict(outside) if outside is not None else {},
    }
    return meta, sample


def load_results(manifest: Manifest, cache: Cache) -> list[dict[str, Any]]:
    """The result files of ``corpus_run.py``, one per unit of the manifest."""
    results = []
    for unit in manifest.units():
        path = cache.scan(unit)
        if not path.is_file():
            raise CorpusError(f"no scan result for {unit.key}: run corpus_run.py first")
        try:
            # the results echo names of downloaded repositories: made printable here too,
            # whatever version of corpus_run.py wrote them
            results.append(common.safe_json(json.loads(path.read_text(encoding="utf-8"))))
        except (OSError, ValueError, RecursionError) as error:
            raise CorpusError(f"the scan result for {unit.key} cannot be read: {error}") from error
    return results


def render_labels(meta: Mapping[str, Any], sample: Sequence[Mapping[str, Any]]) -> str:
    """A labels file: JSON Lines, the meta record first, one finding per line."""
    return "".join(json.dumps(record, ensure_ascii=False) + "\n" for record in [meta, *sample])


def write_labels(path: Path, text: str) -> None:
    """Write a labels file, or raise ``CorpusError`` when it cannot be written."""
    try:
        data = text.encode("utf-8")
        path.write_bytes(data)
    except (OSError, UnicodeEncodeError) as error:
        raise CorpusError(f"{path} cannot be written: {error}") from error


def read_labels(path: Path) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """Read a labels file and check its shape (not yet that every finding is labelled)."""
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except UnicodeDecodeError as error:
        raise CorpusError(f"{path} is not UTF-8 text: {error}") from error
    except OSError as error:
        raise CorpusError(f"{path} cannot be read: {error}") from error
    records = []
    for number, line in enumerate(lines, 1):
        if not line.strip():
            continue
        try:
            record = common.safe_json(json.loads(line))
        except (ValueError, RecursionError) as error:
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


LABELLER_FIELDS: Final = ("label", "reason", "labeller", "labelled")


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


def draw_errors(
    meta: Mapping[str, Any],
    sample: Sequence[Mapping[str, Any]],
    population: Sequence[Mapping[str, Any]],
    outside: Mapping[str, int] | None = None,
) -> list[str]:
    """Whether the labelled findings are exactly the draw from ``population``.

    The draw is made again from the scan results with the seed and size of the labels
    file. The file must hold the same findings in the same order, with the same
    fields as the script wrote them; only the labeller's four fields may differ. When
    ``outside`` is given, the file must also state the same counts outside the strata.
    """
    try:
        seed, size = str(meta["seed"]), int(meta["size_per_stratum"])
        again_meta, again = draw(population, seed=seed, size=size, outside=outside)
    except (KeyError, TypeError, ValueError, CorpusError) as error:
        return [f"the draw cannot be made again: {error}"]
    errors = []
    if meta.get("strata") != again_meta["strata"]:
        errors.append(
            f"the strata of the file {meta.get('strata')} are not those of the draw "
            f"{again_meta['strata']}: the scan results have changed, or the file was edited"
        )
    if outside is not None and meta.get("outside") != dict(outside):
        errors.append(
            f"the counts outside the strata of the file {meta.get('outside')} are not those "
            f"of the scan results {dict(outside)}"
        )
    if len(sample) != len(again):
        errors.append(f"the file holds {len(sample)} findings, the draw has {len(again)}")
    # zip stops at the shorter list on purpose: a difference in length is reported above
    for number, (held, drawn) in enumerate(zip(sample, again, strict=False), 1):
        written = {name: value for name, value in held.items() if name not in LABELLER_FIELDS}
        expected = {name: value for name, value in drawn.items() if name not in LABELLER_FIELDS}
        if written != expected:
            changed = sorted(
                name
                for name in set(written) | set(expected)
                if written.get(name) != expected.get(name)
            )
            errors.append(f"finding {number} ({drawn['key']}) differs from the draw in {changed}")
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


def cluster_bootstrap(
    clusters: Sequence[tuple[int, int]], *, seed: str, replicates: int = BOOTSTRAP_REPLICATES
) -> tuple[float, float] | None:
    """The 95% percentile interval of ``successes / trials`` when whole clusters are
    drawn again with replacement.

    ``clusters`` holds ``(successes, trials)`` per repository. Findings of one
    repository are often copies of each other; drawing repositories, not findings,
    keeps them together. A replicate with no trial is drawn again: it has no
    proportion, and counting it as 0 would pull the interval down for no reason in the
    labels. ``None`` when there is no trial at all.

    The seed fixes the replicates, so the interval is the same on every machine. Each
    cluster is drawn with ``random()``, the one method whose sequence for a seed the
    Python documentation promises to keep across versions.
    """
    if sum(trials for _, trials in clusters) == 0:
        return None
    generator = random.Random(seed)  # noqa: S311 - a draw that must repeat, not a secret
    count = len(clusters)
    values: list[float] = []
    while len(values) < replicates:
        chosen = [clusters[min(count - 1, int(generator.random() * count))] for _ in clusters]
        trials = sum(count for _, count in chosen)
        if trials:
            values.append(sum(hits for hits, _ in chosen) / trials)
    values.sort()
    low = values[int(0.025 * replicates)]
    high = values[min(replicates - 1, int(math.ceil(0.975 * replicates)) - 1)]
    return low, high


def _interval(
    successes: int,
    trials: int,
    clusters: Sequence[tuple[int, int]],
    seed: str,
    *,
    census: bool = False,
) -> Any:
    """Wilson, cluster bootstrap and the interval reported, which spans both.

    When every finding of the stratum was labelled (``census``) nothing was sampled, so
    there is no Wilson interval: the share is exact, and the interval reported is the
    cluster bootstrap over repositories alone.
    """
    if census:
        point = successes / trials
        low, high = cluster_bootstrap(clusters, seed=seed) or (point, point)
        return {"cluster_bootstrap_95": [low, high], "interval_95": [low, high]}
    wilson = wilson_interval(successes, trials)
    bootstrap = cluster_bootstrap(clusters, seed=seed) or wilson
    return {
        "wilson_95": list(wilson),
        "cluster_bootstrap_95": list(bootstrap),
        "interval_95": [min(wilson[0], bootstrap[0]), max(wilson[1], bootstrap[1])],
    }


def estimate(
    meta: Mapping[str, Any],
    sample: Sequence[Mapping[str, Any]],
    population: Sequence[Mapping[str, Any]],
    outside: Mapping[str, int] | None = None,
) -> dict[str, Any]:
    """The precision estimate per stratum and, when every stratum has one, for all
    strata together.

    For every stratum two figures are given: ``precision`` leaves ``cannot_tell`` out,
    and ``conservative`` counts every ``cannot_tell`` as false, which bounds the
    precision from below. Each has the Wilson interval, the cluster bootstrap interval
    over repositories, and the interval reported, which spans both. A stratum drawn whole
    (``census``) has the exact share and the cluster bootstrap interval only: nothing was
    sampled, so there is no sampling interval, and the clustering by repository still
    applies.

    Raises:
        CorpusError: when a finding is not labelled, labelled incompletely, or when the
            labelled findings are not exactly the draw from ``population``.
    """
    errors = label_errors(meta, sample) + draw_errors(meta, sample, population, outside)
    if errors:
        raise CorpusError("the labels cannot be used:\n  " + "\n  ".join(errors[:20]))
    seed = str(meta["seed"])
    strata: dict[str, Any] = {}
    for stratum in STRATA:
        counts = meta["strata"].get(stratum, {"population": 0, "sampled": 0})
        records = [record for record in sample if record["stratum"] == stratum]
        labels = [record["label"] for record in records]
        true, false = labels.count(LABEL_TRUE), labels.count(LABEL_FALSE)
        cannot_tell = labels.count(LABEL_CANNOT_TELL)
        by_repository: dict[str, list[str]] = {}
        for record in records:
            by_repository.setdefault(str(record["repository"]), []).append(record["label"])
        entry: dict[str, Any] = {
            "population": counts["population"],
            "sampled": len(labels),
            "repositories": len(by_repository),
            "true": true,
            "false": false,
            "cannot_tell": cannot_tell,
            "decided": true + false,
            "census": counts["population"] == len(labels),
        }
        census = bool(entry["census"])
        decided = true + false
        if decided:
            clusters = [
                (found.count(LABEL_TRUE), found.count(LABEL_TRUE) + found.count(LABEL_FALSE))
                for found in by_repository.values()
            ]
            entry["precision"] = {
                "value": true / decided,
                **_interval(true, decided, clusters, f"{seed}:{stratum}:precision", census=census),
            }
        if labels:
            clusters = [(found.count(LABEL_TRUE), len(found)) for found in by_repository.values()]
            entry["conservative"] = {
                "value": true / len(labels),
                **_interval(
                    true, len(labels), clusters, f"{seed}:{stratum}:conservative", census=census
                ),
            }
            entry["if_cannot_tell_were_true"] = (true + cannot_tell) / len(labels)
        # The precision is computed from the decided findings, so the warning counts the
        # repositories of those; a stratum with none decided has only the conservative
        # figure, and the warning counts the repositories of all its labelled findings.
        decided_repositories = len(
            {
                str(record["repository"])
                for record in records
                if record["label"] in (LABEL_TRUE, LABEL_FALSE)
            }
        )
        entry["decided_repositories"] = decided_repositories
        if labels:
            count = decided_repositories if decided else len(by_repository)
            if count < FEW_REPOSITORIES:
                entry["warning"] = (
                    f"the {'decided ' if decided else ''}findings come from {count} "
                    f"{'repository' if count == 1 else 'repositories'}"
                    ": the interval says little about samples beyond them"
                )
        strata[stratum] = entry
    result: dict[str, Any] = {
        "seed": meta["seed"],
        "strata": strata,
        "outside": dict(meta.get("outside") or {}),
    }
    populated = {name: entry for name, entry in strata.items() if entry["population"]}
    short = sorted(
        name
        for name, entry in populated.items()
        if entry["decided"] < min(MIN_DECIDED, entry["population"])
    )
    if not populated:
        result["all_strata_refused"] = "no stratum has a finding"
    elif short:
        result["all_strata_refused"] = (
            f"stratum {', '.join(short)} has fewer than {MIN_DECIDED} decided findings "
            f"({', '.join(str(populated[name]['decided']) for name in short)}), so no figure "
            "for all strata together is given"
        )
    else:
        total = sum(entry["population"] for entry in populated.values())
        combined: dict[str, Any] = {
            "weighted_by": "stratum population",
            "decided": sum(entry["decided"] for entry in populated.values()),
            "sampled": sum(entry["sampled"] for entry in populated.values()),
        }
        for figure in ("precision", "conservative"):
            value = low = high = 0.0
            for entry in populated.values():
                weight = entry["population"] / total
                value += weight * entry[figure]["value"]
                low += weight * entry[figure]["interval_95"][0]
                high += weight * entry[figure]["interval_95"][1]
            combined[figure] = {"value": value, "interval_95": [low, high]}
        result["all_strata"] = combined
    return result


def _figure(found: Mapping[str, Any] | None) -> str:
    if not found:
        return f"{'-':>7}  {'':16}"
    low, high = found["interval_95"]
    return f"{found['value']:>7.3f}  [{low:.3f}, {high:.3f}]"


def outside_lines(outside: Mapping[str, int]) -> list[str]:
    """Say how many findings lie outside every stratum, by kind, and why they are not measured."""
    if not outside:
        return []
    lines = [f"outside every stratum, so in no precision figure: {sum(outside.values())} findings"]
    lines += [f"  {outside.get(kind, 0)} {kind}: {OUTSIDE_WHY[kind]}" for kind in OUTSIDE_KINDS]
    return lines


def render_estimate(result: Mapping[str, Any]) -> str:
    lines = [
        f"{'stratum':10}{'population':>11}{'sampled':>8}{'repos':>6}{'true':>6}{'false':>6}"
        f"{'cannot tell':>12}{'decided':>8}  {'precision, 95% interval':>25}  "
        f"{'conservative, 95% interval':>26}"
    ]
    notes = []
    for stratum, entry in result["strata"].items():
        precision = _figure(entry.get("precision"))
        if "precision" not in entry and entry["sampled"]:
            notes.append(f"{stratum}: no finding was decided, so it has no precision")
        lines.append(
            f"{stratum:10}{entry['population']:>11}{entry['sampled']:>8}{entry['repositories']:>6}"
            f"{entry['true']:>6}{entry['false']:>6}{entry['cannot_tell']:>12}"
            f"{entry['decided']:>8}  "
            f"{precision:>25}  {_figure(entry.get('conservative')):>26}"
        )
        if "warning" in entry:
            # directly under the line it limits
            lines.append(f"  warning, {stratum}: {entry['warning']}")
        if entry["population"] and entry["census"]:
            notes.append(
                f"{stratum}: all {entry['population']} findings were labelled, so the "
                "precision is the exact share among the decided labels; its interval comes "
                "from the clustering by repository alone, because nothing was sampled"
            )
    overall = result.get("all_strata")
    if overall:
        lines.append(
            "all strata, weighted by population, so it stands for no single stratum: precision "
            + _figure(overall["precision"]).strip()
            + f" from {overall['decided']} decided findings, conservative "
            + _figure(overall["conservative"]).strip()
            + f" from {overall['sampled']} labelled"
        )
        warned = [
            name
            for name, entry in result["strata"].items()
            if entry["population"] and "warning" in entry
        ]
        if warned:
            lines.append(
                f"  warning: the warning under {', '.join(warned)} above limits this figure too"
            )
    else:
        lines.append("all strata: " + str(result.get("all_strata_refused", "no figure")))
    lines += [
        "precision leaves cannot_tell out; conservative counts every cannot_tell as false.",
        f"A figure for all strata needs {MIN_DECIDED} decided findings in every stratum "
        "(all of them in a smaller one).",
        "Each interval spans the Wilson interval and a cluster bootstrap over repositories, "
        "except for a stratum drawn whole, whose interval is the cluster bootstrap alone.",
        *notes,
        *outside_lines(result.get("outside") or {}),
    ]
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
        command.add_argument("--manifest", type=Path, default=common.MANIFEST_PATH)
        command.add_argument("--cache", help=f"cache directory (default: {common.DEFAULT_CACHE})")
    arguments = parser.parse_args(argv)

    try:
        if arguments.command == "sample":
            if arguments.output.exists() and not arguments.force:
                raise CorpusError(f"{arguments.output} exists: labels are not overwritten")
            manifest = common.load_manifest(arguments.manifest)
            cache = common.cache_from(arguments.cache)
            loaded = load_results(manifest, cache)
            population = findings(loaded)
            outside = outside_counts(loaded)
            meta, drawn = draw(
                population, seed=arguments.seed, size=arguments.size, outside=outside
            )
            write_labels(arguments.output, render_labels(meta, drawn))
            for stratum, counts in meta["strata"].items():
                if counts["population"] and counts["sampled"] == counts["population"]:
                    print(f"{stratum:10} all {counts['population']} findings")
                else:
                    print(f"{stratum:10} {counts['sampled']:>3} of {counts['population']} findings")
            print(f"{len(drawn)} findings to label in {arguments.output}")
            print("\n".join(outside_lines(outside)))
            return 0
        meta, drawn = read_labels(arguments.labels)
        manifest = common.load_manifest(arguments.manifest)
        loaded = load_results(manifest, common.cache_from(arguments.cache))
        population = findings(loaded)
        outside = outside_counts(loaded)
        if arguments.command == "check":
            errors = label_errors(meta, drawn) + draw_errors(meta, drawn, population, outside)
            for error in errors:
                print(error)
            print(f"{len(drawn)} findings, {len(errors)} problems")
            return 1 if errors else 0
        print(render_estimate(estimate(meta, drawn, population, outside)))
    except CorpusError as error:
        print(f"error: {error}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
