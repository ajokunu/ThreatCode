#!/usr/bin/env bash
# Install a built ThreatCode wheel into a fresh virtualenv and prove it works
# outside the source checkout. Guards against packaging regressions such as a
# wheel that ships without the builtin rule files (fixed in 0.9.1) or without
# the AgentCore fact registry and AWS data snapshots.
#
# Usage: scripts/smoke_test_wheel.sh [path/to/threatcode-*.whl]
#
# Without an argument the wheel is built first, from a copy of the checkout, so
# the source tree is left untouched. Set PYTHON to choose the interpreter; the
# default is the checkout's .venv, then python3, then python.
set -euo pipefail

REPO=$(realpath "$(dirname "$0")/..")
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT

PYTHON=${PYTHON:-}
if [ -z "$PYTHON" ]; then
  for candidate in "$REPO/.venv/bin/python" python3 python; do
    if command -v "$candidate" >/dev/null 2>&1; then
      PYTHON=$candidate
      break
    fi
  done
fi
if [ -z "$PYTHON" ]; then
  echo "FAIL: no python3 or python on PATH; set PYTHON to an interpreter" >&2
  exit 1
fi

"$PYTHON" -m venv "$WORK/venv"

if [ $# -ge 1 ]; then
  WHEEL=$(realpath "$1")
else
  mkdir "$WORK/source"
  cp -R "$REPO/pyproject.toml" "$REPO/README.md" "$REPO/LICENSE" "$REPO/src" "$WORK/source/"
  rm -rf "$WORK/source/src/threatcode.egg-info"
  "$WORK/venv/bin/python" -m pip wheel --quiet --disable-pip-version-check --no-deps \
    --wheel-dir "$WORK/dist" "$WORK/source"
  WHEEL=$(ls "$WORK"/dist/threatcode-*.whl)
  echo "Built $(basename "$WHEEL") from a copy of $REPO"
fi

rule_files=$(unzip -l "$WHEEL" | grep -c 'threatcode/engine/rules/builtin/.*\.yml$' || true)
echo "Builtin rule files in wheel: $rule_files"
if [ "$rule_files" -lt 50 ]; then
  echo "FAIL: expected at least 50 builtin rule files in the wheel" >&2
  exit 1
fi

# The AgentCore data must be inside the wheel, complete and byte for byte as its manifest says.
"$WORK/venv/bin/python" - "$WHEEL" <<'PY'
import hashlib
import json
import sys
import zipfile

wheel = zipfile.ZipFile(sys.argv[1])
prefix = "threatcode/agentcore/data/"
names = {name for name in wheel.namelist() if name.startswith(prefix)}
facts = prefix + "facts.json"
manifest_name = prefix + "snapshots/manifest.json"
policy = prefix + "collector-iam-policy.json"
assert facts in names, "the wheel ships no AgentCore fact registry"
assert manifest_name in names, "the wheel ships no AgentCore snapshot manifest"
assert policy in names, "the wheel ships no IAM policy of the collector"
manifest = json.loads(wheel.read(manifest_name))
listed = {prefix + "snapshots/" + entry["path"]: entry for entry in manifest["files"]}
missing = sorted(set(listed) - names)
assert not missing, f"listed in the manifest but not in the wheel: {missing[:5]}"
extra = sorted(names - set(listed) - {facts, manifest_name, policy})
assert not extra, f"in the wheel but not in the manifest: {extra[:5]}"
for name, entry in listed.items():
    digest = hashlib.sha256(wheel.read(name)).hexdigest()
    assert digest == entry["sha256"], f"{name} differs from the manifest"
assert len(listed) >= 80, f"expected at least 80 snapshot files, got {len(listed)}"
print(f"AgentCore data files in wheel: {len(listed)} snapshot files, the manifest and facts.json")
PY

"$WORK/venv/bin/python" -m pip install --quiet --disable-pip-version-check "$WHEEL"

# Run from an empty directory so the source tree cannot shadow the installed package.
cd "$WORK"
"$WORK/venv/bin/threatcode" --version
"$WORK/venv/bin/python" - <<'PY'
from threatcode.engine.rules.loader import load_builtin_rules

count = len(load_builtin_rules())
print(f"Builtin rules loaded: {count}")
assert count >= 254, f"expected at least 254 builtin rules, got {count}"
PY

# The installed package reads every vendored file through importlib.resources.
"$WORK/venv/bin/python" - "$REPO" <<'PY'
import sys
from importlib.resources import files
from pathlib import Path

import threatcode
from threatcode.agentcore import facts, snapshots, validators

installed = Path(threatcode.__file__).resolve()
assert Path(sys.argv[1]).resolve() not in installed.parents, f"imported from the checkout: {installed}"

data = files("threatcode.agentcore").joinpath("data")
manifest = snapshots.manifest()
for entry in manifest.files:
    assert data.joinpath("snapshots", *entry.path.split("/")).read_bytes(), entry.path
problems = snapshots.verify_snapshot()
assert not problems, problems
registry = facts.load_facts()
summary = registry.summary()
assert summary.verified >= 70, summary.verified
assert summary.checks >= 180, summary.checks
assert validators.check_fact_evidence() == []
gateway = "AWS::BedrockAgentCore::Gateway"
assert snapshots.classify_enum_value(gateway, "AuthorizerType", "NONE").value == "known"
assert snapshots.is_known_action("bedrock-agentcore:InvokeAgentRuntimeCommand")
assert snapshots.managed_policy("AdministratorAccess").policy is not None
operation = snapshots.iam_operation("bedrock-agentcore", "CreateAgentRuntime")
assert operation is not None and "iam:PassRole" in operation.action_names
print(
    f"AgentCore data read from the installed package: {len(manifest.files)} snapshot files "
    f"of {manifest.retrieved}; {summary.describe()}"
)
PY

# threatcode fs exits 1 when it finds threats, which is the expected outcome here.
"$WORK/venv/bin/threatcode" fs "$REPO/tests/fixtures/kubernetes" \
  --scanners misconfig --no-llm -o "$WORK/k8s.json" || true
"$WORK/venv/bin/python" - "$WORK/k8s.json" <<'PY'
import json
import sys

with open(sys.argv[1], encoding="utf-8") as fh:
    total = json.load(fh)["misconfig"]["total_threats"]
print(f"Findings on tests/fixtures/kubernetes: {total}")
assert total > 0, "the installed wheel found no threats in the insecure Kubernetes fixtures"
PY

# One AgentCore fixture, scanned by the installed wheel. The attack paths rest on the vendored
# data (the capability catalog, the AWS service reference, the managed policies), so a wheel
# without it finds no path. Both a crash and a finding exit with 1, so the exit code says
# nothing here: the report and the summary line on stderr are what is asserted.
"$WORK/venv/bin/threatcode" scan "$REPO/tests/fixtures/agentcore/passrole_privesc/template.json" \
  --no-llm --format json -o "$WORK/agentcore.json" 2>"$WORK/agentcore.err" || true
"$WORK/venv/bin/python" - "$WORK/agentcore.json" "$WORK/agentcore.err" <<'PY'
import json
import re
import sys

with open(sys.argv[2], encoding="utf-8") as fh:
    stderr = fh.read()
try:
    with open(sys.argv[1], encoding="utf-8") as fh:
        report = json.load(fh)
except (OSError, ValueError) as exc:
    raise SystemExit(f"FAIL: no AgentCore report from the installed wheel ({exc}); stderr:\n{stderr}")

paths = [t for t in report["threats"] if t.get("source") == "path" and t.get("path")]
assert paths, "the installed wheel reported no AgentCore path finding"
assert all(t["rule_id"].startswith("AGENTCORE_") for t in paths), "a path finding has no AgentCore rule id"
assert any(len(t["path"]["hops"]) >= 2 for t in paths), "no path finding has a hop beyond the first"
rules = [t for t in report["threats"] if t.get("source") == "rule" and t["rule_id"].startswith("AGENTCORE_")]
assert rules, "the installed wheel fired no AgentCore rule"
assert report.get("agent_blast_radius"), "the report has no agent blast radius"
summary = re.search(
    r"^\d+ agents?, \d+ attack paths? \(\d+ definite\), \d+ roles? not evaluable$", stderr, re.MULTILINE
)
assert summary, f"no AgentCore summary line on stderr:\n{stderr}"
print(
    f"AgentCore fixture: {len(paths)} path finding(s), {len(rules)} rule finding(s); "
    f"summary line: {summary.group(0)}"
)
PY

# The collector's two commands, without the aws extra: the policy is printed, and the snapshot
# command refuses with exit code 2 and the install command before it reads any profile. It runs
# with an empty HOME and no AWS variables, so no profile of this machine is even looked at.
if "$WORK/venv/bin/python" -c "import botocore" 2>/dev/null; then
  echo "FAIL: botocore is installed in the smoke venv; the base install must not pull it in" >&2
  exit 1
fi
mkdir "$WORK/home"
"$WORK/venv/bin/threatcode" agentcore policy >"$WORK/collector-policy.json"
"$WORK/venv/bin/python" - "$WORK/collector-policy.json" <<'PY'
import json
import sys

with open(sys.argv[1], encoding="utf-8") as fh:
    policy = json.load(fh)
effects = {statement["Effect"] for statement in policy["Statement"]}
assert effects == {"Allow", "Deny"}, effects
allowed = [action for s in policy["Statement"] if s["Effect"] == "Allow" for action in s["Action"]]
assert allowed and not any("*" in action for action in allowed), "the policy allows a wildcard"
assert "secretsmanager:GetSecretValue" not in allowed
print(f"Collector policy: {len(allowed)} actions allowed")
PY
set +e
env -i PATH="$PATH" HOME="$WORK/home" "$WORK/venv/bin/threatcode" agentcore snapshot \
  --profile threatcode-smoke-no-such-profile --region us-west-2 >"$WORK/snapshot.out" 2>&1
code=$?
set -e
if [ "$code" -ne 2 ] || ! grep -q "pip install 'threatcode\[aws\]'" "$WORK/snapshot.out"; then
  echo "FAIL: agentcore snapshot without the aws extra exited $code:" >&2
  cat "$WORK/snapshot.out" >&2
  exit 1
fi
echo "Collector without the aws extra: snapshot refused with exit code 2 and the install command"

echo "Wheel smoke test passed"
