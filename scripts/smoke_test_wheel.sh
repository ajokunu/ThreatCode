#!/usr/bin/env bash
# Install a built ThreatCode wheel into a fresh virtualenv and prove it works outside the source
# checkout, with the core dependencies only (no llm or aws extra).
# Guards against packaging regressions: a wheel that ships a different set of builtin rule files
# or rule ids than the checkout it was built from, one without the py.typed marker, a version
# that differs between the metadata and the command, one that pulls in the anthropic SDK or needs
# it for a rules-only scan, an llm extra that does not install, one without the AgentCore fact
# registry, AWS data snapshots or collector policy (or with files its manifest does not list),
# one that pulls in botocore, or an AgentCore scan that finds no agent path.
#
# Usage: scripts/smoke_test_wheel.sh [path/to/threatcode-*.whl]
# Without an argument the sdist is built from a copy of the checkout, the wheel from that sdist
# (as CI builds them), and the sdist is checked to carry the lab and corpus kits and the
# AgentCore data that the tests read; the source tree is left untouched.
# PYTHON selects the interpreter that creates the virtualenvs (default: python3).
set -euo pipefail

PYTHON=${PYTHON:-python3}
REPO=$(realpath "$(dirname "$0")/..")
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT

if [ $# -ge 1 ]; then
  WHEEL=$(realpath "$1")
else
  mkdir "$WORK/source"
  # The files of the checkout, tracked or new, without what git ignores (caches, venvs, builds).
  # A tracked file deleted in the work tree is left out; the test is an if, not an &&, because
  # with pipefail the && of the last name would end the script here without a word.
  if git -C "$REPO" rev-parse --is-inside-work-tree >/dev/null 2>&1; then
    (cd "$REPO" && git ls-files -z --cached --others --exclude-standard \
      | while IFS= read -r -d '' name; do if [ -e "$name" ]; then printf '%s\0' "$name"; fi; done \
      | tar --null -T - -cf -) | tar -xf - -C "$WORK/source"
  else
    cp -R "$REPO/." "$WORK/source/"
  fi
  BUILDER=$PYTHON
  if ! "$PYTHON" -c 'import build' 2>/dev/null; then
    "$PYTHON" -m venv "$WORK/build-venv"
    "$WORK/build-venv/bin/python" -m pip install --quiet --disable-pip-version-check build
    BUILDER="$WORK/build-venv/bin/python"
  fi
  "$BUILDER" -m build --outdir "$WORK/dist" "$WORK/source" >"$WORK/build.log" 2>&1 || {
    cat "$WORK/build.log" >&2
    echo "FAIL: the sdist and the wheel could not be built" >&2
    exit 1
  }
  WHEEL=$(ls "$WORK"/dist/threatcode-*.whl)
  SDIST=$(ls "$WORK"/dist/threatcode-*.tar.gz)
  echo "Built $(basename "$SDIST") from a copy of the checkout, and $(basename "$WHEEL") from it"
  tar tzf "$SDIST" > "$WORK/sdist_files.txt"
  for path in tests/conftest.py tests/test_lab/conftest.py tests/test_corpus/conftest.py \
    lab/agentcore/RUNBOOK.md lab/agentcore/labkit/words.txt corpus/agentcore/manifest.json \
    src/threatcode/agentcore/data/facts.json src/threatcode/agentcore/data/snapshots/manifest.json; do
    if ! grep -q "/${path}\$" "$WORK/sdist_files.txt"; then
      echo "FAIL: the sdist does not carry ${path}" >&2
      exit 1
    fi
  done
  echo "The sdist carries the tests, the lab and corpus kits and the AgentCore data"
fi

# The packaged rule files are exactly the rule files in the checkout, not a count that a deleted
# file could still satisfy.
RULES_DIR=src/threatcode/engine/rules/builtin
unzip -Z1 "$WHEEL" | grep '^threatcode/engine/rules/builtin/.*\.yml$' | sort > "$WORK/wheel_rule_files.txt" || true
(cd "$REPO/src" && find threatcode/engine/rules/builtin -name '*.yml' | sort) > "$WORK/source_rule_files.txt"
echo "Builtin rule files in wheel: $(wc -l < "$WORK/wheel_rule_files.txt" | tr -d ' ')"
if [ ! -s "$WORK/source_rule_files.txt" ]; then
  echo "FAIL: found no rule files under $RULES_DIR in the checkout" >&2
  exit 1
fi
if ! diff "$WORK/source_rule_files.txt" "$WORK/wheel_rule_files.txt"; then
  echo "FAIL: the wheel's builtin rule files differ from the checkout's (< checkout, > wheel)" >&2
  exit 1
fi

typed_markers=$(unzip -Z1 "$WHEEL" | grep -c '^threatcode/py\.typed$' || true)
if [ "$typed_markers" -lt 1 ]; then
  echo "FAIL: the wheel does not ship threatcode/py.typed" >&2
  exit 1
fi

WHEEL_VERSION=$(unzip -p "$WHEEL" '*.dist-info/METADATA' | sed -n 's/^Version: //p' | head -n 1)
if [ -z "$WHEEL_VERSION" ]; then
  echo "FAIL: could not read the version from the wheel metadata" >&2
  exit 1
fi
echo "Wheel version: $WHEEL_VERSION"

# The AgentCore data is inside the wheel, complete and byte for byte as its manifest says.
"$PYTHON" - "$WHEEL" <<'PY'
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
assert listed, "the manifest lists no snapshot file"
print(f"AgentCore data files in wheel: {len(listed)} snapshot files, the manifest and facts.json")
PY

"$PYTHON" -m venv "$WORK/venv"
"$WORK/venv/bin/python" -m pip install --quiet --disable-pip-version-check "$WHEEL"

# Run from an empty directory so the source tree cannot shadow the installed package.
cd "$WORK"
VERSION_LINE=$("$WORK/venv/bin/threatcode" --version)
echo "$VERSION_LINE"
if [ "$VERSION_LINE" != "threatcode, version $WHEEL_VERSION" ]; then
  echo "FAIL: 'threatcode --version' says '$VERSION_LINE', the wheel metadata says $WHEEL_VERSION" >&2
  exit 1
fi

# The installed package carries the same rules as the checkout: every rule id in the source files
# is loaded, and nothing else is.
"$WORK/venv/bin/python" - "$REPO" "$WHEEL_VERSION" <<'PY'
import importlib.metadata
import importlib.util
import pathlib
import sys

import yaml

import threatcode
from threatcode.engine.rules.loader import load_builtin_rules

source_root = pathlib.Path(sys.argv[1]).resolve()
expected_version = sys.argv[2]
assert threatcode.__version__ == expected_version, (threatcode.__version__, expected_version)
assert importlib.metadata.version("threatcode") == expected_version

source_ids = set()
for path in (source_root / "src/threatcode/engine/rules/builtin").rglob("*.yml"):
    data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    source_ids.update(rule["id"] for rule in data.get("rules", []))

loaded = load_builtin_rules()
loaded_ids = {rule.id for rule in loaded}
print(f"Builtin rules loaded: {len(loaded)}")
assert len(loaded) == len(loaded_ids), "the wheel loads a rule id twice"
assert loaded_ids == source_ids, (
    f"missing from the wheel: {sorted(source_ids - loaded_ids)}; "
    f"not in the checkout: {sorted(loaded_ids - source_ids)}"
)
assert loaded_ids, "no builtin rules loaded"

assert importlib.util.find_spec("anthropic") is None, (
    "the core wheel must not install the anthropic SDK; it belongs to the llm extra"
)
try:
    import anthropic  # noqa: F401
except ImportError:
    pass
else:
    raise AssertionError("import anthropic succeeded in the core-only environment")
PY

# The installed package reads every vendored AgentCore file through importlib.resources.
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
summary = facts.load_facts().summary()
assert summary.verified > 0 and summary.checks > 0, summary.describe()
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

# threatcode scan exits 0 for a clean scan, 1 when it finds something at or above --fail-on
# (the default is high) and 2 for a usage or input error. Findings are the expected outcome
# here, so 0 and 1 pass and anything else fails the smoke test.
expect_scan_exit() {
  local label=$1 allowed=$2
  shift 2
  set +e
  "$@"
  local status=$?
  set -e
  case " $allowed " in
    *" $status "*) ;;
    *)
      echo "FAIL: $label exited $status, expected one of: $allowed" >&2
      exit 1
      ;;
  esac
}

# The worked example: the Terraform plan of examples/aws-webapp.
# Findings are expected (exit 1 when one is at or above the default gate), a clean pass is fine,
# and an input error is not.
expect_scan_exit "scan of examples/aws-webapp" "0 1" \
  "$WORK/venv/bin/threatcode" scan "$REPO/examples/aws-webapp/tfplan.json" -o "$WORK/aws.json"
"$WORK/venv/bin/python" - "$WORK/aws.json" <<'PY'
import json
import sys

with open(sys.argv[1], encoding="utf-8") as fh:
    report = json.load(fh)
print(f"Findings on examples/aws-webapp: {len(report['threats'])}")
assert report["threats"], "the installed wheel found nothing in the AWS example"
assert report["scanned_resources"] > 20, report["scanned_resources"]
assert report["coverage"]["errors"] == [], report["coverage"]["errors"]
PY

# A directory of manifests is scanned as one graph.
expect_scan_exit "scan of a directory" "0 1" \
  "$WORK/venv/bin/threatcode" scan "$REPO/tests/fixtures/kubernetes" -o "$WORK/k8s.json"
"$WORK/venv/bin/python" - "$WORK/k8s.json" <<'PY'
import json
import sys

with open(sys.argv[1], encoding="utf-8") as fh:
    report = json.load(fh)
total = len(report["threats"])
coverage = report["coverage"]
print(f"Findings on the kubernetes fixtures: {total}, units parsed: {coverage['units_parsed']}")
assert total > 0, "the installed wheel found no threats in the insecure Kubernetes fixtures"
assert report["schema_version"] == "2", report["schema_version"]
assert coverage["units_parsed"] > 1, coverage
assert coverage["units_parsed"] == coverage["files_discovered"], coverage
assert coverage["errors"] == [], coverage["errors"]
PY

# Standard input works with a name that selects the format.
printf 'resource "aws_s3_bucket" "b" {\n  bucket = "b"\n}\n' > "$WORK/main.tf"
expect_scan_exit "scan of standard input" "0 1" \
  "$WORK/venv/bin/threatcode" scan - --stdin-name main.tf --fail-on none -o "$WORK/stdin.json" \
  < "$WORK/main.tf"
test -s "$WORK/stdin.json"

# A scan that finds nothing to model must fail loudly, never exit 0.
mkdir "$WORK/empty"
expect_scan_exit "scan of an empty directory" "2" \
  "$WORK/venv/bin/threatcode" scan "$WORK/empty" -o "$WORK/empty.json"

# One AgentCore fixture: its agent path rests on the vendored data (the capability catalog, the
# AWS service reference, the managed policies), so a wheel without it finds no path. The template
# holds a finding at or above high, so the scan exits 1; the report and the summary line on
# standard error are what is asserted.
expect_scan_exit "scan of an AgentCore fixture" "1" \
  "$WORK/venv/bin/threatcode" scan "$REPO/tests/fixtures/agentcore/passrole_privesc/template.json" \
  --no-llm --format json -o "$WORK/agentcore.json" 2>"$WORK/agentcore.err"
"$WORK/venv/bin/python" - "$WORK/agentcore.json" "$WORK/agentcore.err" <<'PY'
import json
import re
import sys

with open(sys.argv[1], encoding="utf-8") as fh:
    report = json.load(fh)
with open(sys.argv[2], encoding="utf-8") as fh:
    stderr = fh.read()
paths = [t for t in report["threats"] if t.get("source") == "agent_path" and t.get("agent_path")]
assert paths, "the installed wheel reported no AgentCore agent path"
assert all(t["rule_id"].startswith("AGENTCORE_") for t in paths), "an agent path has no AgentCore rule id"
assert any(len(t["agent_path"]["hops"]) >= 2 for t in paths), "no agent path has a hop beyond the first"
rules = [t for t in report["threats"] if t.get("source") == "rule" and t["rule_id"].startswith("AGENTCORE_")]
assert rules, "the installed wheel fired no AgentCore rule"
assert report.get("agent_blast_radius"), "the report has no agent blast radius"
assert report["coverage"]["errors"] == [], report["coverage"]["errors"]
summary = re.search(
    r"^\d+ agents?, \d+ agent paths?(?: \(\d+ definite\))?, \d+ roles? not evaluable$",
    stderr,
    re.MULTILINE,
)
assert summary, f"no AgentCore summary line on stderr:\n{stderr}"
print(
    f"AgentCore fixture: {len(paths)} agent path(s), {len(rules)} rule finding(s); "
    f"summary line: {summary.group(0)}"
)
PY

# The collector's two commands, without the aws extra: the policy is printed, and the snapshot
# command refuses with exit code 2 and the install command before it reads any profile. It runs
# with an empty HOME, AWS configuration files that are empty and no other AWS variable, so no
# profile of this machine is even looked at.
if "$WORK/venv/bin/python" -c "import botocore" 2>/dev/null; then
  echo "FAIL: botocore is installed in the smoke venv; the base install must not pull it in" >&2
  exit 1
fi
mkdir "$WORK/home"
: > "$WORK/home/empty-aws-config"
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
env -i PATH="$PATH" HOME="$WORK/home" AWS_CONFIG_FILE="$WORK/home/empty-aws-config" \
  AWS_SHARED_CREDENTIALS_FILE="$WORK/home/empty-aws-config" \
  "$WORK/venv/bin/threatcode" agentcore snapshot --profile threatcode-smoke-no-such-profile \
  --region us-west-2 >"$WORK/snapshot.out" 2>"$WORK/snapshot.err"
SNAPSHOT_STATUS=$?
set -e
if [ "$SNAPSHOT_STATUS" -ne 2 ] || [ -s "$WORK/snapshot.out" ] \
  || ! grep -q "pip install 'threatcode\[aws\]'" "$WORK/snapshot.err"; then
  echo "FAIL: agentcore snapshot without the aws extra exited $SNAPSHOT_STATUS:" >&2
  cat "$WORK/snapshot.out" "$WORK/snapshot.err" >&2
  exit 1
fi
echo "Collector without the aws extra: snapshot refused with exit code 2, nothing written, and the install command"

# Without the llm extra --llm is an error that names the extra, and it never sends anything.
# The key is a placeholder: the check for the SDK comes before any network call.
set +e
LLM_OUTPUT=$(ANTHROPIC_API_KEY=placeholder "$WORK/venv/bin/threatcode" scan \
  "$REPO/examples/aws-webapp/tfplan.json" --llm -o "$WORK/llm.json" 2>&1)
LLM_STATUS=$?
set -e
if [ "$LLM_STATUS" -ne 2 ] || ! printf '%s' "$LLM_OUTPUT" | grep -q 'threatcode\[llm\]'; then
  echo "FAIL: --llm without the extra exited $LLM_STATUS and said: $LLM_OUTPUT" >&2
  exit 1
fi
echo "--llm without the extra: exit $LLM_STATUS, names threatcode[llm]"

# The extra installs, and it brings the SDK.
"$WORK/venv/bin/python" -m pip install --quiet --disable-pip-version-check "${WHEEL}[llm]"
"$WORK/venv/bin/python" -c "import anthropic; print('anthropic', anthropic.__version__)"
expect_scan_exit "dry-run scan with the llm extra" "0 1" \
  "$WORK/venv/bin/threatcode" scan "$REPO/examples/aws-webapp/tfplan.json" --dry-run \
  --dry-run-output "$WORK/dry-run.json" -o "$WORK/dry.json"
test -s "$WORK/dry-run.json"

echo "Wheel smoke test passed"
