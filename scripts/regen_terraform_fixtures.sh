#!/usr/bin/env bash
# Regenerate the Terraform plan fixtures from the .tf sources beside them.
#
# Usage:
#   scripts/regen_terraform_fixtures.sh              # every fixture
#   scripts/regen_terraform_fixtures.sh NAME [...]   # only the named ones (see FIXTURES)
#
# Each fixture is the output of "terraform show -json" for a plan that is never applied.
# The plan is made offline: Terraform runs with mock credentials in an environment
# built from nothing, and every command after "init" has its network access pointed at
# a closed local port. Nothing in this script can reach an AWS account.
#
# The only Terraform commands used are init, validate, plan -refresh=false -out and
# show -json. "init" contacts the Terraform registry to resolve the provider and fills
# the plugin cache on first use; no other command needs the network.
#
# Before Terraform sees a fixture, its sources are checked (check_sources): the only
# provider is "aws" with every skip_* switch set, there is no backend, every module is a
# local directory, and the only data source is aws_iam_policy_document, which is
# computed locally. A data source that calls an API, a remote backend or a remote module
# is refused.
#
# Requirements: terraform >= 1.9 and python3 on PATH.
# Environment: THREATCODE_TF_PLUGIN_CACHE_DIR overrides the provider plugin cache,
# which defaults to ".terraform-plugin-cache" next to the checkout.

set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

# The one provider version every fixture pins. It is the first check after a plan, so
# a source file that drifts from it fails here and not in review.
AWS_PROVIDER_VERSION="6.73.0"

# name | source directory | plan JSON, both relative to the repository root
FIXTURES=(
  "tf_refs_nested_blocks|tests/fixtures/defects/tf_refs_nested_blocks|tests/fixtures/defects/tf_refs_nested_blocks.plan.json"
  "tf_refs_count_for_each|tests/fixtures/defects/tf_refs_count_for_each|tests/fixtures/defects/tf_refs_count_for_each.plan.json"
  "tf_refs_module|tests/fixtures/defects/tf_refs_module|tests/fixtures/defects/tf_refs_module.plan.json"
  "policies|tests/fixtures/terraform_refs/policies|tests/fixtures/terraform_refs/policies/plan.json"
  "for_each_roles|tests/fixtures/agentcore/for_each_roles|tests/fixtures/agentcore/for_each_roles/plan.json"
  "nested_module|tests/fixtures/agentcore/nested_module|tests/fixtures/agentcore/nested_module/plan.json"
)

# Account ids that may appear in a fixture: the ones AWS documentation uses.
ALLOWED_ACCOUNT_IDS="123456789012 111122223333 444455556666"

PLUGIN_CACHE="${THREATCODE_TF_PLUGIN_CACHE_DIR:-$(dirname "$REPO_ROOT")/.terraform-plugin-cache}"
# The dependency lock file shared by every fixture. It records the checksums of the
# provider, so "init" verifies the cached provider against it instead of downloading
# the provider again for each fixture, and a provider that differs is refused.
LOCK_FILE="$REPO_ROOT/scripts/regen_terraform_fixtures.lock.hcl"
# A port nothing listens on: a connection through this proxy is refused at once.
DEAD_PROXY="http://127.0.0.1:9"

die() {
  echo "regen_terraform_fixtures: $*" >&2
  exit 1
}

TERRAFORM="$(command -v terraform)" || die "terraform is not on PATH"
PYTHON="$(command -v python3)" || die "python3 is not on PATH"

WORK="$(mktemp -d "${TMPDIR:-/tmp}/threatcode-tf-fixtures.XXXXXX")"
WORK="$(cd "$WORK" && pwd -P)"
trap 'rm -rf "$WORK"' EXIT
mkdir -p "$WORK/home" "$PLUGIN_CACHE"

# -- The environment Terraform runs in ---------------------------------------------------
#
# "env -i" starts from an empty environment, so nothing from the caller's shell (a
# profile name, a session token, a web identity token file, a container credentials
# URL, TF_VAR_ or TF_CLI_ARGS values) reaches Terraform or the provider. HOME points at
# an empty directory, so no ~/.aws, ~/.terraformrc or ~/.terraform.d is read either.
SAFE_ENV=(
  "PATH=$(dirname "$TERRAFORM"):/usr/bin:/bin"
  "HOME=$WORK/home"
  # Short on purpose: a provider plugin opens a Unix socket under TMPDIR, and a socket
  # path longer than about 100 characters cannot be created
  "TMPDIR=/tmp"
  "AWS_ACCESS_KEY_ID=mock"
  "AWS_SECRET_ACCESS_KEY=mock"
  "AWS_SESSION_TOKEN="
  "AWS_PROFILE="
  "AWS_DEFAULT_PROFILE="
  "AWS_CONFIG_FILE=/dev/null"
  "AWS_SHARED_CREDENTIALS_FILE=/dev/null"
  "AWS_EC2_METADATA_DISABLED=true"
  "TF_IN_AUTOMATION=1"
  "TF_PLUGIN_CACHE_DIR=$PLUGIN_CACHE"
  "CHECKPOINT_DISABLE=1"
)
OFFLINE_ENV=(
  "HTTP_PROXY=$DEAD_PROXY"
  "HTTPS_PROXY=$DEAD_PROXY"
  "http_proxy=$DEAD_PROXY"
  "https_proxy=$DEAD_PROXY"
  "NO_PROXY="
  "no_proxy="
)

# Refuse to run unless the environment Terraform would get holds exactly the mock
# credentials and nothing else that the AWS SDK or Terraform reads credentials or
# arguments from. It is checked on the environment itself, as the child process sees it.
check_safe_env() {
  local dump
  dump="$(env -i "${SAFE_ENV[@]}" /usr/bin/env)"

  expect() {
    grep -qxF -- "$1" <<<"$dump" || die "unsafe environment: expected $1"
  }
  expect "AWS_ACCESS_KEY_ID=mock"
  expect "AWS_SECRET_ACCESS_KEY=mock"
  expect "AWS_SESSION_TOKEN="
  expect "AWS_PROFILE="
  expect "AWS_DEFAULT_PROFILE="
  expect "AWS_CONFIG_FILE=/dev/null"
  expect "AWS_SHARED_CREDENTIALS_FILE=/dev/null"
  expect "AWS_EC2_METADATA_DISABLED=true"
  expect "TF_IN_AUTOMATION=1"
  expect "TF_PLUGIN_CACHE_DIR=$PLUGIN_CACHE"

  local extra
  extra="$(
    grep -E '^(AWS_|TF_)' <<<"$dump" |
      grep -vE '^(AWS_ACCESS_KEY_ID|AWS_SECRET_ACCESS_KEY|AWS_SESSION_TOKEN|AWS_PROFILE|AWS_DEFAULT_PROFILE|AWS_CONFIG_FILE|AWS_SHARED_CREDENTIALS_FILE|AWS_EC2_METADATA_DISABLED|TF_IN_AUTOMATION|TF_PLUGIN_CACHE_DIR)=' ||
      true
  )"
  [ -z "$extra" ] || die "unsafe environment: unexpected variables: $(tr '\n' ' ' <<<"$extra")"

  [ ! -e "$WORK/home/.aws" ] || die "unsafe environment: the temporary HOME holds an .aws directory"
}

# Run one of the four allowed Terraform commands in the directory $1: init, validate,
# plan -refresh=false -out=... and show -json. Anything else is refused, so no edit to
# this script can add an apply, import or destroy without also editing this function.
tf() {
  local dir="$1" command="$2"
  shift 2
  case "$command" in
    init)
      (cd "$dir" && env -i "${SAFE_ENV[@]}" "$TERRAFORM" init "$@")
      ;;
    validate)
      (cd "$dir" && env -i "${SAFE_ENV[@]}" "${OFFLINE_ENV[@]}" "$TERRAFORM" validate "$@")
      ;;
    plan)
      case " $* " in
        *" -refresh=false "*) ;;
        *) die "terraform plan must run with -refresh=false" ;;
      esac
      case " $* " in
        *" -out="*) ;;
        *) die "terraform plan must write a plan file with -out" ;;
      esac
      (cd "$dir" && env -i "${SAFE_ENV[@]}" "${OFFLINE_ENV[@]}" "$TERRAFORM" plan "$@")
      ;;
    show)
      case " $* " in
        *" -json "*) ;;
        *) die "terraform show must run with -json" ;;
      esac
      (cd "$dir" && env -i "${SAFE_ENV[@]}" "${OFFLINE_ENV[@]}" "$TERRAFORM" show "$@")
      ;;
    *)
      die "terraform $command is not allowed here; only init, validate, plan and show are"
      ;;
  esac
}

# -- Checks on the sources of a fixture, before Terraform reads them ---------------------

# Refuse sources that could make Terraform contact anything but the registry: a provider
# other than "aws" or one without the skip_* switches, a backend or cloud block, a module
# that is not a local directory, or a data source other than aws_iam_policy_document.
check_sources() {
  local dir="$1"
  "$PYTHON" - "$dir" <<'PY' || die "the sources in $dir are not safe to plan"
import re
import sys
from pathlib import Path

root = Path(sys.argv[1])
problems = []
skips = (
    "skip_credentials_validation",
    "skip_requesting_account_id",
    "skip_metadata_api_check",
    "skip_region_validation",
)
providers = 0
for path in sorted(root.rglob("*.tf")):
    name = path.relative_to(root).as_posix()
    # Comments must not hide or fake a block; fixture sources use "#" comments only
    lines = [line.split("#", 1)[0] for line in path.read_text(encoding="utf-8").splitlines()]
    text = "\n".join(lines)
    # Quoted strings may hold "/*" (an ARN pattern) or "//" (a URL); code may not
    code = re.sub(r'"(?:[^"\\]|\\.)*"', '""', text)
    if "/*" in code or "//" in code:
        problems.append(f"{name}: only '#' comments are allowed")
    for kind in re.findall(r'^\s*data\s+"([^"]+)"', text, flags=re.M):
        if kind != "aws_iam_policy_document":
            problems.append(f"{name}: data source {kind} is not allowed (it may call an API)")
    for source in re.findall(r'^\s*source\s*=\s*"([^"]+)"', text, flags=re.M):
        if source != "hashicorp/aws" and not source.startswith("./"):
            problems.append(f"{name}: module or provider source {source} is not local")
    if re.search(r'^\s*(backend\s+"|cloud\s*\{)', text, flags=re.M):
        problems.append(f"{name}: a backend or cloud block is not allowed")
    if re.search(r'^\s*(provisioner|ephemeral|import|removed|moved|check)\b', text, flags=re.M):
        problems.append(f"{name}: provisioner, ephemeral, import, removed, moved and check blocks are not allowed")
    for match in re.finditer(r'^\s*provider\s+"([^"]+)"\s*\{(.*?)^\}', text, flags=re.M | re.S):
        providers += 1
        if match.group(1) != "aws":
            problems.append(f"{name}: provider {match.group(1)} is not allowed")
        if name != "main.tf":
            problems.append(f"{name}: the provider block belongs in the root main.tf")
        body = match.group(2)
        for skip in skips:
            if not re.search(rf"^\s*{skip}\s*=\s*true\s*$", body, flags=re.M):
                problems.append(f"{name}: the provider block must set {skip} = true")
        if re.search(r"^\s*(profile|access_key|secret_key|token|assume_role\b|shared_)", body, flags=re.M):
            problems.append(f"{name}: the provider block must not configure credentials")
if providers != 1:
    problems.append(f"expected exactly one provider block, found {providers}")
for problem in problems:
    print(f"regen_terraform_fixtures: {problem}", file=sys.stderr)
sys.exit(1 if problems else 0)
PY
}

# -- Checks on a generated plan -----------------------------------------------------------

check_provider_pin() {
  local plan="$1"
  "$PYTHON" - "$plan" "$AWS_PROVIDER_VERSION" <<'PY' || die "$plan does not pin the AWS provider to $AWS_PROVIDER_VERSION"
import json
import sys

plan_path, expected = sys.argv[1], sys.argv[2]
with open(plan_path, encoding="utf-8") as handle:
    plan = json.load(handle)
providers = plan["configuration"]["provider_config"]
pinned = {
    name: config.get("version_constraint")
    for name, config in providers.items()
    if config.get("full_name") == "registry.terraform.io/hashicorp/aws" and "module_address" not in config
}
sys.exit(0 if pinned and set(pinned.values()) == {expected} else 1)
PY
}

# The plan itself must show what check_sources read from the text: one provider, with
# every skip_* switch a constant true, and no data source but aws_iam_policy_document.
check_plan_is_offline() {
  local plan="$1"
  "$PYTHON" - "$plan" <<'PY' || die "$plan was not planned with the offline provider settings"
import json
import sys

with open(sys.argv[1], encoding="utf-8") as handle:
    plan = json.load(handle)
config = plan["configuration"]
providers = config["provider_config"]
ok = list(providers) == ["aws"]
expressions = providers.get("aws", {}).get("expressions", {})
for skip in (
    "skip_credentials_validation",
    "skip_requesting_account_id",
    "skip_metadata_api_check",
    "skip_region_validation",
):
    ok = ok and expressions.get(skip) == {"constant_value": True}


def data_sources(module):
    for resource in module.get("resources", []):
        if resource.get("mode") == "data":
            yield resource.get("type")
    for call in module.get("module_calls", {}).values():
        yield from data_sources(call.get("module", {}))


ok = ok and set(data_sources(config["root_module"])) <= {"aws_iam_policy_document"}
sys.exit(0 if ok else 1)
PY
}

# A fixture must not say whose machine made it: no account id beyond the documentation
# ids, no user name, no home directory, no host name.
check_scrubbed() {
  local file="$1" found="" id allowed user host
  for id in $(grep -Eo '[0-9]+' "$file" | awk 'length($0) == 12' | sort -u); do
    allowed=no
    for ok in $ALLOWED_ACCOUNT_IDS; do
      [ "$id" = "$ok" ] && allowed=yes
    done
    [ "$allowed" = yes ] || found="$found account-id-like number $id;"
  done
  user="$(id -un)"
  host="$(hostname -s 2>/dev/null || hostname)"
  if grep -qF -- "$user" "$file"; then found="$found the user name;"; fi
  if [ -n "$host" ] && grep -qiF -- "$host" "$file"; then found="$found the host name;"; fi
  if grep -qE '/(Users|home|root|private/tmp|var/folders)/' "$file"; then found="$found a local path;"; fi
  if grep -qF -- "$WORK" "$file"; then found="$found the working directory;"; fi
  [ -z "$found" ] || die "$file is not scrubbed:$found"
}

# -- One fixture --------------------------------------------------------------------------

regenerate() {
  local name="$1" source="$2" plan="$3"
  local run="$WORK/run/$name"
  local provenance="${plan%.json}.provenance.json"

  [ -f "$REPO_ROOT/$source/main.tf" ] || die "$source has no main.tf"
  echo "== $name"
  check_sources "$REPO_ROOT/$source"
  mkdir -p "$run"
  # Only the .tf sources are copied, so the plan cannot pick up variables, state or a
  # lock file that happen to sit beside them.
  local file
  while IFS= read -r file; do
    mkdir -p "$run/$(dirname "$file")"
    cp "$REPO_ROOT/$source/$file" "$run/$file"
    check_scrubbed "$REPO_ROOT/$source/$file"
  done < <(cd "$REPO_ROOT/$source" && find . -name '*.tf' -type f)
  [ -f "$run/main.tf" ] || die "could not copy the sources of $name"
  if [ -f "$LOCK_FILE" ]; then
    cp "$LOCK_FILE" "$run/.terraform.lock.hcl"
  fi

  tf "$run" init -input=false -no-color >"$run/init.log" 2>&1 || {
    cat "$run/init.log" >&2
    die "terraform init failed for $name"
  }
  # "init" adds this platform's checksum to the lock file the first time it runs here
  if ! cmp -s "$run/.terraform.lock.hcl" "$LOCK_FILE"; then
    cp "$run/.terraform.lock.hcl" "$LOCK_FILE"
    echo "   updated scripts/$(basename "$LOCK_FILE")"
  fi
  tf "$run" validate -no-color >"$run/validate.log" 2>&1 || {
    cat "$run/validate.log" >&2
    die "terraform validate failed for $name"
  }
  tf "$run" plan -refresh=false -input=false -lock=false -no-color -out=tfplan >"$run/plan.log" 2>&1 || {
    cat "$run/plan.log" >&2
    die "terraform plan failed for $name"
  }
  tf "$run" show -json tfplan >"$run/plan.raw.json" || die "terraform show failed for $name"

  # The same JSON document, indented so that a change to a fixture can be reviewed
  "$PYTHON" -m json.tool --indent 2 --no-ensure-ascii "$run/plan.raw.json" "$run/plan.json"

  check_provider_pin "$run/plan.json"
  check_plan_is_offline "$run/plan.json"
  check_scrubbed "$run/plan.json"

  cp "$run/plan.json" "$REPO_ROOT/$plan"
  "$PYTHON" - "$run/plan.json" "$REPO_ROOT/$provenance" "$source" "$AWS_PROVIDER_VERSION" "$(date -u +%Y-%m-%d)" <<'PY'
import json
import sys

plan_path, out_path, source, provider_version, date = sys.argv[1:6]
with open(plan_path, encoding="utf-8") as handle:
    plan = json.load(handle)
provenance = {
    "generated_by": "scripts/regen_terraform_fixtures.sh",
    "date": date,
    "terraform_version": plan["terraform_version"],
    "provider": {"source": "registry.terraform.io/hashicorp/aws", "version": provider_version},
    "source": source,
    "commands": [
        "terraform init -input=false",
        "terraform validate",
        "terraform plan -refresh=false -input=false -lock=false -out=tfplan",
        "terraform show -json tfplan",
        "python3 -m json.tool --indent 2 --no-ensure-ascii",
    ],
    "note": (
        "Real Terraform output, reformatted only by indentation. Planned offline with mock "
        "credentials and never applied, so every provider-computed attribute is unknown."
    ),
}
with open(out_path, "w", encoding="utf-8") as handle:
    json.dump(provenance, handle, indent=2)
    handle.write("\n")
PY
  check_scrubbed "$REPO_ROOT/$provenance"
  echo "   wrote $plan"
}

# -- Main ---------------------------------------------------------------------------------

check_safe_env

selected=("$@")
matched=0
for entry in "${FIXTURES[@]}"; do
  IFS='|' read -r name source plan <<<"$entry"
  if [ "${#selected[@]}" -gt 0 ]; then
    wanted=no
    for want in "${selected[@]}"; do
      [ "$want" = "$name" ] && wanted=yes
    done
    [ "$wanted" = yes ] || continue
  fi
  matched=$((matched + 1))
  regenerate "$name" "$source" "$plan"
done

[ "$matched" -gt 0 ] || die "no fixture matches: ${selected[*]:-}"
echo "regenerated $matched fixture(s) with Terraform and the AWS provider $AWS_PROVIDER_VERSION"
