#!/usr/bin/env bash
# Regenerate the Terraform plan fixtures from the .tf sources beside them.
#
# Usage:
#   scripts/regen_terraform_fixtures.sh                      # every fixture
#   scripts/regen_terraform_fixtures.sh NAME [...]           # only the named ones (see FIXTURES)
#   scripts/regen_terraform_fixtures.sh --check [NAME ...]   # write nothing; fail if a
#                                                            # committed fixture is not what
#                                                            # Terraform produces now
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
# local directory, every resource is an aws_ type, and the only data sources are the
# ones on the allowlist in scripts/terraform_fixture_checks.py (aws_iam_policy_document,
# which is computed locally). The sources are read as HCL, block by block, so quoting
# and spacing of the labels make no difference. A data source that calls an API, a
# remote backend or a remote module is refused. So is every function that is not on a
# list of functions that compute from their arguments alone: file(), templatefile(),
# fileset() and their kind would put the content of a local file into a committed
# fixture. The provider block may hold the region and the skip_* switches and nothing
# else (no proxy, no endpoint, no CA bundle), and no block may choose another provider.
# Also refused is syntax on which the reader of the
# check and Terraform could disagree about where a string ends or what it says, because
# a block could hide there or a name could be another name to Terraform: heredocs,
# strings that run over a line, block comments, characters that are not plain ASCII,
# backslash escapes that spell a character without writing it (\uNNNN), and a
# required_providers entry in any form but the plain one.
#
# After "init", the lock file it leaves is checked (check_lock): it names every provider
# the configuration needs, as Terraform itself read the sources, and anything but the
# pinned AWS provider stops the run before "validate" and "plan".
#
# Two runs over the same sources give the same plan JSON but for two things: the
# "timestamp" and the order of the entries of "relevant_attributes". A fixture is
# compared without exactly those (same-plan in terraform_fixture_checks.py): when
# nothing else differs the committed file is kept as it is, so regenerating does not
# churn the repository, and --check fails on any other difference. The provenance file
# beside each fixture names the two fields under "varies_between_runs".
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
  "assumed_policies|tests/fixtures/terraform_refs/assumed_policies|tests/fixtures/terraform_refs/assumed_policies/plan.json"
  "filtered_for|tests/fixtures/terraform_refs/filtered_for|tests/fixtures/terraform_refs/filtered_for/plan.json"
  "write_only|tests/fixtures/terraform_refs/write_only|tests/fixtures/terraform_refs/write_only/plan.json"
  "dynamic_statements|tests/fixtures/terraform_refs/dynamic_statements|tests/fixtures/terraform_refs/dynamic_statements/plan.json"
  "policy_twins|tests/fixtures/terraform_refs/policy_twins|tests/fixtures/terraform_refs/policy_twins/plan.json"
  # The AgentCore fixtures with an intent.json (stream NORMALIZE); see tests/fixtures/agentcore/README.md
  "anonymous_gateway|tests/fixtures/agentcore/anonymous_gateway|tests/fixtures/agentcore/anonymous_gateway/plan.json"
  "aws_documented_role|tests/fixtures/agentcore/aws_documented_role|tests/fixtures/agentcore/aws_documented_role/plan.json"
  "browser_role|tests/fixtures/agentcore/browser_role|tests/fixtures/agentcore/browser_role/plan.json"
  "computed_policy|tests/fixtures/agentcore/computed_policy|tests/fixtures/agentcore/computed_policy/plan.json"
  "conditional_allow|tests/fixtures/agentcore/conditional_allow|tests/fixtures/agentcore/conditional_allow/plan.json"
  "explicit_deny|tests/fixtures/agentcore/explicit_deny|tests/fixtures/agentcore/explicit_deny/plan.json"
  "hardened_gateway|tests/fixtures/agentcore/hardened_gateway|tests/fixtures/agentcore/hardened_gateway/plan.json"
  "harness|tests/fixtures/agentcore/harness|tests/fixtures/agentcore/harness/plan.json"
  "interpreter_role|tests/fixtures/agentcore/interpreter_role|tests/fixtures/agentcore/interpreter_role/plan.json"
  "jwt_runtime|tests/fixtures/agentcore/jwt_runtime|tests/fixtures/agentcore/jwt_runtime/plan.json"
  "lambda_target_modify|tests/fixtures/agentcore/lambda_target_modify|tests/fixtures/agentcore/lambda_target_modify/plan.json"
  "own_by_name|tests/fixtures/agentcore/own_by_name|tests/fixtures/agentcore/own_by_name/plan.json"
  "passrole_privesc|tests/fixtures/agentcore/passrole_privesc|tests/fixtures/agentcore/passrole_privesc/plan.json"
  "permissions_boundary|tests/fixtures/agentcore/permissions_boundary|tests/fixtures/agentcore/permissions_boundary/plan.json"
  "resource_policy_deny|tests/fixtures/agentcore/resource_policy_deny|tests/fixtures/agentcore/resource_policy_deny/plan.json"
  "runtime_exec|tests/fixtures/agentcore/runtime_exec|tests/fixtures/agentcore/runtime_exec/plan.json"
  "scoped_roles|tests/fixtures/agentcore/scoped_roles|tests/fixtures/agentcore/scoped_roles/plan.json"
  "service_only_grant|tests/fixtures/agentcore/service_only_grant|tests/fixtures/agentcore/service_only_grant/plan.json"
  "shared_wildcard_role|tests/fixtures/agentcore/shared_wildcard_role|tests/fixtures/agentcore/shared_wildcard_role/plan.json"
  # The plan that creates deployed_stack; its plan.json over the deployed stack is derived
  # from this one by tests/test_agentcore/test_normalize_deployed.py (stream NORMALIZE-FIX)
  "deployed_stack|tests/fixtures/agentcore/deployed_stack|tests/fixtures/agentcore/deployed_stack/plan.create.json"
  # The conditions none of them makes hold, for the normalizer tests (stream NORMALIZE)
  "remaining_conditions|tests/fixtures/agentcore_normalize/remaining_conditions|tests/fixtures/agentcore_normalize/remaining_conditions/plan.json"
)

# Account ids that may appear in a fixture: the ones AWS documentation uses.
ALLOWED_ACCOUNT_IDS="123456789012 111122223333 444455556666"

PLUGIN_CACHE="${THREATCODE_TF_PLUGIN_CACHE_DIR:-$(dirname "$REPO_ROOT")/.terraform-plugin-cache}"
# The dependency lock file shared by every fixture. It records the checksums of the
# provider, so "init" verifies the cached provider against it instead of downloading
# the provider again for each fixture, and a provider that differs is refused.
LOCK_FILE="$REPO_ROOT/scripts/regen_terraform_fixtures.lock.hcl"
# The checks on sources and plans, in Python
CHECKS="$REPO_ROOT/scripts/terraform_fixture_checks.py"
# A port nothing listens on: a connection through this proxy is refused at once.
DEAD_PROXY="http://127.0.0.1:9"

die() {
  echo "regen_terraform_fixtures: $*" >&2
  exit 1
}

TERRAFORM="$(command -v terraform)" || die "terraform is not on PATH"
PYTHON="$(command -v python3)" || die "python3 is not on PATH"
[ -f "$CHECKS" ] || die "scripts/terraform_fixture_checks.py is missing"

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
# that is not a local directory, a resource of another provider, or a data source that
# is not on the allowlist. The rules are in terraform_fixture_checks.py.
check_sources() {
  local dir="$1"
  "$PYTHON" "$CHECKS" sources "$dir" || die "the sources in $dir are not safe to plan"
}

# What "init" selected must be the pinned AWS provider and nothing else. The lock file
# is Terraform's own reading of the sources: a block that check_sources did not see
# shows here as the provider it pulls in, and "init" runs nothing of the configuration.
check_lock() {
  local lock="$1"
  "$PYTHON" "$CHECKS" lock "$lock" "$AWS_PROVIDER_VERSION" ||
    die "terraform init selected something other than the AWS provider $AWS_PROVIDER_VERSION alone"
}

# -- Checks on a generated plan -----------------------------------------------------------

check_provider_pin() {
  local plan="$1"
  "$PYTHON" "$CHECKS" provider-pin "$plan" "$AWS_PROVIDER_VERSION" ||
    die "$plan does not pin the AWS provider to $AWS_PROVIDER_VERSION"
}

# The plan itself must show what check_sources read from the text: one provider, with
# every skip_* switch a constant true, and no data source but the allowed ones.
check_plan_is_offline() {
  local plan="$1"
  "$PYTHON" "$CHECKS" offline "$plan" ||
    die "$plan was not planned with the offline provider settings"
}

# A fixture must not say whose machine made it: no account id beyond the documentation
# ids, no user name, no home directory, no host name.
check_scrubbed() {
  local file="$1" found="" id allowed user host
  while IFS= read -r id; do
    allowed=no
    for ok in $ALLOWED_ACCOUNT_IDS; do
      [ "$id" = "$ok" ] && allowed=yes
    done
    [ "$allowed" = yes ] || found="$found account-id-like number $id;"
  done < <(grep -Eo '[0-9]+' "$file" | awk 'length($0) == 12' | sort -u)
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
  check_lock "$run/.terraform.lock.hcl"
  # "init" adds this platform's checksum to the lock file the first time it runs here.
  # --check writes nothing, so it only says that the lock file would change.
  if ! cmp -s "$run/.terraform.lock.hcl" "$LOCK_FILE"; then
    if [ "$CHECK_ONLY" = yes ]; then
      echo "   scripts/$(basename "$LOCK_FILE") would change; --check does not write it"
    else
      cp "$run/.terraform.lock.hcl" "$LOCK_FILE"
      echo "   updated scripts/$(basename "$LOCK_FILE")"
    fi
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

  # The same fixture as the committed one, but for what varies between runs?
  local unchanged=no
  if [ -f "$REPO_ROOT/$plan" ] && "$PYTHON" "$CHECKS" same-plan "$REPO_ROOT/$plan" "$run/plan.json"; then
    unchanged=yes
  fi
  if [ "$CHECK_ONLY" = yes ]; then
    [ "$unchanged" = yes ] ||
      die "$plan is not what Terraform produces now (compared without the timestamp and the order of relevant_attributes)"
    echo "   $plan is current"
    return
  fi
  if [ "$unchanged" = yes ]; then
    echo "   $plan is unchanged; kept as committed"
  else
    cp "$run/plan.json" "$REPO_ROOT/$plan"
    echo "   wrote $plan"
  fi
  # Describes the committed plan; its date stays when nothing in it changes
  "$PYTHON" "$CHECKS" provenance "$REPO_ROOT/$plan" "$REPO_ROOT/$provenance" "$source" \
    "$AWS_PROVIDER_VERSION" "$(date -u +%Y-%m-%d)"
  check_scrubbed "$REPO_ROOT/$provenance"
}

# -- Main ---------------------------------------------------------------------------------

check_safe_env

CHECK_ONLY=no
if [ "${1:-}" = "--check" ]; then
  CHECK_ONLY=yes
  shift
fi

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
if [ "$CHECK_ONLY" = yes ]; then
  echo "checked $matched fixture(s) against Terraform and the AWS provider $AWS_PROVIDER_VERSION"
else
  echo "regenerated $matched fixture(s) with Terraform and the AWS provider $AWS_PROVIDER_VERSION"
fi
