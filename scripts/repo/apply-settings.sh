#!/usr/bin/env bash
# Applies the repository settings, security features, rulesets, labels and the Azure CI
# environments. Idempotent: run again after changing anything here or in .github/rulesets/.
# Every failure is reported and makes the script exit non-zero, except the features listed
# as "not available on this plan" (they need GitHub Advanced Security / a paid plan).
#
# Usage: GH_TOKEN=... REPO=SECOTRON/azure-key-vault-key-storage-provider scripts/repo/apply-settings.sh
# Optional: the AZURE_* values printed by scripts/azure/bootstrap-ci.sh, in the environment
#           or in a file named by AZURE_VARS_FILE (KEY=VALUE lines).
#           VM_TEST_REVIEWERS: GitHub users who approve VM test runs (default thomasgeens)
set -euo pipefail
cd "$(dirname "$0")/../.."
REPO="${REPO:?set REPO=owner/name}"
REVIEWERS="${VM_TEST_REVIEWERS:-thomasgeens}"
ENV_MAIN=azure-vm-tests      # main only: schedule, dispatch on main, cleanup
ENV_PR=azure-vm-tests-pr     # required reviewer: pull requests, dispatch on other branches
failures=()
unavailable=()
ok() { printf '  ✓ %s\n' "$1"; }
fail() { printf '  ✗ %s\n' "$1" >&2; failures+=("$1"); }
na() { printf '  - %s (not available on this plan)\n' "$1" >&2; unavailable+=("$1"); }
# try <description> <command...>: run, report.
try() { local d=$1; shift; if "$@"; then ok "$d"; else fail "$d"; fi; }

echo "==> repository settings"
try "issues, discussions, squash + rebase only, delete merged branches" \
  gh api -X PATCH "repos/$REPO" --silent \
  -F has_issues=true -F has_discussions=true -F has_projects=false -F has_wiki=false \
  -F allow_squash_merge=true -F allow_rebase_merge=true -F allow_merge_commit=false \
  -F allow_auto_merge=false -F delete_branch_on_merge=true -F allow_update_branch=true \
  -f squash_merge_commit_title=PR_TITLE -f squash_merge_commit_message=PR_BODY \
  -F web_commit_signoff_required=false \
  -f description="CNG Key Storage Provider that keeps AD CS certificate authority keys in Azure Key Vault (Standard, Premium HSM, Managed HSM)" \
  -f homepage="https://www.secotron.eu"
try "topics" gh api -X PUT "repos/$REPO/topics" --silent \
  -f 'names[]=adcs' -f 'names[]=azure-key-vault' -f 'names[]=pki' -f 'names[]=certificate-authority' \
  -f 'names[]=cng' -f 'names[]=hsm' -f 'names[]=ksp' -f 'names[]=windows-server' -f 'names[]=rust'

echo "==> security features"
public=$(gh api "repos/$REPO" --jq '.visibility == "public"')
if [ "$public" = true ]; then
  try "secret scanning + push protection" gh api -X PATCH "repos/$REPO" --silent --input - <<'JSON'
{ "security_and_analysis": {
    "secret_scanning": { "status": "enabled" },
    "secret_scanning_push_protection": { "status": "enabled" } } }
JSON
  # Generic patterns and validity checks need GitHub Advanced Security (Secret Protection).
  for feature in secret_scanning_non_provider_patterns secret_scanning_validity_checks; do
    gh api -X PATCH "repos/$REPO" --silent --input - <<<"{\"security_and_analysis\":{\"${feature}\":{\"status\":\"enabled\"}}}" 2>/dev/null || true
    state=$(gh api "repos/$REPO" --jq ".security_and_analysis.${feature}.status // \"unknown\"")
    if [ "$state" = enabled ]; then ok "$feature"; else na "$feature ($state)"; fi
  done
  try "private vulnerability reporting" gh api -X PUT "repos/$REPO/private-vulnerability-reporting" --silent
else
  fail "repository is private: secret scanning / PVR need it public (or GitHub Advanced Security)"
fi
try "Dependabot alerts" gh api -X PUT "repos/$REPO/vulnerability-alerts" --silent
try "Dependabot security updates" gh api -X PUT "repos/$REPO/automated-security-fixes" --silent
try "immutable releases" gh api -X PUT "repos/$REPO/immutable-releases" --silent
# The flag also lets workflows open PRs, which release-please needs for its release PR. The
# main ruleset requires 0 approvals, so a workflow approval grants no bypass.
try "GITHUB_TOKEN read-only by default, may open PRs (release-please)" gh api -X PUT "repos/$REPO/actions/permissions/workflow" --silent \
  -f default_workflow_permissions=read -F can_approve_pull_request_reviews=true
try "actions must be SHA-pinned" gh api -X PUT "repos/$REPO/actions/permissions" --silent -F enabled=true -f allowed_actions=all \
  -F sha_pinning_required=true
try "workflows of all outside contributors need approval" \
  gh api -X PUT "repos/$REPO/actions/permissions/fork-pr-contributor-approval" --silent -f approval_policy=all_external_contributors

echo "==> rulesets"
existing=$(gh api "repos/$REPO/rulesets" --jq '.[] | "\(.id)\t\(.name)"')
for f in .github/rulesets/*.json; do
  name=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["name"])' "$f")
  id=$(awk -F'\t' -v n="$name" '$2 == n { print $1 }' <<<"$existing")
  if [ -n "$id" ]; then
    try "ruleset '$name' updated" gh api -X PUT "repos/$REPO/rulesets/$id" --input "$f" --silent
  else
    try "ruleset '$name' created (Copilot code review needs Copilot on the account)" gh api -X POST "repos/$REPO/rulesets" --input "$f" --silent
  fi
done

echo "==> labels"
label() { try "label $1" gh label create "$1" --repo "$REPO" --color "$2" --description "$3" --force; }
label run-vm-tests 5319e7 "Run the AD CS integration tests on Azure Windows VMs (needs an approval)"
label dependencies 0366d6 "Dependency updates"
label ci ededed "CI / workflows"
label "autorelease: pending" fbca04 "release-please: release PR not yet released"
label "autorelease: tagged" 0e8a16 "release-please: released"

echo "==> environments $ENV_MAIN (main only) and $ENV_PR (required reviewers)"
try "environment $ENV_MAIN: deployments from main only" \
  gh api -X PUT "repos/$REPO/environments/$ENV_MAIN" --silent --input - <<'JSON'
{ "wait_timer": 0, "reviewers": null, "can_admins_bypass": false,
  "deployment_branch_policy": { "protected_branches": false, "custom_branch_policies": true } }
JSON
policies=$(gh api "repos/$REPO/environments/$ENV_MAIN/deployment-branch-policies" --jq '.branch_policies[] | "\(.id)\t\(.name)\t\(.type)"')
if [ -z "$(awk -F'\t' '$2 == "main" && $3 == "branch"' <<<"$policies")" ]; then
  try "environment $ENV_MAIN: branch policy main" \
    gh api -X POST "repos/$REPO/environments/$ENV_MAIN/deployment-branch-policies" --silent -f name=main -f type=branch
fi
while IFS=$'\t' read -r pid pname ptype; do
  [ -z "$pid" ] && continue
  if [ "$pname" != main ] || [ "$ptype" != branch ]; then
    try "environment $ENV_MAIN: remove branch policy $pname" \
      gh api -X DELETE "repos/$REPO/environments/$ENV_MAIN/deployment-branch-policies/$pid" --silent
  fi
done <<<"$policies"

reviewers_json=""
for u in $REVIEWERS; do
  uid=$(gh api "users/$u" --jq .id) || { fail "reviewer $u not found"; continue; }
  reviewers_json+="${reviewers_json:+,}{\"type\":\"User\",\"id\":${uid}}"
done
try "environment $ENV_PR: required reviewers ($REVIEWERS), no admin bypass" \
  gh api -X PUT "repos/$REPO/environments/$ENV_PR" --silent --input - <<JSON
{ "wait_timer": 0, "prevent_self_review": false, "can_admins_bypass": false,
  "reviewers": [${reviewers_json}], "deployment_branch_policy": null }
JSON

# Verify what GitHub stored, not just that the calls returned 200.
main_env=$(gh api "repos/$REPO/environments/$ENV_MAIN")
[ "$(jq -r '.deployment_branch_policy.custom_branch_policies' <<<"$main_env")" = true ] &&
  [ "$(gh api "repos/$REPO/environments/$ENV_MAIN/deployment-branch-policies" --jq '[.branch_policies[].name] | join(",")')" = main ] ||
  fail "environment $ENV_MAIN is not restricted to main"
pr_env=$(gh api "repos/$REPO/environments/$ENV_PR")
[ "$(jq -r '[.protection_rules[] | select(.type == "required_reviewers") | .reviewers[]] | length' <<<"$pr_env")" -ge 1 ] &&
  [ "$(jq -r '.can_admins_bypass' <<<"$pr_env")" = false ] ||
  fail "environment $ENV_PR has no required reviewer or admins can bypass"

# shellcheck source=/dev/null
if [ -n "${AZURE_VARS_FILE:-}" ]; then set -a; . "$AZURE_VARS_FILE"; set +a; fi
for env in "$ENV_MAIN" "$ENV_PR"; do
  for v in AZURE_CLIENT_ID AZURE_TENANT_ID AZURE_SUBSCRIPTION_ID AZURE_CI_RESOURCE_GROUP \
           AZURE_STATE_RESOURCE_GROUP AZURE_STATE_ACCOUNT AZURE_KEYS_RESOURCE_GROUP AZURE_KEYS_VAULT; do
    if [ -n "${!v:-}" ]; then
      try "$env: variable $v" gh variable set "$v" --repo "$REPO" --env "$env" --body "${!v}"
    elif [ -z "$(gh variable list --repo "$REPO" --env "$env" --json name --jq ".[] | select(.name == \"$v\") | .name")" ]; then
      fail "$env: variable $v not set (VM tests cannot run)"
    fi
  done
done

# OpenTofu state encryption passphrase: one value for both environments (cleanup in the main
# environment destroys runs of the PR environment). Generated here, never printed.
has_secret() { [ -n "$(gh secret list --repo "$REPO" --env "$1" --json name --jq '.[] | select(.name == "TF_STATE_PASSPHRASE") | .name')" ]; }
main_has=0; pr_has=0
has_secret "$ENV_MAIN" && main_has=1
has_secret "$ENV_PR" && pr_has=1
if [ "$main_has$pr_has" = 00 ] || [ "${ROTATE_TF_STATE_PASSPHRASE:-0}" = 1 ]; then
  pass=$(openssl rand -hex 32)
  # From stdin, so the value never appears in a process list.
  set_pass() { printf '%s' "$pass" | gh secret set TF_STATE_PASSPHRASE --repo "$REPO" --env "$1"; }
  try "$ENV_MAIN: secret TF_STATE_PASSPHRASE" set_pass "$ENV_MAIN"
  try "$ENV_PR: secret TF_STATE_PASSPHRASE" set_pass "$ENV_PR"
  unset pass
elif [ "$main_has$pr_has" = 11 ]; then
  ok "secret TF_STATE_PASSPHRASE present in both environments"
else
  fail "TF_STATE_PASSPHRASE exists in only one environment; rerun with ROTATE_TF_STATE_PASSPHRASE=1 (no run may be in flight)"
fi

echo
[ "${#unavailable[@]}" -eq 0 ] || printf 'Not available on this plan (expected): %s\n' "${unavailable[*]}"
if [ "${#failures[@]}" -gt 0 ]; then
  printf 'FAILED (%s):\n' "${#failures[@]}" >&2
  printf '  - %s\n' "${failures[@]}" >&2
  exit 1
fi
echo "all settings applied"
