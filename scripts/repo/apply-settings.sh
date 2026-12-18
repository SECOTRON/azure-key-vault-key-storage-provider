#!/usr/bin/env bash
# Applies the repository settings, security features, rulesets, labels and the Azure CI
# environment. Idempotent: run again after changing anything here or in .github/rulesets/.
#
# Usage: GH_TOKEN=... REPO=SECOTRON/azure-key-vault-key-storage-provider scripts/repo/apply-settings.sh
# Optional: the AZURE_* values printed by scripts/azure/bootstrap-ci.sh, in the environment
#           or in a file named by AZURE_VARS_FILE (KEY=VALUE lines).
# ok() always succeeds, so "cmd && ok || warn" is a safe if/else here.
# shellcheck disable=SC2015
set -euo pipefail
cd "$(dirname "$0")/../.."
REPO="${REPO:?set REPO=owner/name}"
ok() { printf '  ✓ %s\n' "$1"; }
warn() { printf '  ! %s\n' "$1" >&2; }

echo "==> repository settings"
gh api -X PATCH "repos/$REPO" --silent \
  -F has_issues=true -F has_discussions=true -F has_projects=false -F has_wiki=false \
  -F allow_squash_merge=true -F allow_rebase_merge=true -F allow_merge_commit=false \
  -F allow_auto_merge=false -F delete_branch_on_merge=true -F allow_update_branch=true \
  -f squash_merge_commit_title=PR_TITLE -f squash_merge_commit_message=PR_BODY \
  -F web_commit_signoff_required=false \
  -f description="CNG Key Storage Provider that keeps AD CS certificate authority keys in Azure Key Vault (Standard, Premium HSM, Managed HSM)" \
  -f homepage="https://www.secotron.eu"
gh api -X PUT "repos/$REPO/topics" --silent \
  -f 'names[]=adcs' -f 'names[]=azure-key-vault' -f 'names[]=pki' -f 'names[]=certificate-authority' \
  -f 'names[]=cng' -f 'names[]=hsm' -f 'names[]=ksp' -f 'names[]=windows-server' -f 'names[]=rust'
ok "issues, discussions, squash + rebase only, delete merged branches, topics"

echo "==> security features"
public=$(gh api "repos/$REPO" --jq '.visibility == "public"')
if [ "$public" = true ]; then
  gh api -X PATCH "repos/$REPO" --silent --input - <<'JSON' && ok "secret scanning + push protection" || warn "secret scanning settings"
{ "security_and_analysis": {
    "secret_scanning": { "status": "enabled" },
    "secret_scanning_push_protection": { "status": "enabled" },
    "secret_scanning_non_provider_patterns": { "status": "enabled" },
    "secret_scanning_validity_checks": { "status": "enabled" } } }
JSON
  gh api -X PUT "repos/$REPO/private-vulnerability-reporting" --silent && ok "private vulnerability reporting" || warn "private vulnerability reporting"
else
  warn "repository is private: secret scanning / PVR need it public (or GitHub Advanced Security)"
fi
gh api -X PUT "repos/$REPO/vulnerability-alerts" --silent && ok "Dependabot alerts" || warn "Dependabot alerts"
gh api -X PUT "repos/$REPO/automated-security-fixes" --silent && ok "Dependabot security updates" || warn "Dependabot security updates"
gh api -X PUT "repos/$REPO/immutable-releases" --silent && ok "immutable releases" || warn "immutable releases (enable in Settings → General → Releases)"
gh api -X PUT "repos/$REPO/actions/permissions/workflow" --silent \
  -f default_workflow_permissions=read -F can_approve_pull_request_reviews=false && ok "GITHUB_TOKEN read-only by default"
gh api -X PUT "repos/$REPO/actions/permissions" --silent -F enabled=true -f allowed_actions=all \
  -F sha_pinning_required=true 2>/dev/null && ok "actions must be SHA-pinned" || warn "SHA pinning policy (not available on this plan?)"

echo "==> rulesets"
existing=$(gh api "repos/$REPO/rulesets" --jq '.[] | "\(.id)\t\(.name)"')
for f in .github/rulesets/*.json; do
  name=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["name"])' "$f")
  id=$(awk -F'\t' -v n="$name" '$2 == n { print $1 }' <<<"$existing")
  if [ -n "$id" ]; then
    gh api -X PUT "repos/$REPO/rulesets/$id" --input "$f" --silent && ok "ruleset '$name' updated" || warn "ruleset '$name'"
  else
    gh api -X POST "repos/$REPO/rulesets" --input "$f" --silent && ok "ruleset '$name' created" || warn "ruleset '$name' (Copilot code review needs Copilot on the account)"
  fi
done

echo "==> labels"
label() { gh label create "$1" --repo "$REPO" --color "$2" --description "$3" --force >/dev/null && ok "label $1"; }
label run-vm-tests 5319e7 "Run the AD CS integration tests on Azure Windows VMs"
label dependencies 0366d6 "Dependency updates"
label ci ededed "CI / workflows"
label "autorelease: pending" fbca04 "release-please: release PR not yet released"
label "autorelease: tagged" 0e8a16 "release-please: released"

echo "==> environment azure-vm-tests"
gh api -X PUT "repos/$REPO/environments/azure-vm-tests" --silent && ok "environment"
# shellcheck source=/dev/null
if [ -n "${AZURE_VARS_FILE:-}" ]; then set -a; . "$AZURE_VARS_FILE"; set +a; fi
for v in AZURE_CLIENT_ID AZURE_TENANT_ID AZURE_SUBSCRIPTION_ID AZURE_CI_RESOURCE_GROUP AZURE_STATE_ACCOUNT AZURE_KEYS_RESOURCE_GROUP AZURE_KEYS_VAULT; do
  if [ -n "${!v:-}" ]; then
    gh variable set "$v" --repo "$REPO" --env azure-vm-tests --body "${!v}" && ok "variable $v"
  else
    warn "$v not set: VM tests cannot log in to Azure"
  fi
done
