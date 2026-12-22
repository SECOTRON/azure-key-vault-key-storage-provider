#!/usr/bin/env bash
# Backticks in printf formats are Markdown code spans, not command substitution.
# shellcheck disable=SC2016
# Destroys CI test environments older than MAX_AGE_HOURS (default 4) and writes a summary.
# An environment may ask for a longer life (soak runs): metadata ttl_hours on its state blob
# and tag ttl_hours on its resources (whole hours, at most 72) replace MAX_AGE_HOURS for it.
#  1. every per-run state blob older than the cutoff: `tofu destroy` with that state
#  2. any resource still tagged as a CI test resource and older than the cutoff: az delete
#  3. Key Vault Crypto User assignments on the persistent HSM test keys whose VM is gone
#     (e.g. the one the quick start step creates during the docs test)
# Env: CI_RESOURCE_GROUP, STATE_ACCOUNT, TF_STATE_PASSPHRASE, KEYS_VAULT, KEYS_RESOURCE_GROUP,
#      ARM_SUBSCRIPTION_ID, MAX_AGE_HOURS (>= 3, default 4)
set -uo pipefail
cd "$(dirname "$0")/../.." || exit 1
# shellcheck source=scripts/ci/summary.sh
. scripts/ci/summary.sh
: "${CI_RESOURCE_GROUP:?}" "${STATE_ACCOUNT:?}" "${TF_STATE_PASSPHRASE:?}"
: "${KEYS_VAULT:?}" "${KEYS_RESOURCE_GROUP:?}" "${ARM_SUBSCRIPTION_ID:?}"
max_age=${MAX_AGE_HOURS:-4}
# A whole number, and never younger than the longest run (build + 150 min VM job), so the
# cleanup can never destroy an environment a running test still uses.
if [[ ! "$max_age" =~ ^[0-9]+$ ]] || [ "$max_age" -lt 3 ]; then
  echo "::error::MAX_AGE_HOURS must be a whole number >= 3 (got '${max_age}')"
  printf '## VM cleanup\n\n%s: nothing done, MAX_AGE_HOURS must be a whole number >= 3 (got `%s`)\n' "$(result_label failure)" "$max_age" | summary
  exit 2
fi
hours_ago() { date -u -d "-$1 hours" +%Y-%m-%dT%H:%M:%SZ 2>/dev/null || date -u -v-"$1"H +%Y-%m-%dT%H:%M:%SZ; }
cutoff=$(hours_ago "$max_age")
# cutoff_for <ttl_hours or empty>: the cutoff for one environment (never shorter than max_age).
cutoff_for() {
  local ttl=${1:-}
  if [[ "$ttl" =~ ^[0-9]{1,2}$ ]] && [ "$ttl" -gt "$max_age" ] && [ "$ttl" -le 72 ]; then hours_ago "$ttl"; else printf '%s' "$cutoff"; fi
}
{ printf '## VM cleanup\n\nCutoff: `%s` (older than %s h)\n\n| Item | Action | Result |\n| --- | --- | --- |\n' "$cutoff" "$max_age"; } | summary
found=0
failed=0

# 1. Stale per-run states.
while read -r blob modified ttl; do
  [ -z "$blob" ] && continue
  [[ "$modified" > "$(cutoff_for "$ttl")" ]] && continue
  found=1
  run_id=$(basename "$blob" .tfstate)
  [[ "$run_id" =~ ^[A-Za-z0-9-]{1,40}$ ]] || { printf '| `%s` | skipped: unexpected name | %s |\n' "$blob" "$(result_label failure)" | summary; continue; }
  scripts/ci/az-relogin.sh || true   # destroys take a while; keep the CLI login fresh
  if RUN_ID="$run_id" scripts/ci/tofu-ci.sh destroy > "/tmp/destroy-$run_id.log" 2>&1; then
    az storage blob delete --auth-mode login --account-name "$STATE_ACCOUNT" -c tfstate -n "$blob" -o none
    printf '| state `%s` | tofu destroy | %s |\n' "$run_id" "$(result_label success)" | summary
  else
    printf '| state `%s` | tofu destroy | %s |\n' "$run_id" "$(result_label failure)" | summary
    failed=1
    details "destroy log $run_id" "/tmp/destroy-$run_id.log" 40
  fi
done < <(az storage blob list --auth-mode login --account-name "$STATE_ACCOUNT" -c tfstate --prefix ci/ \
           --include m --query "[].[name, properties.lastModified, metadata.ttl_hours]" -o tsv 2>/dev/null)

# 2. Tagged leftovers without state (e.g. state never written). VMs first, then the rest,
#    in a few passes because of dependencies (NIC before VNet, and so on).
for pass in 1 2 3; do
  scripts/ci/az-relogin.sh || true
  ids=$(az resource list -g "$CI_RESOURCE_GROUP" --tag purpose=akv-ksp-testing \
          --query "[?tags.created < '${cutoff}'].[id, tags.created, tags.ttl_hours]" -o tsv 2>/dev/null |
        while read -r id created ttl; do [[ "$created" < "$(cutoff_for "$ttl")" ]] && printf '%s\n' "$id"; done)
  [ -z "$ids" ] && break
  found=1
  mapfile -t vms < <(grep '/virtualMachines/' <<<"$ids" || true)
  [ "${#vms[@]}" -gt 0 ] && [ -n "${vms[0]}" ] && az vm delete --ids "${vms[@]}" --yes --force-deletion true -o none 2>/dev/null
  rest=$(grep -v '/virtualMachines/' <<<"$ids" || true)
  for id in $rest; do
    if az resource delete --ids "$id" -o none 2>/dev/null; then
      printf '| `%s` | delete (pass %s) | %s |\n' "${id##*/}" "$pass" "$(result_label success)" | summary
    elif [ "$pass" = 3 ]; then
      printf '| `%s` | delete (pass %s) | %s |\n' "${id##*/}" "$pass" "$(result_label failure)" | summary
      failed=1
    fi
  done
done

# 3. Stale role assignments on the persistent HSM keys: Key Vault Crypto User, below the vault
#    (key scope), for a principal that is no identity of a VM that still exists.
scripts/ci/az-relogin.sh || true
vault_id="/subscriptions/${ARM_SUBSCRIPTION_ID}/resourceGroups/${KEYS_RESOURCE_GROUP}/providers/Microsoft.KeyVault/vaults/${KEYS_VAULT}"
crypto_user=$(az role definition list --name "Key Vault Crypto User" --query "[0].name" -o tsv)
if live=$(az vm list -g "$CI_RESOURCE_GROUP" --query "[].identity.principalId" -o tsv) &&
   assignments=$(az rest --method get \
     --url "https://management.azure.com${vault_id}/providers/Microsoft.Authorization/roleAssignments?api-version=2022-04-01" \
     --query "value[?starts_with(properties.scope, '${vault_id}/keys/') && ends_with(properties.roleDefinitionId, '${crypto_user}') && properties.principalType == 'ServicePrincipal' && properties.createdOn < '${cutoff}'].[id, properties.principalId]" \
     -o tsv); then
  while read -r aid principal; do
    [ -z "$aid" ] && continue
    grep -qx "$principal" <<<"$live" && continue
    found=1
    if az role assignment delete --ids "$aid" -o none; then
      printf '| role assignment for `%s` | delete | %s |\n' "$principal" "$(result_label success)" | summary
    else
      printf '| role assignment for `%s` | delete | %s |\n' "$principal" "$(result_label failure)" | summary
      failed=1
    fi
  done <<<"$assignments"
else
  printf '| role assignments on `%s` | list | %s |\n' "$KEYS_VAULT" "$(result_label failure)" | summary
  failed=1
fi

[ "$found" = 0 ] && printf '| — | nothing older than the cutoff | %s |\n' "$(result_label success)" | summary
# Fail the run when something could not be removed, so it shows up in the Actions UI.
exit $failed
