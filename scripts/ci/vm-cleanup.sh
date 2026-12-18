#!/usr/bin/env bash
# Backticks in printf formats are Markdown code spans, not command substitution.
# shellcheck disable=SC2016
# Destroys CI test environments older than MAX_AGE_HOURS (default 4) and writes a summary.
#  1. every per-run state blob older than the cutoff: `tofu destroy` with that state
#  2. any resource still tagged as a CI test resource and older than the cutoff: az delete
# Env: CI_RESOURCE_GROUP, STATE_ACCOUNT, MAX_AGE_HOURS
set -uo pipefail
cd "$(dirname "$0")/../.." || exit 1
# shellcheck source=scripts/ci/summary.sh
. scripts/ci/summary.sh
: "${CI_RESOURCE_GROUP:?}" "${STATE_ACCOUNT:?}"
max_age=${MAX_AGE_HOURS:-4}
cutoff=$(date -u -d "-${max_age} hours" +%Y-%m-%dT%H:%M:%SZ 2>/dev/null || date -u -v-"${max_age}"H +%Y-%m-%dT%H:%M:%SZ)
{ printf '## VM cleanup\n\nCutoff: `%s` (older than %s h)\n\n| Item | Action | Result |\n| --- | --- | --- |\n' "$cutoff" "$max_age"; } | summary
found=0

# 1. Stale per-run states.
while read -r blob modified; do
  [ -z "$blob" ] && continue
  [[ "$modified" > "$cutoff" ]] && continue
  found=1
  run_id=$(basename "$blob" .tfstate)
  if RUN_ID="$run_id" scripts/ci/tofu-ci.sh destroy > "/tmp/destroy-$run_id.log" 2>&1; then
    az storage blob delete --auth-mode login --account-name "$STATE_ACCOUNT" -c tfstate -n "$blob" -o none
    printf '| state `%s` | tofu destroy | %s |\n' "$run_id" "$(result_label success)" | summary
  else
    printf '| state `%s` | tofu destroy | %s |\n' "$run_id" "$(result_label failure)" | summary
    details "destroy log $run_id" "/tmp/destroy-$run_id.log" 40
  fi
done < <(az storage blob list --auth-mode login --account-name "$STATE_ACCOUNT" -c tfstate --prefix ci/ \
           --query "[].[name, properties.lastModified]" -o tsv 2>/dev/null)

# 2. Tagged leftovers without state (e.g. state never written). VMs first, then the rest,
#    in a few passes because of dependencies (NIC before VNet, and so on).
for pass in 1 2 3; do
  ids=$(az resource list -g "$CI_RESOURCE_GROUP" --tag purpose=akv-ksp-testing \
          --query "[?tags.created < '${cutoff}'].id" -o tsv 2>/dev/null)
  [ -z "$ids" ] && break
  found=1
  mapfile -t vms < <(grep '/virtualMachines/' <<<"$ids" || true)
  [ "${#vms[@]}" -gt 0 ] && [ -n "${vms[0]}" ] && az vm delete --ids "${vms[@]}" --yes --force-deletion true -o none 2>/dev/null
  rest=$(grep -v '/virtualMachines/' <<<"$ids" || true)
  for id in $rest; do
    if az resource delete --ids "$id" -o none 2>/dev/null; then
      printf '| `%s` | delete (pass %s) | %s |\n' "${id##*/}" "$pass" "$(result_label success)" | summary
    fi
  done
done

[ "$found" = 0 ] && printf '| — | nothing older than the cutoff | %s |\n' "$(result_label success)" | summary
exit 0
