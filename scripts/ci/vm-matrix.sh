#!/usr/bin/env bash
# Backticks in printf formats are Markdown code spans, not command substitution.
# shellcheck disable=SC2016
# Runs the on-VM suite once per CA key on an already provisioned test environment and writes
# a job summary. Used by the "VM tests" workflow; also works locally after `make vm-up`.
#
# Env: CA_KEYS     space-separated keys to build the test CA on (default: StdRsa PremRsa StdEc PremEc StdRsa3072 StdEcP384)
#      SUB_CA_KEY  the run on this key also tests a subordinate CA (default: StdRsa; "none" to skip)
#      IMAGE       label for the summary (e.g. 2022-datacenter-azure-edition)
#      CREATE_TEST  0 skips the key creation step (otherwise: in the first suite of the image)
#      DOCS_TEST / MIGRATION_TEST  0 skips the quick start / troubleshooting or migration guide stage
set -uo pipefail
cd "$(dirname "$0")/../.." || exit 1
# shellcheck source=scripts/ci/summary.sh
. scripts/ci/summary.sh
# CI state is encrypted; the test scripts read tofu outputs, so they need the same config.
if [ -n "${TF_STATE_PASSPHRASE:-}" ]; then
  # shellcheck source=scripts/ci/tofu-encryption.sh
  . scripts/ci/tofu-encryption.sh || exit 1
fi

keys="${CA_KEYS:-StdRsa PremRsa StdEc PremEc StdRsa3072 StdEcP384}"
sub_ca_key="${SUB_CA_KEY:-StdRsa}"
image="${IMAGE:-$(tofu -chdir=infra output -raw vm_image_sku 2>/dev/null || echo unknown)}"
mkdir -p target
overall=0

{
  printf '## On-VM tests: `%s`\n\n' "$image"
  printf '| CA key | Result | Steps | Duration |\n| --- | --- | --- | --- |\n'
} | summary

create="${CREATE_TEST:-1}"   # key creation (create, sign, decrypt, delete): once per image
for k in $keys; do
  start=$(date +%s)
  scripts/ci/az-relogin.sh   # fresh OIDC login per suite (no-op outside Actions)
  sub=0; label="$k"
  if [ "$k" = "$sub_ca_key" ]; then sub=1; label="$k + subordinate CA"; fi
  if [ "$create" = 1 ]; then label="$label + key creation"; fi
  KEEP_VM=1 RESET_CA=1 SUB_CA=$sub CA_KEY="$k" CREATE_TEST=$create ./scripts/azure/test.sh > "target/vm-$k.out" 2>&1
  rc=$?
  secs=$(( $(date +%s) - start ))
  steps=$(grep -E '^[0-9]+ steps, [0-9]+ passed, [0-9]+ failed' "target/vm-$k.out" | tail -1)
  if [ $rc -eq 0 ]; then res=success; else res=failure; overall=1; fi
  printf '| %s | %s | %s | %ss |\n' "$label" "$(result_label $res)" "${steps:-no result}" "$secs" | summary
  create=0
done

# The quick start and troubleshooting commands (docs/), exactly as documented.
if [ "${DOCS_TEST:-1}" = 1 ]; then
  start=$(date +%s)
  scripts/ci/az-relogin.sh
  KEEP_VM=1 ./scripts/azure/docs-test.sh > target/vm-docs.out 2>&1
  rc=$?
  secs=$(( $(date +%s) - start ))
  steps=$(grep -E '^[0-9]+ steps, [0-9]+ passed, [0-9]+ failed' target/vm-docs.out | tail -1)
  if [ $rc -eq 0 ]; then res=success; else res=failure; overall=1; fi
  printf '| docs (quick start + troubleshooting) | %s | %s | %ss |\n' "$(result_label $res)" "${steps:-no result}" "$secs" | summary
  keys="$keys docs"
fi

# docs/setups/adcs-migrate-existing-ca.md: an existing software-key CA converted in place to a Key Vault key.
if [ "${MIGRATION_TEST:-1}" = 1 ]; then
  start=$(date +%s)
  scripts/ci/az-relogin.sh
  KEEP_VM=1 ./scripts/azure/migration-test.sh > target/vm-migration.out 2>&1
  rc=$?
  secs=$(( $(date +%s) - start ))
  steps=$(grep -E '^[0-9]+ steps, [0-9]+ passed, [0-9]+ failed' target/vm-migration.out | tail -1)
  if [ $rc -eq 0 ]; then res=success; else res=failure; overall=1; fi
  printf '| migration (migration guide, in place) | %s | %s | %ss |\n' "$(result_label $res)" "${steps:-no result}" "$secs" | summary
  keys="$keys migration"
fi

for k in $keys; do
  if grep -q '^FAIL ' "target/vm-$k.out"; then
    { printf '\n### Failures with `%s`\n\n' "$k"; grep '^FAIL ' "target/vm-$k.out" | sort -u | sed 's/^/- /'; } | summary
  fi
  details "Full output with $k" "target/vm-$k.out" 120
done
exit $overall
