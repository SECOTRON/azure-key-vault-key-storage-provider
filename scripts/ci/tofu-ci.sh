#!/usr/bin/env bash
# OpenTofu for CI: remote state per run (keyless, OIDC) in the state account, encrypted with
# OpenTofu state encryption (see tofu-encryption.sh).
# Usage: tofu-ci.sh apply|destroy|init   (init: only attach the run's state, e.g. to read outputs)
# Env:   RUN_ID, IMAGE, CI_RESOURCE_GROUP, STATE_ACCOUNT, TF_STATE_PASSPHRASE,
#        KEYS_VAULT, KEYS_RESOURCE_GROUP   persistent Premium vault with the HSM test keys
#        STATE_RESOURCE_GROUP (optional)
#        ENABLE_DOMAIN_CONTROLLER=true   add the domain controller (vm-tests-enterprise.yml)
#        TTL_HOURS=n                     soak: lifetime for vm-cleanup, no daily auto-shutdown
#        SPOT=true                       apply: Spot VMs; when Azure refuses them (capacity,
#                                        Spot vCPU quota), apply again with regular VMs
set -euo pipefail
cd "$(dirname "$0")/../.."
: "${RUN_ID:?}" "${CI_RESOURCE_GROUP:?}" "${STATE_ACCOUNT:?}" "${KEYS_VAULT:?}" "${KEYS_RESOURCE_GROUP:?}"
case "${1:-}" in apply|destroy|init) ;; *) echo "usage: $0 apply|destroy|init" >&2; exit 2 ;; esac
# Run ids end up in a blob name and in resource names.
[[ "$RUN_ID" =~ ^[A-Za-z0-9-]{1,40}$ ]] || { echo "invalid RUN_ID" >&2; exit 2; }
[[ "$KEYS_VAULT$KEYS_RESOURCE_GROUP" =~ ^[A-Za-z0-9_.-]+$ ]] || { echo "invalid KEYS_VAULT / KEYS_RESOURCE_GROUP" >&2; exit 2; }
# shellcheck source=scripts/ci/tofu-encryption.sh
. scripts/ci/tofu-encryption.sh

cp ci/backend_override.tf infra/backend_override.tf
backend=(-backend-config="storage_account_name=${STATE_ACCOUNT}"
         -backend-config="container_name=tfstate"
         -backend-config="key=ci/${RUN_ID}.tfstate")
if [ -n "${STATE_RESOURCE_GROUP:-}" ]; then
  backend+=(-backend-config="resource_group_name=${STATE_RESOURCE_GROUP}")
fi
tofu -chdir=infra init -input=false -reconfigure "${backend[@]}"
[ "$1" = init ] && exit 0
vars=(-var "run_id=${RUN_ID}" -var "existing_resource_group=${CI_RESOURCE_GROUP}"
      -var "vm_image_sku=${IMAGE:-2022-datacenter-azure-edition}" -var "purge_vaults=false"
      -var "operator_principal_type=ServicePrincipal" -var "enable_create_test=true"
      -var "existing_premium_vault={ name = \"${KEYS_VAULT}\", resource_group = \"${KEYS_RESOURCE_GROUP}\" }")
if [ "${ENABLE_DOMAIN_CONTROLLER:-false}" = true ]; then vars+=(-var "enable_domain_controller=true"); fi
if [ -n "${TTL_HOURS:-}" ]; then
  [[ "$TTL_HOURS" =~ ^[0-9]{1,2}$ ]] || { echo "invalid TTL_HOURS" >&2; exit 2; }
  vars+=(-var "ttl_hours=${TTL_HOURS}" -var "auto_shutdown=false")
fi
if [ "$1" = apply ] && [ "${SPOT:-false}" = true ]; then
  log=$(mktemp)
  if tofu -chdir=infra apply -input=false -auto-approve "${vars[@]}" -var spot=true 2>&1 | tee "$log"; [ "${PIPESTATUS[0]}" -eq 0 ]; then
    rm -f "$log"; echo "::notice::Spot VMs"; exit 0
  fi
  # Only a Spot refusal falls back; any other failure stays a failure.
  if ! grep -Eqi 'lowpriority|spot|SkuNotAvailable|AllocationFailed|OverconstrainedAllocationRequest|OperationNotAllowed.*quota' "$log"; then
    rm -f "$log"; exit 1
  fi
  rm -f "$log"
  echo "::warning::Azure refused Spot VMs (capacity or Spot vCPU quota); applying again with regular VMs"
  # A refused Spot VM was never created; the regular one replaces it (priority forces a new VM).
fi
tofu -chdir=infra "$1" -input=false -auto-approve "${vars[@]}"
