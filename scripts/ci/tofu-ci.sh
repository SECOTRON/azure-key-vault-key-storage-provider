#!/usr/bin/env bash
# OpenTofu for CI: remote state per run (keyless, OIDC) in the CI resource group.
# Usage: tofu-ci.sh apply|destroy
# Env:   RUN_ID, IMAGE, CI_RESOURCE_GROUP, STATE_ACCOUNT,
#        KEYS_VAULT, KEYS_RESOURCE_GROUP   persistent Premium vault with the HSM test keys
set -euo pipefail
cd "$(dirname "$0")/../.."
: "${RUN_ID:?}" "${CI_RESOURCE_GROUP:?}" "${STATE_ACCOUNT:?}" "${KEYS_VAULT:?}" "${KEYS_RESOURCE_GROUP:?}"
[[ "$KEYS_VAULT$KEYS_RESOURCE_GROUP" =~ ^[A-Za-z0-9_.-]+$ ]] || { echo "invalid KEYS_VAULT / KEYS_RESOURCE_GROUP" >&2; exit 2; }
cp ci/backend_override.tf infra/backend_override.tf
tofu -chdir=infra init -input=false -reconfigure \
  -backend-config="storage_account_name=${STATE_ACCOUNT}" \
  -backend-config="container_name=tfstate" \
  -backend-config="key=ci/${RUN_ID}.tfstate"
vars=(-var "run_id=${RUN_ID}" -var "existing_resource_group=${CI_RESOURCE_GROUP}"
      -var "vm_image_sku=${IMAGE:-2022-datacenter-azure-edition}" -var "purge_vaults=false"
      -var "existing_premium_vault={ name = \"${KEYS_VAULT}\", resource_group = \"${KEYS_RESOURCE_GROUP}\" }")
case "${1:-}" in
  apply) tofu -chdir=infra apply -input=false -auto-approve "${vars[@]}" ;;
  destroy) tofu -chdir=infra destroy -input=false -auto-approve "${vars[@]}" ;;
  *) echo "usage: $0 apply|destroy" >&2; exit 2 ;;
esac
