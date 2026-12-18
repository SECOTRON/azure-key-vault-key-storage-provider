#!/usr/bin/env bash
# OpenTofu for CI: remote state per run (keyless, OIDC) in the CI resource group.
# Usage: tofu-ci.sh apply|destroy        Env: RUN_ID, IMAGE, CI_RESOURCE_GROUP, STATE_ACCOUNT
set -euo pipefail
cd "$(dirname "$0")/../.."
: "${RUN_ID:?}" "${CI_RESOURCE_GROUP:?}" "${STATE_ACCOUNT:?}"
cp ci/backend_override.tf infra/backend_override.tf
tofu -chdir=infra init -input=false -reconfigure \
  -backend-config="storage_account_name=${STATE_ACCOUNT}" \
  -backend-config="container_name=tfstate" \
  -backend-config="key=ci/${RUN_ID}.tfstate"
vars=(-var "run_id=${RUN_ID}" -var "existing_resource_group=${CI_RESOURCE_GROUP}"
      -var "vm_image_sku=${IMAGE:-2022-datacenter-azure-edition}" -var "purge_vaults=false")
case "${1:-}" in
  apply) tofu -chdir=infra apply -input=false -auto-approve "${vars[@]}" ;;
  destroy) tofu -chdir=infra destroy -input=false -auto-approve "${vars[@]}" ;;
  *) echo "usage: $0 apply|destroy" >&2; exit 2 ;;
esac
