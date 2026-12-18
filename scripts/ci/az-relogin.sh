#!/usr/bin/env bash
# Refreshes the Azure CLI login of a GitHub Actions job with a new GitHub OIDC token.
# azure/login exchanges one OIDC token at the start of the job; the CLI keeps using it as the
# client assertion for every new access token, and Entra ID rejects it after a few minutes
# (AADSTS700024). Long jobs call this before each stage. No-op outside GitHub Actions.
# Env: ARM_CLIENT_ID, ARM_TENANT_ID, ARM_SUBSCRIPTION_ID (set by the workflows)
set -euo pipefail
if [ -z "${ACTIONS_ID_TOKEN_REQUEST_URL:-}" ] || [ -z "${ACTIONS_ID_TOKEN_REQUEST_TOKEN:-}" ]; then
  exit 0
fi
: "${ARM_CLIENT_ID:?}" "${ARM_TENANT_ID:?}" "${ARM_SUBSCRIPTION_ID:?}"
token=$(curl -fsS -H "Authorization: bearer ${ACTIONS_ID_TOKEN_REQUEST_TOKEN}" \
  "${ACTIONS_ID_TOKEN_REQUEST_URL}&audience=api://AzureADTokenExchange" | jq -r '.value // empty')
[ -n "$token" ] || { echo "az-relogin: no OIDC token from GitHub" >&2; exit 1; }
echo "::add-mask::${token}"
az login --service-principal -u "$ARM_CLIENT_ID" --tenant "$ARM_TENANT_ID" \
  --federated-token "$token" --allow-no-subscriptions -o none
az account set --subscription "$ARM_SUBSCRIPTION_ID"
echo "az-relogin: Azure CLI login refreshed"
