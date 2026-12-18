#!/usr/bin/env bash
# One-time (idempotent) setup of the Azure side of the "VM tests" and "VM cleanup" workflows.
# Run as someone who can create app registrations and assign roles in the subscription.
#
# Creates:
#   - resource group  rg-akvksp-ci                   (all CI test resources live here)
#   - storage account (keyless) + container tfstate  (per-run OpenTofu state)
#   - app registration "secotron-akv-ksp-ci" with ONE federated credential:
#       GitHub environment azure-vm-tests of the repository (no client secret exists);
#       the subject format is read from GitHub (needs gh logged in to the repo owner)
#   - roles, all scoped to rg-akvksp-ci only:
#       Contributor
#       Role Based Access Control Administrator, restricted by an ABAC condition to granting
#         only Key Vault Crypto Officer / Key Vault Crypto User / Storage Blob Data Contributor
#       Storage Blob Data Contributor on the state account
# Then: `make shared-apply` (infra/shared: the persistent Premium vault with the HSM test keys
# every run reuses, and the CI identity's limited rights on it). Its outputs are the
# AZURE_KEYS_* values printed below.
# Prints the repository variables to set (scripts/repo/apply-settings.sh sets them).
set -euo pipefail
REPO="${REPO:?set REPO=Owner/name exactly as GitHub reports it (case matters for OIDC)}"
LOC="${LOC:-westeurope}"
RG="${RG:-rg-akvksp-ci}"
APP_NAME="${APP_NAME:-secotron-akv-ksp-ci}"
ENVIRONMENT="${ENVIRONMENT:-azure-vm-tests}"

SUB=$(az account show --query id -o tsv)
TENANT=$(az account show --query tenantId -o tsv)
ME=$(az ad signed-in-user show --query id -o tsv)

az group create -n "$RG" -l "$LOC" --tags purpose=akv-ksp-ci-root -o none
RG_ID=$(az group show -n "$RG" --query id -o tsv)

STATE=$(az storage account list -g "$RG" --query "[?tags.purpose=='akv-ksp-ci-state'].name | [0]" -o tsv)
if [ -z "$STATE" ]; then
  STATE="akvkspci$(openssl rand -hex 4)"
  az storage account create -g "$RG" -n "$STATE" -l "$LOC" --sku Standard_LRS --kind StorageV2 \
    --min-tls-version TLS1_2 --allow-shared-key-access false --allow-blob-public-access false \
    --tags purpose=akv-ksp-ci-state -o none
fi
STATE_ID=$(az storage account show -g "$RG" -n "$STATE" --query id -o tsv)
az role assignment create --assignee-object-id "$ME" --assignee-principal-type User \
  --role "Storage Blob Data Contributor" --scope "$STATE_ID" -o none 2>/dev/null || true
for _ in $(seq 1 12); do
  az storage container create --auth-mode login --account-name "$STATE" -n tfstate -o none 2>/dev/null && break
  sleep 10   # data-plane RBAC propagation
done

APP_ID=$(az ad app list --display-name "$APP_NAME" --query "[0].appId" -o tsv)
[ -z "$APP_ID" ] && APP_ID=$(az ad app create --display-name "$APP_NAME" --sign-in-audience AzureADMyOrg --query appId -o tsv)
SP_ID=$(az ad sp show --id "$APP_ID" --query id -o tsv 2>/dev/null || az ad sp create --id "$APP_ID" --query id -o tsv)

# GitHub's OIDC subject prefix: newer repositories use immutable ids
# (repo:Owner@<id>/name@<id>), older ones repo:Owner/name. Ask GitHub which applies.
PREFIX=$(gh api "repos/${REPO}/actions/oidc/customization/sub" --jq '.sub_claim_prefix // empty' 2>/dev/null || true)
SUBJECT="${PREFIX:-repo:${REPO}}:environment:${ENVIRONMENT}"
existing=$(az ad app federated-credential list --id "$APP_ID" --query "[?subject=='$SUBJECT'] | [0].name" -o tsv)
if [ -z "$existing" ]; then
  az ad app federated-credential create --id "$APP_ID" --parameters "{
    \"name\": \"github-${ENVIRONMENT}\",
    \"issuer\": \"https://token.actions.githubusercontent.com\",
    \"subject\": \"${SUBJECT}\",
    \"description\": \"GitHub Actions environment ${ENVIRONMENT} of ${REPO}\",
    \"audiences\": [\"api://AzureADTokenExchange\"]
  }" -o none
fi

assign() { # role scope [condition]
  if [ -n "${3:-}" ]; then
    az role assignment create --assignee-object-id "$SP_ID" --assignee-principal-type ServicePrincipal \
      --role "$1" --scope "$2" --condition "$3" --condition-version 2.0 -o none 2>/dev/null || true
  else
    az role assignment create --assignee-object-id "$SP_ID" --assignee-principal-type ServicePrincipal \
      --role "$1" --scope "$2" -o none 2>/dev/null || true
  fi
}
role_id() { az role definition list --name "$1" --query "[0].name" -o tsv; }
ALLOWED="$(role_id 'Key Vault Crypto Officer'), $(role_id 'Key Vault Crypto User'), $(role_id 'Storage Blob Data Contributor')"
CONDITION="((!(ActionMatches{'Microsoft.Authorization/roleAssignments/write'})) OR (@Request[Microsoft.Authorization/roleAssignments:RoleDefinitionId] ForAnyOfAnyValues:GuidEquals {${ALLOWED}})) AND ((!(ActionMatches{'Microsoft.Authorization/roleAssignments/delete'})) OR (@Resource[Microsoft.Authorization/roleAssignments:RoleDefinitionId] ForAnyOfAnyValues:GuidEquals {${ALLOWED}}))"

assign "Contributor" "$RG_ID"
assign "Role Based Access Control Administrator" "$RG_ID" "$CONDITION"
assign "Storage Blob Data Contributor" "$STATE_ID"

cat <<OUT
AZURE_CLIENT_ID=$APP_ID
AZURE_TENANT_ID=$TENANT
AZURE_SUBSCRIPTION_ID=$SUB
AZURE_CI_RESOURCE_GROUP=$RG
AZURE_STATE_ACCOUNT=$STATE
AZURE_KEYS_RESOURCE_GROUP=$(tofu -chdir=infra/shared output -raw resource_group 2>/dev/null || echo "<run make shared-apply>")
AZURE_KEYS_VAULT=$(tofu -chdir=infra/shared output -raw vault_name 2>/dev/null || echo "<run make shared-apply>")
OUT
