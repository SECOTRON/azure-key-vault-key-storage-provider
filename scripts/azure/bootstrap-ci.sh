#!/usr/bin/env bash
# One-time, idempotent setup of the Azure side of the "VM tests" and "VM cleanup" workflows.
# Run as an Owner of the subscription who can create app registrations. Re-run any time: it
# converges to the state below and fails loudly when something does not match.
#
# Resource groups
#   rg-akvksp-ci        per-run test resources (VMs, Standard vaults, storage, ...)
#   rg-akvksp-ci-state  OpenTofu state account (keyless, versioning + soft delete), CanNotDelete lock
#   rg-akvksp-ci-keys   persistent Premium vault with the HSM test keys: NOT created here but by
#                       infra/shared (`make shared-apply`, own state in container
#                       tfstate-shared), together with the CI identity's rights on it
# Identity: app registration "secotron-akv-ksp-ci", no secret, one federated credential per
#   GitHub environment (subject read from GitHub, immutable ids):
#     azure-vm-tests     main only (schedule, dispatch on main, cleanup)
#     azure-vm-tests-pr  required reviewer (pull requests, dispatch on other branches)
# Roles of the CI identity, nothing at subscription level:
#   rg-akvksp-ci    custom role "AKV KSP CI test resources" (compute, network, key vault,
#                   storage without account keys/SAS, monitoring, dev test schedules; no
#                   managed identities) + Role Based Access Control Administrator limited by
#                   an ABAC condition to Key Vault Crypto Officer / Crypto User / Storage Blob
#                   Data Contributor / "AKV KSP CI Key Creator" for service principals
#   tfstate container   Storage Blob Data Contributor (container scope only)
#   keys vault      (infra/shared) Reader + Key Vault Reader + Role Based Access Control
#                   Administrator limited to Key Vault Crypto User for service principals
#   cost groups     Cost Management Reader on rg-akvksp-ci, -state, -keys and the signing group
#                   (SIGNING_RG), for the "CI costs" workflow (scripts/ci/ci-costs.py)
# Guard rails on rg-akvksp-ci: Azure Policy denies user-assigned identities and federated
#   credentials and limits VM sizes; a monthly budget alert covers all three groups.
#
# Usage: REPO=SECOTRON/azure-key-vault-key-storage-provider BUDGET_EMAIL=you@example.com \
#          scripts/azure/bootstrap-ci.sh
# Needs: az (Owner), gh logged in with admin on the repository. Prints the variables for
#        scripts/repo/apply-settings.sh (AZURE_VARS_FILE).
set -euo pipefail
REPO="${REPO:?set REPO=Owner/name exactly as GitHub reports it}"
BUDGET_EMAIL="${BUDGET_EMAIL:?set BUDGET_EMAIL (budget alert recipient)}"
BUDGET_AMOUNT="${BUDGET_AMOUNT:-100}"
LOC="${LOC:-westeurope}"
RG="${RG:-rg-akvksp-ci}"
STATE_RG="${STATE_RG:-rg-akvksp-ci-state}"
KEYS_RG="${KEYS_RG:-rg-akvksp-ci-keys}"
SIGNING_RG="${SIGNING_RG:-rg-secotron-codesigning}"
APP_NAME="${APP_NAME:-secotron-akv-ksp-ci}"
ENVIRONMENTS=(azure-vm-tests azure-vm-tests-pr)
ALLOWED_VM_SIZES="${ALLOWED_VM_SIZES:-Standard_D2s_v7 Standard_D2s_v6 Standard_D2s_v5 Standard_D2as_v5 Standard_B2ms}"
ROLE_NAME="AKV KSP CI test resources"
# samples/roles/key-creator.json plus keys encrypt/decrypt, assignable in the test resource group
# only: the domain controller's identity creates the DNSSEC KSK (and the decryption test key) in
# the run's dedicated vault with it.
KEY_CREATOR_ROLE="AKV KSP CI Key Creator"

say() { printf '==> %s\n' "$*"; }
die() { printf 'ERROR: %s\n' "$*" >&2; exit 1; }

SUB=$(az account show --query id -o tsv)
TENANT=$(az account show --query tenantId -o tsv)
ME=$(az ad signed-in-user show --query id -o tsv)

# ---- resource groups -------------------------------------------------------------------
say "resource groups"
az group create -n "$RG" -l "$LOC" --tags purpose=akv-ksp-ci-root -o none
az group create -n "$STATE_RG" -l "$LOC" --tags purpose=akv-ksp-ci-state -o none
RG_ID=$(az group show -n "$RG" --query id -o tsv)

# ---- state account ---------------------------------------------------------------------
say "state account"
STATE=$(az storage account list -g "$STATE_RG" --query "[?tags.purpose=='akv-ksp-ci-state'].name | [0]" -o tsv)
if [ -z "$STATE" ]; then
  STATE="akvkspstate$(openssl rand -hex 4)"
  az storage account create -g "$STATE_RG" -n "$STATE" -l "$LOC" --sku Standard_LRS --kind StorageV2 \
    --min-tls-version TLS1_2 --allow-shared-key-access false --allow-blob-public-access false \
    --https-only true --tags purpose=akv-ksp-ci-state -o none
fi
STATE_ID=$(az storage account show -g "$STATE_RG" -n "$STATE" --query id -o tsv)
az storage account update --ids "$STATE_ID" --allow-shared-key-access false --allow-blob-public-access false \
  --min-tls-version TLS1_2 -o none
az storage account blob-service-properties update --account-name "$STATE" -g "$STATE_RG" \
  --enable-versioning true --enable-delete-retention true --delete-retention-days 30 \
  --enable-container-delete-retention true --container-delete-retention-days 30 -o none
# Management plane: no data-plane role for the person running this script is needed.
az storage container-rm create --storage-account "$STATE" -g "$STATE_RG" -n tfstate --public-access off -o none 2>/dev/null ||
  az storage container-rm show --storage-account "$STATE" -g "$STATE_RG" -n tfstate -o none
# infra/shared keeps its state in its own container, which the CI identity cannot reach.
az storage container-rm create --storage-account "$STATE" -g "$STATE_RG" -n tfstate-shared --public-access off -o none 2>/dev/null ||
  az storage container-rm show --storage-account "$STATE" -g "$STATE_RG" -n tfstate-shared -o none
CONTAINER_ID="${STATE_ID}/blobServices/default/containers/tfstate"
# The operator (make shared-apply, local runs against CI state) reads and writes state blobs.
if [ -z "$(az role assignment list --assignee "$ME" --role "Storage Blob Data Contributor" --scope "$STATE_ID" --query "[?scope=='${STATE_ID}'].id | [0]" -o tsv)" ]; then
  az role assignment create --assignee-object-id "$ME" --assignee-principal-type User \
    --role "Storage Blob Data Contributor" --scope "$STATE_ID" -o none
fi
if [ -z "$(az lock list -g "$STATE_RG" --query "[?level=='CanNotDelete'].name | [0]" -o tsv)" ]; then
  az lock create -n do-not-delete-ci-state -g "$STATE_RG" --lock-type CanNotDelete \
    --notes "OpenTofu state of the VM test runs" -o none
fi

# ---- persistent HSM test keys: managed by infra/shared (make shared-apply) --------------
KEYS_VAULT_ID=$(az keyvault list -g "$KEYS_RG" --query "[?tags.purpose=='akv-ksp-ci-keys'].id | [0]" -o tsv 2>/dev/null || true)
KEYS_VAULT=${KEYS_VAULT_ID##*/}
[ -n "$KEYS_VAULT_ID" ] || printf '  ! no persistent HSM vault in %s yet: run make shared-apply after this script\n' "$KEYS_RG" >&2

# ---- app registration and federated credentials ----------------------------------------
say "app registration $APP_NAME"
APP_ID=$(az ad app list --display-name "$APP_NAME" --query "[0].appId" -o tsv)
[ -z "$APP_ID" ] && APP_ID=$(az ad app create --display-name "$APP_NAME" --sign-in-audience AzureADMyOrg --query appId -o tsv)
SP_ID=$(az ad sp show --id "$APP_ID" --query id -o tsv 2>/dev/null || az ad sp create --id "$APP_ID" --query id -o tsv)
[ -n "$SP_ID" ] || die "no service principal for $APP_ID"
[ "$(az ad app credential list --id "$APP_ID" --query 'length(@)' -o tsv)" = 0 ] || die "$APP_NAME has client secrets/certificates; it must only use federated credentials"

# GitHub's OIDC subject prefix (immutable ids: repo:Owner@<id>/name@<id>). Never guess it.
PREFIX=$(gh api "repos/${REPO}/actions/oidc/customization/sub" --jq '.sub_claim_prefix // empty')
[ -n "$PREFIX" ] || die "GitHub returned no OIDC subject prefix for $REPO"
creds=$(az ad app federated-credential list --id "$APP_ID" --query "[].[name, subject, issuer]" -o tsv)
expected=""
for env in "${ENVIRONMENTS[@]}"; do
  subject="${PREFIX}:environment:${env}"
  expected+="${subject}"$'\n'
  if [ -z "$(awk -F'\t' -v s="$subject" '$2 == s' <<<"$creds")" ]; then
    az ad app federated-credential create --id "$APP_ID" --parameters "{
      \"name\": \"github-${env}\",
      \"issuer\": \"https://token.actions.githubusercontent.com\",
      \"subject\": \"${subject}\",
      \"description\": \"GitHub Actions environment ${env} of ${REPO}\",
      \"audiences\": [\"api://AzureADTokenExchange\"]
    }" -o none
  fi
done
creds=$(az ad app federated-credential list --id "$APP_ID" --query "[].[name, subject, issuer]" -o tsv)
for env in "${ENVIRONMENTS[@]}"; do
  n=$(awk -F'\t' -v s="${PREFIX}:environment:${env}" '$2 == s && $3 == "https://token.actions.githubusercontent.com"' <<<"$creds" | wc -l | tr -d ' ')
  [ "$n" = 1 ] || die "expected exactly one federated credential for environment $env, found $n"
done
unexpected=$(awk -F'\t' '{ print $2 }' <<<"$creds" | grep -vxF -f <(printf '%s' "$expected") || true)
[ -z "$unexpected" ] || die "unexpected federated credential subjects on $APP_NAME (remove them): $unexpected"

# ---- custom role for the test resource group -------------------------------------------
say "custom role '$ROLE_NAME'"
ROLE_FILE=$(mktemp); trap 'rm -f "$ROLE_FILE"' EXIT
cat > "$ROLE_FILE" <<JSON
{
  "Name": "${ROLE_NAME}",
  "Description": "VM test environments of SECOTRON azure-key-vault-key-storage-provider CI. Like Contributor for the resource types the tests use, without managed identities, storage account keys or SAS, disk export.",
  "IsCustom": true,
  "Actions": [
    "*/read",
    "Microsoft.Compute/*",
    "Microsoft.Network/*",
    "Microsoft.KeyVault/*",
    "Microsoft.Storage/storageAccounts/*",
    "Microsoft.Insights/*",
    "Microsoft.OperationalInsights/*",
    "Microsoft.AlertsManagement/smartDetectorAlertRules/*",
    "Microsoft.DevTestLab/schedules/*",
    "Microsoft.Resources/deployments/*",
    "Microsoft.Resources/tags/*"
  ],
  "NotActions": [
    "Microsoft.Storage/storageAccounts/listKeys/action",
    "Microsoft.Storage/storageAccounts/regenerateKey/action",
    "Microsoft.Storage/storageAccounts/ListAccountSas/action",
    "Microsoft.Storage/storageAccounts/listServiceSas/action",
    "Microsoft.Compute/disks/beginGetAccess/action",
    "Microsoft.Compute/snapshots/beginGetAccess/action",
    "Microsoft.KeyVault/vaults/accessPolicies/write"
  ],
  "DataActions": [],
  "NotDataActions": [],
  "AssignableScopes": ["${RG_ID}"]
}
JSON
if [ -n "$(az role definition list --custom-role-only true --name "$ROLE_NAME" --scope "$RG_ID" --query '[0].name' -o tsv)" ]; then
  az role definition update --role-definition "$ROLE_FILE" -o none
else
  az role definition create --role-definition "$ROLE_FILE" -o none
fi

say "custom role '$KEY_CREATOR_ROLE'"
KC_FILE=$(mktemp); trap 'rm -f "$ROLE_FILE" "$KC_FILE"' EXIT
jq --arg name "$KEY_CREATOR_ROLE" --arg scope "$RG_ID" \
  '.Name = $name | .AssignableScopes = [$scope] | .DataActions += ["Microsoft.KeyVault/vaults/keys/encrypt/action", "Microsoft.KeyVault/vaults/keys/decrypt/action"] | .Description = "CI copy of samples/roles/key-creator.json plus encrypt/decrypt for the decryption test (SECOTRON azure-key-vault-key-storage-provider). " + .Description' \
  "$(dirname "$0")/../../samples/roles/key-creator.json" > "$KC_FILE"
if [ -n "$(az role definition list --custom-role-only true --name "$KEY_CREATOR_ROLE" --scope "$RG_ID" --query '[0].name' -o tsv)" ]; then
  az role definition update --role-definition "$KC_FILE" -o none
else
  az role definition create --role-definition "$KC_FILE" -o none
fi
KC_ID=""
for _ in $(seq 1 12); do
  KC_ID=$(az role definition list --custom-role-only true --name "$KEY_CREATOR_ROLE" --scope "$RG_ID" --query '[0].name' -o tsv)
  [ -n "$KC_ID" ] && break; sleep 10
done
[ -n "$KC_ID" ] || die "role '$KEY_CREATOR_ROLE' not found after creating it"

# ---- role assignments (exactly these; existing ones with another condition are replaced) --
role_id() { az role definition list --name "$1" --scope "$2" --query "[0].name" -o tsv; }
guids() { local out="" r; for r in "$@"; do out+="${out:+, }$(role_id "$r" /subscriptions/"$SUB")"; done; printf '%s' "$out"; }
# Write: only the listed roles, only to service principals. Delete: the same.
abac() {
  local allowed=$1
  printf '%s' "((!(ActionMatches{'Microsoft.Authorization/roleAssignments/write'})) OR (@Request[Microsoft.Authorization/roleAssignments:RoleDefinitionId] ForAnyOfAnyValues:GuidEquals {${allowed}} AND @Request[Microsoft.Authorization/roleAssignments:PrincipalType] StringEqualsIgnoreCase 'ServicePrincipal')) AND ((!(ActionMatches{'Microsoft.Authorization/roleAssignments/delete'})) OR (@Resource[Microsoft.Authorization/roleAssignments:RoleDefinitionId] ForAnyOfAnyValues:GuidEquals {${allowed}} AND @Resource[Microsoft.Authorization/roleAssignments:PrincipalType] StringEqualsIgnoreCase 'ServicePrincipal'))"
}
RG_CONDITION=$(abac "$(guids 'Key Vault Crypto Officer' 'Key Vault Crypto User' 'Storage Blob Data Contributor'), ${KC_ID}")

# ensure <role> <scope> [condition]: exactly one assignment of the role at exactly that scope.
ensure() {
  local role=$1 scope=$2 cond=${3:-} rid existing ids cur
  rid=$(role_id "$role" "$scope")
  [ -n "$rid" ] || die "role '$role' not found"
  existing=$(az role assignment list --assignee "$SP_ID" --scope "$scope" \
    --query "[?scope=='${scope}' && ends_with(roleDefinitionId, '${rid}')].[id, condition]" -o json)
  ids=$(jq -r '.[][0]' <<<"$existing")
  cur=$(jq -r '.[0][1] // ""' <<<"$existing")
  if [ "$(jq length <<<"$existing")" = 1 ] && [ "$cur" = "$cond" ]; then
    printf '  = %s @ %s\n' "$role" "${scope##*/}"; return 0
  fi
  for id in $ids; do az role assignment delete --ids "$id" -o none; done
  if [ -n "$cond" ]; then
    az role assignment create --assignee-object-id "$SP_ID" --assignee-principal-type ServicePrincipal \
      --role "$rid" --scope "$scope" --condition "$cond" --condition-version 2.0 -o none
  else
    az role assignment create --assignee-object-id "$SP_ID" --assignee-principal-type ServicePrincipal \
      --role "$rid" --scope "$scope" -o none
  fi
  printf '  + %s @ %s\n' "$role" "${scope##*/}"
}
# remove <role> <scope>: no such assignment may exist (e.g. the old Contributor).
remove() {
  local ids
  ids=$(az role assignment list --assignee "$SP_ID" --role "$1" --scope "$2" --query "[?scope=='$2'].id" -o tsv)
  for id in $ids; do az role assignment delete --ids "$id" -o none; printf '  - %s @ %s\n' "$1" "${2##*/}"; done
}

say "role assignments of the CI identity"
CUSTOM_ROLE_ID=$(az role definition list --custom-role-only true --name "$ROLE_NAME" --scope "$RG_ID" --query '[0].name' -o tsv)
for _ in $(seq 1 12); do [ -n "$CUSTOM_ROLE_ID" ] && break; sleep 10
  CUSTOM_ROLE_ID=$(az role definition list --custom-role-only true --name "$ROLE_NAME" --scope "$RG_ID" --query '[0].name' -o tsv); done
ensure "$ROLE_NAME" "$RG_ID"
ensure "Role Based Access Control Administrator" "$RG_ID" "$RG_CONDITION"
ensure "Storage Blob Data Contributor" "$CONTAINER_ID"
# Read-only cost data, one resource group at a time (the "CI costs" workflow queries each).
COST_SCOPES=()
for g in "$RG" "$STATE_RG" "$KEYS_RG" "$SIGNING_RG"; do
  if gid=$(az group show -n "$g" --query id -o tsv 2>/dev/null); then
    COST_SCOPES+=("$gid")
    ensure "Cost Management Reader" "$gid"
  else
    printf '  ! resource group %s not found: no Cost Management Reader there\n' "$g" >&2
  fi
done
remove "Contributor" "$RG_ID"
for legacy in $(az storage account list -g "$RG" --query "[?tags.purpose=='akv-ksp-ci-state'].id" -o tsv); do
  remove "Storage Blob Data Contributor" "$legacy"
  printf '  ! legacy state account %s in %s: delete it once no run uses it\n' "${legacy##*/}" "$RG" >&2
done

# Verify: nothing at subscription level, no broad built-in roles anywhere.
say "verifying the CI identity's access"
all=$(az role assignment list --assignee "$SP_ID" --all --query "[].[roleDefinitionName, scope]" -o tsv)
bad=$(awk -F'\t' -v rg="$RG_ID" -v c="$CONTAINER_ID" -v kv="$KEYS_VAULT_ID" -v cost="${COST_SCOPES[*]}" '
  BEGIN { n = split(cost, cs, " "); for (i = 1; i <= n; i++) costok[cs[i]] = 1 }
  $1 ~ /^(Owner|Contributor|User Access Administrator)$/ { print; next }
  index($2, rg "/") == 1 || $2 == rg || $2 == c || $2 == kv || index($2, kv "/keys/") == 1 { next }
  $1 == "Cost Management Reader" && ($2 in costok) { next }
  { print }' <<<"$all")
[ -z "$bad" ] || die "unexpected role assignments for the CI identity:
$bad"
[ "$CUSTOM_ROLE_ID" = "$(role_id "$ROLE_NAME" "$RG_ID")" ] || die "custom role lookup mismatch"
got=$(az role assignment list --assignee "$SP_ID" --role "Role Based Access Control Administrator" --scope "$RG_ID" \
        --query "[?scope=='${RG_ID}'].condition | [0]" -o tsv)
[ "$got" = "$RG_CONDITION" ] || die "ABAC condition at $RG does not match"
printf '  ok: %s assignment(s), all within the CI scopes\n' "$(wc -l <<<"$all" | tr -d ' ')"

# ---- guard rails: policy and budget ----------------------------------------------------
say "Azure Policy on $RG"
az policy definition create -n akvksp-ci-deny-user-assigned-identities --mode All \
  --display-name "AKV KSP CI: deny user-assigned identities and federated credentials" \
  --rules '{"if":{"anyOf":[{"field":"type","equals":"Microsoft.ManagedIdentity/userAssignedIdentities"},{"field":"type","equals":"Microsoft.ManagedIdentity/userAssignedIdentities/federatedIdentityCredentials"}]},"then":{"effect":"deny"}}' \
  -o none
az policy assignment create -n akvksp-ci-deny-uami --scope "$RG_ID" \
  --display-name "AKV KSP CI: no user-assigned identities" \
  --policy "/subscriptions/$SUB/providers/Microsoft.Authorization/policyDefinitions/akvksp-ci-deny-user-assigned-identities" -o none
# shellcheck disable=SC2086 # word splitting of the size list is intended
sizes=$(printf '"%s",' $ALLOWED_VM_SIZES); sizes="[${sizes%,}]"
az policy assignment create -n akvksp-ci-vm-sizes --scope "$RG_ID" \
  --display-name "AKV KSP CI: allowed VM sizes" \
  --policy cccc23c7-8427-4f53-ad12-b6a63eb452b3 \
  --params "{\"listOfAllowedSKUs\": {\"value\": ${sizes}}}" -o none

say "monthly budget (${BUDGET_AMOUNT}, billing currency) for the CI resource groups"
start=$(date -u +%Y-%m-01)
az rest --method put -o none \
  --url "https://management.azure.com/subscriptions/${SUB}/providers/Microsoft.Consumption/budgets/akvksp-ci-monthly?api-version=2023-05-01" \
  --body "{
    \"properties\": {
      \"category\": \"Cost\", \"amount\": ${BUDGET_AMOUNT}, \"timeGrain\": \"Monthly\",
      \"timePeriod\": { \"startDate\": \"${start}T00:00:00Z\" },
      \"filter\": { \"dimensions\": { \"name\": \"ResourceGroupName\", \"operator\": \"In\",
                    \"values\": [\"${RG}\", \"${STATE_RG}\", \"${KEYS_RG}\"] } },
      \"notifications\": {
        \"actual80\":     { \"enabled\": true, \"operator\": \"GreaterThan\", \"threshold\": 80,  \"thresholdType\": \"Actual\",     \"contactEmails\": [\"${BUDGET_EMAIL}\"] },
        \"forecast100\":  { \"enabled\": true, \"operator\": \"GreaterThan\", \"threshold\": 100, \"thresholdType\": \"Forecasted\", \"contactEmails\": [\"${BUDGET_EMAIL}\"] }
      }
    }
  }"

cat <<OUT
AZURE_CLIENT_ID=$APP_ID
AZURE_TENANT_ID=$TENANT
AZURE_SUBSCRIPTION_ID=$SUB
AZURE_CI_RESOURCE_GROUP=$RG
AZURE_STATE_RESOURCE_GROUP=$STATE_RG
AZURE_STATE_ACCOUNT=$STATE
AZURE_KEYS_RESOURCE_GROUP=$KEYS_RG
AZURE_KEYS_VAULT=$KEYS_VAULT
OUT
