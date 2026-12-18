#!/usr/bin/env bash
# Service principal authentication test: creates a throwaway app registration with a
# certificate and a client secret, grants it Key Vault Crypto User on the docs-test CA key
# (secotron-root-ca-r1), runs scripts/windows/sp-test.ps1 on the VM, then deletes the app
# registration and the uploaded package. Run after scripts/azure/docs-test.sh.
set -euo pipefail
cd "$(dirname "$0")/../.."

tf() { tofu -chdir=infra output -raw "$1" 2>/dev/null; }
ACCOUNT="$(tf storage_account)"
CONTAINER="$(tf artifact_container)"
VAULT="$(tofu -chdir=infra output -json test_keys | python3 -c 'import json,sys,urllib.parse as u; print(u.urlparse(json.load(sys.stdin)["PremRsa"]).hostname.split(".")[0])')"
KEY=secotron-root-ca-r1
TENANT="$(az account show --query tenantId -o tsv)"
RUN_ID="sp-$(date -u +%Y%m%d-%H%M%S)"; export RUN_ID
TMP="$(mktemp -d)"; chmod 700 "$TMP"
APP_ID=""
ASSIGNMENT_ID=""

cleanup() {
  # The role assignment first: once the app is gone it would linger as "Identity not found".
  if [ -n "$ASSIGNMENT_ID" ]; then
    az role assignment delete --ids "$ASSIGNMENT_ID" -o none && echo "==> deleted role assignment"
  fi
  if [ -n "$APP_ID" ]; then
    az ad app delete --id "$APP_ID" -o none && echo "==> deleted app registration $APP_ID"
  fi
  az storage blob delete --auth-mode login --account-name "$ACCOUNT" -c "$CONTAINER" -n "pkg-$RUN_ID.zip" -o none 2>/dev/null || true
  rm -rf "$TMP"
}
trap cleanup EXIT

echo "==> throwaway app registration"
APP_ID="$(az ad app create --display-name "secotron-akv-ksp-sptest-$RUN_ID" --sign-in-audience AzureADMyOrg --query appId -o tsv)"
SP_ID="$(az ad sp create --id "$APP_ID" --query id -o tsv)"

openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj "/CN=secotron-akv-ksp-sptest" \
  -keyout "$TMP/sp.key" -out "$TMP/sp.pem" 2>/dev/null
openssl rand -hex 24 > "$TMP/sp-pfx-password.txt"
openssl pkcs12 -export -inkey "$TMP/sp.key" -in "$TMP/sp.pem" -out "$TMP/sp.pfx" \
  -passout "file:$TMP/sp-pfx-password.txt" -keypbe AES-256-CBC -certpbe AES-256-CBC -macalg sha256
az ad app credential reset --id "$APP_ID" --cert "@$TMP/sp.pem" --append -o none
az ad app credential reset --id "$APP_ID" --append --display-name sptest --end-date "$(date -u -v+2d +%Y-%m-%d 2>/dev/null || date -u -d '+2 days' +%Y-%m-%d)" \
  --query password -o tsv > "$TMP/sp-secret.txt"

ASSIGNMENT_ID="$(az role assignment create --role "Key Vault Crypto User" --assignee-object-id "$SP_ID" \
  --assignee-principal-type ServicePrincipal \
  --scope "$(az keyvault show -n "$VAULT" --query id -o tsv)/keys/$KEY" --query id -o tsv)"
echo "==> waiting 90 s for Entra ID and RBAC propagation"
sleep 90

SUITE=sp SP_TENANT_ID="$TENANT" SP_CLIENT_ID="$APP_ID" \
  EXTRA_FILES="$TMP/sp.pfx $TMP/sp-pfx-password.txt $TMP/sp-secret.txt" \
  ./scripts/azure/test.sh
