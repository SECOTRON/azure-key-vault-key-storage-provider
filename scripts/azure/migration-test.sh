#!/usr/bin/env bash
# Migration test: the in-place conversion of docs/setups/adcs-migrate-existing-ca.md, as written. Three halves:
#   1. on the VM (scripts/windows/migration-test.ps1 -Phase prepare): an existing standalone root CA
#      on a Microsoft Software KSP key, then the guide's "find-key" and "backup" steps; the backup
#      .p12 and its random password come back through blob storage;
#   2. here: the guide's bash blocks "convert" (OpenSSL), "import" (az keyvault key import) and "role"
#      (Key Vault Crypto User for the VM), names replaced. The key goes into this run's Standard
#      vault with --protection software: the Premium test vault is persistent, and every imported
#      HSM key version there would be billed every month;
#   3. on the VM (-Phase convert): config, switch, verify, rollback, switch again, delete-local.
# Needs: `make vm-up` applied, az login, openssl.
# shellcheck disable=SC2001 # sed prefixes multi-line output, clearer than parameter expansion
set -euo pipefail
cd "$(dirname "$0")/../.."

scripts/ci/az-relogin.sh   # CI: fresh OIDC login (no-op outside GitHub Actions)
tf() { tofu -chdir=infra output -raw "$1" 2>/dev/null; }
RG="$(tf resource_group)"
VM="$(tf vm_name)"
ACCOUNT="$(tf storage_account)"
CONTAINER="$(tf artifact_container)"
VAULT="$(tofu -chdir=infra output -json test_keys | python3 -c 'import json,sys,urllib.parse as u; print(u.urlparse(json.load(sys.stdin)["StdRsa"]).hostname.split(".")[0])')"
KEY=migrated-root-ca-r1
PRINCIPAL="$(az vm show -g "$RG" -n "$VM" --query identity.principalId -o tsv)"
BLOB="results/migration-$(date -u +%Y%m%d-%H%M%S).p12"
WORK="$(mktemp -d)"; chmod 700 "$WORK"
pass=0; fail=0

cleanup_blobs() {
  for b in "$BLOB" "$BLOB.pw"; do
    az storage blob delete --auth-mode login --account-name "$ACCOUNT" --container-name "$CONTAINER" -n "$b" -o none 2>/dev/null || true
  done
}
cleanup() { rm -rf "$WORK"; cleanup_blobs; }
trap cleanup EXIT

# One block of the migration guide by its <!-- test: name --> marker.
block() { python3 - "$1" <<'PY'
import re, sys
text = open("docs/setups/adcs-migrate-existing-ca.md", encoding="utf-8").read()
m = re.search(r"^<!-- test: " + re.escape(sys.argv[1]) + r" -->\n```\w+\n(.*?)^```", text, re.S | re.M)
sys.stdout.write(m.group(1) if m else "")
PY
}

subst() {
  sed -e "s|kv-pki|$VAULT|g" -e "s|secotron-root-ca-r1|$KEY|g" -e "s|<vm-identity-principal-id>|$PRINCIPAL|g" -e "s|--protection hsm|--protection software|g" \
      -e "s|^read -rs -p 'Backup password: ' PFX_PASSWORD && export PFX_PASSWORD; echo$|: # password from the VM (PFX_PASSWORD)|"
}

run_block() { # name, [check regex]; runs in $WORK, sets OUT
  local code rc
  code="$(block "$1" | subst)"
  if [ -z "$code" ]; then echo "FAIL guide: no block '$1'"; fail=$((fail + 1)); return; fi
  printf -- '--- guide: %s\n%s\n' "$1" "$(sed 's/^/    > /' <<<"$code")"
  set +e; OUT="$(cd "$WORK" && bash -o pipefail -c "$code" 2>&1)"; rc=$?; set -e
  sed 's/^/    | /' <<<"$OUT" | head -20
  if [ $rc -eq 0 ] && { [ -z "${2:-}" ] || grep -Eq "$2" <<<"$OUT"; }; then
    echo "PASS guide: $1"; pass=$((pass + 1))
  else
    echo "FAIL guide: $1 (exit $rc)"; fail=$((fail + 1))
  fi
}

echo "==> 1/3 on the VM: an existing software-key CA, the guide's find-key and backup steps"
SUITE=migration PHASE=prepare MIGRATION_BLOB="$BLOB" ./scripts/azure/test.sh

echo "==> 2/3 here: the guide's bash steps against vault $VAULT, key $KEY"
scripts/ci/az-relogin.sh
az storage blob download --auth-mode login --account-name "$ACCOUNT" --container-name "$CONTAINER" \
  -n "$BLOB" -f "$WORK/ca.p12" -o none
az storage blob download --auth-mode login --account-name "$ACCOUNT" --container-name "$CONTAINER" \
  -n "$BLOB.pw" -f "$WORK/pw" -o none
PFX_PASSWORD="$(cat "$WORK/pw")"; rm -f "$WORK/pw"
export PFX_PASSWORD
cleanup_blobs   # the backup only lives on this runner from here on

run_block convert '^-----BEGIN PRIVATE KEY-----$'
run_block import '^https://.*/keys/'"$KEY"'/[0-9a-f]+$'
KID="$(grep -Eo 'https://[^ ]+/keys/'"$KEY"'/[0-9a-f]+' <<<"$OUT" | tail -1 || true)"
for f in ca-key.pem ca-bag.pem; do
  if [ -e "$WORK/$f" ]; then echo "FAIL guide: $f still exists after the import block"; fail=$((fail + 1)); fi
done
run_block role '"Key Vault Crypto User"|roleDefinitionId|RoleAssignmentExists'
unset PFX_PASSWORD
echo "local: $((pass + fail)) blocks, $pass passed, $fail failed"
if [ -z "$KID" ]; then echo "no key URI from the import block, skipping the VM half"; exit 1; fi
echo "==> imported key: $KID"

echo "==> waiting 60 s for the role assignment to apply"
sleep 60

echo "==> 3/3 on the VM: config, switch, verify, rollback, switch again, delete the local key"
SUITE=migration PHASE=convert KEY_URI="$KID" ./scripts/azure/test.sh
[ "$fail" -eq 0 ]
