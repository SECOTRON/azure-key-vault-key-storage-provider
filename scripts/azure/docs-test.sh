#!/usr/bin/env bash
# Documentation test: runs the Azure CLI (bash) blocks of docs/get-started/quickstart.md and
# docs/operations/troubleshooting.md as
# written, against the Premium vault and VM of the test environment (placeholders replaced),
# then runs the PowerShell blocks on the VM (scripts/windows/docs-test.ps1 via test.sh).
# Needs: `make vm-up` applied, az login. Creates the RSA-HSM 4096 key `secotron-root-ca-r1`
# in the Premium test vault (reused when it exists).
# shellcheck disable=SC2001 # sed prefixes multi-line output, clearer than parameter expansion
set -euo pipefail
cd "$(dirname "$0")/../.."

scripts/ci/az-relogin.sh   # CI: fresh OIDC login (no-op outside GitHub Actions)
tf() { tofu -chdir=infra output -raw "$1" 2>/dev/null; }
RG="$(tf resource_group)"
VM="$(tf vm_name)"
VAULT="$(tofu -chdir=infra output -json test_keys | python3 -c 'import json,sys,urllib.parse as u; print(u.urlparse(json.load(sys.stdin)["PremRsa"]).hostname.split(".")[0])')"
KEY=secotron-root-ca-r1
PRINCIPAL="$(az vm show -g "$RG" -n "$VM" --query identity.principalId -o tsv)"
pass=0; fail=0

# Prints the fenced blocks of one language from a Markdown file, separated by NUL.
blocks() { python3 - "$1" "$2" <<'PY'
import re, sys
text = open(sys.argv[1], encoding="utf-8").read()
for m in re.finditer(r"^```" + re.escape(sys.argv[2]) + r"\n(.*?)^```", text, re.S | re.M):
    sys.stdout.write(m.group(1) + "\0")
PY
}

subst() {
  sed -e "s|kv-pki|$VAULT|g" -e "s|<vault>|$VAULT|g" -e "s|<key>|$KEY|g" \
      -e "s|<vm-identity-principal-id>|$PRINCIPAL|g" -e "s|<the URI from config.json>|${KID:-}|g"
}

run_block() { # title, code, [check regex]
  local out rc
  printf -- '--- %s\n%s\n' "$1" "$(sed 's/^/    > /' <<<"$2")"
  set +e; out="$(bash -o pipefail -c "$2" 2>&1)"; rc=$?; set -e
  sed 's/^/    | /' <<<"$out" | head -20
  if [ $rc -eq 0 ] && { [ -z "${3:-}" ] || grep -Eq "$3" <<<"$out"; }; then
    echo "PASS $1"; pass=$((pass + 1))
  else
    echo "FAIL $1 (exit $rc)"; fail=$((fail + 1))
  fi
}

echo "==> quick start bash blocks (vault $VAULT, VM $VM)"
mapfile -d '' readme < <(blocks docs/get-started/quickstart.md bash)
for code in "${readme[@]}"; do
  code="$(subst <<<"$code")"
  if grep -q 'az keyvault key create' <<<"$code" && az keyvault key show --vault-name "$VAULT" -n "$KEY" -o none 2>/dev/null; then
    echo "SKIP key create: $KEY already exists in $VAULT (rerun)"; continue
  fi
  if grep -q 'az role assignment create' <<<"$code"; then
    run_block "quick start: $(head -1 <<<"$code" | cut -c1-60)" "$code" '"Key Vault Crypto User"|roleDefinitionId|RoleAssignmentExists'
  else
    run_block "quick start: $(head -1 <<<"$code" | cut -c1-60)" "$code" 'sign'
  fi
done

KID="$(az keyvault key show --vault-name "$VAULT" -n "$KEY" --query key.kid -o tsv)"
VERSION="${KID##*/}"
echo "==> key: $KID"

echo "==> troubleshooting bash blocks"
mapfile -d '' trouble < <(blocks docs/operations/troubleshooting.md bash)
for code in "${trouble[@]}"; do
  code="$(subst <<<"$code")"
  case "$code" in
    *"role assignment list"*) run_block "troubleshooting: role assignments" "$code" 'Key Vault Crypto User' ;;
    *"keyvault key show"*)    run_block "troubleshooting: key show" "$code" '"sign"' ;;
    *)                        run_block "troubleshooting: $(head -1 <<<"$code" | cut -c1-60)" "$code" ;;
  esac
done
echo "local: $((pass + fail)) blocks, $pass passed, $fail failed"

echo "==> waiting 60 s for the role assignment to apply, then the PowerShell blocks on the VM"
sleep 60
SUITE=docs VAULT_NAME="$VAULT" KEY_VERSION="$VERSION" ./scripts/azure/test.sh
[ "$fail" -eq 0 ]
