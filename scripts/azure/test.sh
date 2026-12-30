#!/usr/bin/env bash
# Build the Windows binaries, ship them to the test VM through blob storage, run the
# on-VM integration tests, fetch the full log, then deallocate the VM.
#
# Usage: scripts/azure/test.sh
# Env:   CA_KEY=StdRsa|StdEc|PremRsa|PremEc|StdRsa3072|StdEcP384 key the test CA is built on (default StdRsa)
#        SKIP_CA=1               skip the AD CS stages
#        SUB_CA=1                after the root CA stages, also test a subordinate CA
#        RESET_CA=1              remove an existing test CA first
#        KEEP_VM=1               leave the VM running afterwards
#        CREATE_TEST=0           skip the key creation step (on when tofu output create_vault is set)
#        RUN_ID=...              name of this run (default: UTC timestamp)
#        SUITE=docs              run the quick start / troubleshooting doc commands instead
#        SUITE=sp                service principal auth test (set by scripts/azure/sp-test.sh)
#        SUITE=migration         docs/setups/adcs-migrate-existing-ca.md in-place conversion, with PHASE=prepare|convert
#                                (set by scripts/azure/migration-test.sh with MIGRATION_BLOB, KEY_URI)
#                                (set by scripts/azure/docs-test.sh with VAULT_NAME, KEY_VERSION)
#        PREBUILT_PKG=dir|zip    use these binaries instead of building: secotron_akv_ksp.dll,
#                                secotron-akv-ksp.exe and optionally secotron-akv-ksp-*.msi
#                                (CI builds them in a separate job). With MSIs, the VM suites
#                                install through the MSI, as users do.
#
# Needs: az login, `make vm-up` already applied, and (without PREBUILT_PKG) the rustup target
# x86_64-pc-windows-gnu.
set -euo pipefail
cd "$(dirname "$0")/../.."

tf() { tofu -chdir=infra output -raw "$1" 2>/dev/null; }
RG="$(tf resource_group)"
VM="$(tf vm_name)"
ACCOUNT="$(tf storage_account)"
CONTAINER="$(tf artifact_container)"
RUN_ID="${RUN_ID:-$(date -u +%Y%m%d-%H%M%S)}"
PKG="target/vm-package"
ZIP="target/vm-package.zip"
LOG="target/vm-test-$RUN_ID.log"

rm -rf "$PKG" "$ZIP"
mkdir -p "$PKG"
if [ -n "${PREBUILT_PKG:-}" ]; then
  echo "==> using prebuilt binaries from $PREBUILT_PKG"
  src="$PREBUILT_PKG"
  if [ -f "$PREBUILT_PKG" ]; then
    src="target/vm-prebuilt-unzipped"; rm -rf "$src"; mkdir -p "$src"
    unzip -q -j "$PREBUILT_PKG" -d "$src"
  fi
  cp "$src/secotron_akv_ksp.dll" "$src/secotron-akv-ksp.exe" "$PKG/"
  for m in "$src"/secotron-akv-ksp-*.msi; do if [ -f "$m" ]; then cp "$m" "$PKG/"; fi; done
else
  echo "==> building Windows binaries"
  cargo build --release --locked --target x86_64-pc-windows-gnu
  cp target/x86_64-pc-windows-gnu/release/secotron_akv_ksp.dll \
     target/x86_64-pc-windows-gnu/release/secotron-akv-ksp.exe "$PKG/"
fi

echo "==> packaging"
cp scripts/windows/integration.ps1 scripts/windows/docs-test.ps1 scripts/windows/sp-test.ps1 scripts/windows/msi.ps1 \
   scripts/windows/migration-test.ps1 docs/get-started/quickstart.md docs/operations/troubleshooting.md \
   docs/setups/adcs-migrate-existing-ca.md "$PKG/"
# Extra files for a suite (sp-test.sh: test credential files). Space-separated paths.
for f in ${EXTRA_FILES:-}; do cp "$f" "$PKG/"; done
tofu -chdir=infra output -json test_keys 2>/dev/null > "$PKG/keys.json"
# Second keys for the new-key renewal test; an older environment without them skips that step.
tofu -chdir=infra output -json renewal_keys 2>/dev/null > "$PKG/renewal-keys.json" || echo '{}' > "$PKG/renewal-keys.json"
# Key creation step (integration.ps1): the vault where the VM may create keys, when deployed.
CREATE_VAULT="$(tofu -chdir=infra output -raw create_vault 2>/dev/null || true)"
if [ -n "$CREATE_VAULT" ] && [ "${CREATE_TEST:-1}" = 1 ]; then
  jq -n --arg v "$CREATE_VAULT" '{vault: $v}' > "$PKG/create-vault.json"
fi
# Optional: step telemetry. Skipped when App Insights is not deployed.
CONN="$(tofu -chdir=infra output -raw app_insights_connection_string 2>/dev/null || true)"
if [ -n "$CONN" ]; then
  printf '{"connection_string": "%s", "run_id": "%s"}\n' "$CONN" "$RUN_ID" > "$PKG/telemetry.json"
  echo "    (step telemetry enabled: follow with 'make vm-watch')"
fi
(cd "$PKG" && zip -q -r "../vm-package.zip" .)

echo "==> uploading to $ACCOUNT/$CONTAINER"
az storage blob upload --auth-mode login --account-name "$ACCOUNT" --container-name "$CONTAINER" \
  --name "pkg-$RUN_ID.zip" --file "$ZIP" --overwrite -o none

# Follow the append blob the VM writes to, so progress shows up while run-command is still busy.
PROGRESS_BLOB="results/progress-$RUN_ID.log"
TAIL_PID=""
tail_progress() {
  local url="https://$ACCOUNT.blob.core.windows.net/$CONTAINER/$PROGRESS_BLOB" off=0 code="" size=0
  local hdr chunk; hdr="$(mktemp)"; chunk="$(mktemp)"; chmod 600 "$hdr"
  # Token goes in a 0600 header file, not on the command line.
  printf 'Authorization: Bearer %s\nx-ms-version: 2022-11-02\n' \
    "$(az account get-access-token --resource https://storage.azure.com --query accessToken -o tsv)" > "$hdr"
  while :; do
    code="$(curl -s -o "$chunk" -w '%{http_code}' -H "@$hdr" -H "Range: bytes=$off-" "$url" || true)"
    if [ "$code" = "206" ] || [ "$code" = "200" ]; then
      size="$(wc -c < "$chunk" | tr -d ' ')"
      if [ "$size" -gt 0 ]; then sed 's/^/    vm| /' "$chunk"; off=$((off + size)); fi
    fi
    sleep 3
  done
}
cleanup() {
  [ -z "$TAIL_PID" ] || kill "$TAIL_PID" 2>/dev/null || true
  [ "${KEEP_VM:-}" = "1" ] || az vm deallocate -g "$RG" -n "$VM" --no-wait -o none
}
trap cleanup EXIT
# CI: a fresh OIDC login before the long run-command, and again before fetching the log.
scripts/ci/az-relogin.sh
echo "==> starting $VM"
az vm start -g "$RG" -n "$VM" -o none

echo "==> running on the VM (live progress below; the AD CS role install takes a few minutes the first time)"
tail_progress & TAIL_PID=$!
OUT="$(az vm run-command invoke -g "$RG" -n "$VM" --command-id RunPowerShellScript \
  --scripts @scripts/windows/bootstrap.ps1 \
  --parameters "StorageAccount=$ACCOUNT" "Container=$CONTAINER" "Blob=pkg-$RUN_ID.zip" \
               "ResultBlob=results/run-$RUN_ID.log" "ProgressBlob=$PROGRESS_BLOB" "CaKey=${CA_KEY:-StdRsa}" \
               "SkipCa=${SKIP_CA:-0}" "ResetCa=${RESET_CA:-0}" "SubCa=${SUB_CA:-0}" "Suite=${SUITE:-integration}" \
               "VaultName=${VAULT_NAME:-}" "KeyVersion=${KEY_VERSION:-}" \
               "TenantId=${SP_TENANT_ID:-}" "ClientId=${SP_CLIENT_ID:-}" \
               "Phase=${PHASE:-}" "KeyUri=${KEY_URI:-}" "MigrationBlob=${MIGRATION_BLOB:-}" \
  --query 'value[].message' -o tsv)"
sleep 4; kill "$TAIL_PID" 2>/dev/null || true; TAIL_PID=""   # let the tail drain the last lines
echo "$OUT"

echo "==> fetching the full log"
scripts/ci/az-relogin.sh || true
if az storage blob download --auth-mode login --account-name "$ACCOUNT" --container-name "$CONTAINER" \
     --name "results/run-$RUN_ID.log" --file "$LOG" -o none 2>/dev/null; then
  echo "full log: $LOG"
fi

grep -q 'AKVKSP-RESULT: PASS' <<<"$OUT"
