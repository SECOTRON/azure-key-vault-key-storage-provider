#!/usr/bin/env bash
# Backticks in printf formats are Markdown code spans, not command substitution.
# shellcheck disable=SC2016
# Enterprise CA + Online Responder test on an environment provisioned with a domain controller
# (CI: ENABLE_DOMAIN_CONTROLLER=true scripts/ci/tofu-ci.sh apply; locally:
# tofu -chdir=infra apply -var enable_domain_controller=true). Runs the phases of
# scripts/windows/enterprise-test.ps1 on the two VMs, waits for their reboots in between, and
# writes a job summary. Takes about 60 minutes.
#
# The dc-dnssec phase (DC) runs after the ca phase and fails the run like the others (it passed
# on real runs). The adfs phase (CA VM) is experimental: reported in the summary, a failure only
# warns until it has passed on real runs.
#
# Env: PREBUILT_PKG  directory with the CI-built binaries and MSIs (default: build with mingw)
#      RUN_ID        label for the blobs of this run (default: UTC timestamp)
#      PHASES        debugging: run only these phases, e.g. "dc-configure ca adfs" (the adfs
#                    phase deletes the credential at its end; dc-configure issues a new one)
set -uo pipefail
cd "$(dirname "$0")/../.." || exit 1
# shellcheck source=scripts/ci/summary.sh
. scripts/ci/summary.sh
if [ -n "${TF_STATE_PASSPHRASE:-}" ]; then
  # shellcheck source=scripts/ci/tofu-encryption.sh
  . scripts/ci/tofu-encryption.sh || exit 1
fi

tf() { tofu -chdir=infra output -raw "$1" 2>/dev/null; }
RG=$(tf resource_group)
CA_VM=$(tf vm_name)
ACCOUNT=$(tf storage_account)
CONTAINER=$(tf artifact_container)
ENT=$(tofu -chdir=infra output -json enterprise 2>/dev/null || true)
if [ -z "$ENT" ] || [ "$ENT" = null ]; then
  echo "::error::no domain controller in this environment (apply with enable_domain_controller=true)"
  exit 2
fi
DC_VM=$(jq -r .dc_vm_name <<<"$ENT")
DC_IP=$(jq -r .dc_ip <<<"$ENT")
DOMAIN=$(jq -r .domain_name <<<"$ENT")
LABEL="${RUN_ID:-$(date -u +%Y%m%d-%H%M%S)}"
[[ "$LABEL" =~ ^[A-Za-z0-9-]{1,40}$ ]] || { echo "invalid RUN_ID" >&2; exit 2; }
PKG=target/enterprise-package
PKG_BLOB="pkg-enterprise-$LABEL.zip"
RESULTS=target/enterprise-results.tsv
mkdir -p target
: > "$RESULTS"

echo "==> packaging"
rm -rf "$PKG" target/enterprise-package.zip
mkdir -p "$PKG"
if [ -n "${PREBUILT_PKG:-}" ]; then
  cp "$PREBUILT_PKG/secotron_akv_ksp.dll" "$PREBUILT_PKG/secotron-akv-ksp.exe" "$PKG/"
  for m in "$PREBUILT_PKG"/secotron-akv-ksp-*.msi; do if [ -f "$m" ]; then cp "$m" "$PKG/"; fi; done
else
  cargo build --release --locked --target x86_64-pc-windows-gnu || exit 1
  cp target/x86_64-pc-windows-gnu/release/secotron_akv_ksp.dll \
     target/x86_64-pc-windows-gnu/release/secotron-akv-ksp.exe "$PKG/"
fi
cp scripts/windows/msi.ps1 "$PKG/"
jq '{keys, ca_name, ocsp_name, adfs_name, dnssec_name, dnssec_vault, no_delete_key, domain_name}' <<<"$ENT" > "$PKG/enterprise.json"
(cd "$PKG" && zip -q -r ../enterprise-package.zip .)
scripts/ci/az-relogin.sh
az storage blob upload --auth-mode login --account-name "$ACCOUNT" --container-name "$CONTAINER" \
  --name "$PKG_BLOB" --file target/enterprise-package.zip --overwrite -o none || exit 1

# phase <vm> <name>: one phase through run-command; output and full log under target/.
phase() {
  local vm=$1 name=$2 start rc res steps
  start=$(date +%s)
  scripts/ci/az-relogin.sh
  echo "==> $name on $vm"
  timeout 3600 az vm run-command invoke -g "$RG" -n "$vm" --command-id RunPowerShellScript \
    --scripts @scripts/windows/enterprise-test.ps1 \
    --parameters "Phase=$name" "StorageAccount=$ACCOUNT" "Container=$CONTAINER" "RunId=$LABEL" \
                 "DomainName=$DOMAIN" "DcIp=$DC_IP" "Package=$PKG_BLOB" \
    --query 'value[].message' -o tsv > "target/enterprise-$name.out" 2>&1
  rc=$?
  sed "s/^/    $name| /" "target/enterprise-$name.out"
  az storage blob download --auth-mode login --account-name "$ACCOUNT" --container-name "$CONTAINER" \
    --name "results/enterprise-$LABEL-$name.log" --file "target/enterprise-$name.log" -o none 2>/dev/null || true
  steps=$(grep -hE '^[0-9]+ steps, [0-9]+ passed, [0-9]+ failed' "target/enterprise-$name.out" | tail -1)
  # PASS needs the marker and a step count: at least one step ran and none failed.
  res=failure
  if [ $rc -eq 0 ] && grep -q 'AKVKSP-RESULT: PASS' "target/enterprise-$name.out" &&
     [[ "$steps" =~ ^([0-9]+)\ steps,\ [0-9]+\ passed,\ ([0-9]+)\ failed ]] &&
     [ "${BASH_REMATCH[1]}" -gt 0 ] && [ "${BASH_REMATCH[2]}" -eq 0 ]; then
    res=success
  fi
  printf '%s\t%s\t%s\t%s\t%s\n' "$name" "$vm" "$res" "${steps:-no result}" "$(( $(date +%s) - start ))" >> "$RESULTS"
  [ "$res" = success ]
}

# wait_vm <vm>: until the VM runs commands again after a reboot (run-command waits for the agent).
wait_vm() {
  local vm=$1 i out
  sleep 90
  for i in $(seq 1 20); do
    scripts/ci/az-relogin.sh
    out=$(timeout 600 az vm run-command invoke -g "$RG" -n "$vm" --command-id RunPowerShellScript \
            --scripts 'Write-Output "akvksp-up $env:COMPUTERNAME"' --query 'value[].message' -o tsv 2>/dev/null || true)
    if grep -q akvksp-up <<<"$out"; then
      echo "    $vm is back (attempt $i)"
      return 0
    fi
    sleep 30
  done
  echo "::error::$vm did not come back after its reboot"
  return 1
}

overall=1
if [ -n "${PHASES:-}" ]; then
  # Debugging: only these phases, in this order, no reboot waits (e.g. PHASES="dc-configure ca").
  overall=0
  for p in $PHASES; do
    case "$p" in dc-*) vm=$DC_VM ;; *) vm=$CA_VM ;; esac
    phase "$vm" "$p" || { overall=1; break; }
  done
  exit $overall
fi
# The DC promotes while the CA VM installs the AD CS binaries.
phase "$DC_VM" dc-promote & dc_pid=$!
phase "$CA_VM" member-prep & ca_pid=$!
wait "$dc_pid"; dc_rc=$?
wait "$ca_pid"; prep_rc=$?
if [ $dc_rc -eq 0 ] && [ $prep_rc -eq 0 ] &&
   wait_vm "$DC_VM" &&
   phase "$DC_VM" dc-configure &&
   phase "$CA_VM" member-join &&
   wait_vm "$CA_VM" &&
   phase "$CA_VM" ca; then
  overall=0
  phase "$DC_VM" dc-dnssec || overall=1
  # Experimental: reported, a failure warns instead of failing the run.
  phase "$CA_VM" adfs || echo "::warning::experimental phase adfs failed (see the summary)"
fi
# The adfs phase deletes the PKI admin credential; make sure it is gone whatever ran.
scripts/ci/az-relogin.sh
az storage blob delete --auth-mode login --account-name "$ACCOUNT" --container-name "$CONTAINER" \
  --name "secrets/enterprise-$LABEL-pki-admin.json" -o none 2>/dev/null || true

{
  printf '## Enterprise CA + Online Responder (`%s`, domain `%s`)\n\n' "$LABEL" "$DOMAIN"
  printf '| Phase | VM | Result | Steps | Duration |\n| --- | --- | --- | --- | --- |\n'
  while IFS=$'\t' read -r name vm res steps secs; do
    printf '| %s | `%s` | %s | %s | %ss |\n' "$name" "$vm" "$(result_label "$res")" "$steps" "$secs"
  done < "$RESULTS"
} | summary
for f in target/enterprise-*.out; do
  [ -f "$f" ] || continue
  name=$(basename "$f" .out)
  log="target/$name.log"; [ -f "$log" ] || log=$f
  if grep -q '^FAIL ' "$log"; then
    { printf '\n### Failures in %s\n\n' "${name#enterprise-}"; grep '^FAIL ' "$log" | sort -u | sed 's/^/- /'; } | summary
  fi
  details "Log of ${name#enterprise-}" "$log" 80
done
exit $overall
