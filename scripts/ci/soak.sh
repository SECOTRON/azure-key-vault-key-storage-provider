#!/usr/bin/env bash
# Backticks in printf formats are Markdown code spans, not command substitution.
# shellcheck disable=SC2016
# Long-running (soak) test, see .github/workflows/vm-soak.yml and scripts/windows/soak.ps1.
#
# Usage: soak.sh start        on a provisioned environment: integration suite (standalone root
#                             CA on StdRsa), then start the on-VM soak for SOAK_HOURS
#        soak.sh collect      stop the soak, fetch the record, evaluate it (job summary)
#        soak.sh collect-due  CI: collect and destroy every soak whose end time has passed
#        soak.sh none-running CI: fail if a soak from any branch is still provisioned
# Env:   SOAK_HOURS (start, default 26), RUN_ID (blob names; CI: the run's id),
#        PREBUILT_PKG (start: CI-built binaries), STATE_ACCOUNT (CI: per-run state blobs carry
#        the soak's end time and lifetime as metadata), TF_STATE_PASSPHRASE (CI)
set -uo pipefail
cd "$(dirname "$0")/../.." || exit 1
# shellcheck source=scripts/ci/summary.sh
. scripts/ci/summary.sh
if [ -n "${TF_STATE_PASSPHRASE:-}" ]; then
  # shellcheck source=scripts/ci/tofu-encryption.sh
  . scripts/ci/tofu-encryption.sh || exit 1
fi
mkdir -p target
tf() { tofu -chdir=infra output -raw "$1" 2>/dev/null; }
iso_in() { date -u -d "+$1 hours" +%Y-%m-%dT%H:%M:%SZ 2>/dev/null || date -u -v+"$1"H +%Y-%m-%dT%H:%M:%SZ; }

run_soak_ps1() {  # run_soak_ps1 <Action> [extra parameters...]
  scripts/ci/az-relogin.sh
  az vm run-command invoke -g "$(tf resource_group)" -n "$(tf vm_name)" --command-id RunPowerShellScript \
    --scripts @scripts/windows/soak.ps1 \
    --parameters "Action=$1" "StorageAccount=$(tf storage_account)" "Container=$(tf artifact_container)" "${@:2}" \
    --query 'value[].message' -o tsv
}

# not_started <reason>: an input check failed before anything was set up
not_started() {
  echo "::error::$1"
  printf '## Soak test start\n\n%s: %s\n' "$(result_label failure)" "$1" | summary
}

start() {
  local hours=${SOAK_HOURS:-26} run=${RUN_ID:-$(date -u +%Y%m%d-%H%M%S)} out ttl
  [[ "$hours" =~ ^[0-9]+$ ]] && [ "$hours" -ge 1 ] && [ "$hours" -le 48 ] || { not_started "SOAK_HOURS must be 1-48 (got '$hours')"; return 2; }
  [[ "$run" =~ ^[A-Za-z0-9-]{1,40}$ ]] || { not_started "invalid RUN_ID '$run'"; return 2; }
  ttl=$(( hours + 12 ))
  { printf '## Soak test start (`%s`)\n\n| Step | Result |\n| --- | --- |\n' "$run"; } | summary

  # Setup: the regular suite on StdRsa leaves the provider installed and a standalone root CA
  # on the Key Vault key StdRsa (integration.ps1, called as is).
  scripts/ci/az-relogin.sh
  if ! KEEP_VM=1 RESET_CA=1 CA_KEY=StdRsa RUN_ID="soak-setup-$run" ./scripts/azure/test.sh > target/vm-soak-setup.out 2>&1; then
    printf '| setup (integration suite on StdRsa) | %s |\n' "$(result_label failure)" | summary
    details 'Setup output' target/vm-soak-setup.out 120
    return 1
  fi
  printf '| setup (integration suite on StdRsa) | %s |\n' "$(result_label success)" | summary

  out=$(run_soak_ps1 start "RunId=$run" "Hours=$hours" 2>&1)
  echo "$out"
  if ! grep -q 'AKVKSP-SOAK: STARTED' <<<"$out"; then
    printf '| start the soak on the VM | %s |\n' "$(result_label failure)" | summary
    printf '\n~~~text\n%s\n~~~\n' "$out" | summary
    return 1
  fi
  printf '| start the soak on the VM: %s h, ends %s | %s |\n' "$hours" "$(iso_in "$hours")" "$(result_label success)" | summary

  # CI: the state blob tells collect-due when to collect and vm-cleanup how long to wait.
  if [ -n "${STATE_ACCOUNT:-}" ]; then
    az storage blob metadata update --auth-mode login --account-name "$STATE_ACCOUNT" -c tfstate -n "ci/${run}.tfstate" \
      --metadata "soak_ends=$(iso_in "$hours")" "ttl_hours=$ttl" -o none || return 1
    printf '\nCollected by the scheduled *collect* run after %s; the cleanup leaves it alone for %s h.\n' "$(iso_in "$hours")" "$ttl" | summary
  fi
}

collect() {
  local out record events n_fail rows hours min_span cs_min
  out=$(run_soak_ps1 collect 2>&1)
  echo "$out"
  record=$(sed -n 's/^AKVKSP-SOAK-RECORD: //p' <<<"$out" | tr -d '\r')
  events=$(sed -n 's/^AKVKSP-SOAK-EVENTS: //p' <<<"$out" | tr -d '\r')
  scripts/ci/az-relogin.sh || true
  if [ -z "$record" ] || ! az storage blob download --auth-mode login --account-name "$(tf storage_account)" \
       --container-name "$(tf artifact_container)" --name "$record" --file target/soak-record.jsonl -o none; then
    { printf '## Soak test\n\n%s could not fetch the record from the VM\n\n~~~text\n%s\n~~~\n' "$(result_label failure)" "$out"; } | summary
    return 1
  fi
  # The file is UTF-8 with a BOM (Windows PowerShell); strip it before jq.
  sed -i.bak '1s/^\xEF\xBB\xBF//' target/soak-record.jsonl && rm -f target/soak-record.jsonl.bak
  hours=$(jq -rs 'map(select(.op == "start"))[0].hours // 0' target/soak-record.jsonl)
  # Coverage the run must reach (26 h: the signer 24.5 h, the restarted CA service 24 h; short
  # runs, used to try the mechanics: half and a quarter).
  min_span=$(jq -n --argjson h "$hours" 'if $h >= 4 then $h - 1.5 else $h / 2 end')
  cs_min=$(jq -n --argjson h "$hours" 'if $h >= 4 then $h - 2 else $h / 4 end')
  rows=$(jq -rs --argjson min "$min_span" '
    def span(f): (map(select(f)) | if length > 1 then ((last.t | fromdateiso8601) - (first.t | fromdateiso8601)) / 3600 else 0 end);
    def row(name; f; check):
      (map(select(f))) as $r
      | ($r | map(select(.ok)) | length) as $ok
      | ($r | map(select(.ok | not)) | length) as $bad
      | [name, $ok, $bad, ($r | if length > 0 then (map(.ms // 0) | add / length | floor) else 0 end),
         (span(f) * 100 | floor / 100), check] | @tsv;
    (map(select(.op == "sign" and .ok)) | map(.pid) | unique | length) as $signers
    | (map(select(.op == "crl" and .ok)) | last // {}) as $lastcrl
    | (map(select(.op == "sign" and .ok)) | last // {}) as $lastsign
    | row("sign (.NET, one long-lived process)"; .op == "sign";
          "process ran \($lastsign.process_hours // 0) h, \($signers) process(es)"),
      row("CRL (CA service signs)"; .op == "crl";
          "CA service up \($lastcrl.certsvc_hours // 0) h at the end"),
      row("CA service restart"; .op == "certsvc-restart"; "once, early on"),
      (["coverage required", "-", "-", "-", $min, "-"] | @tsv)
  ' target/soak-record.jsonl)
  n_fail=$(jq -s 'map(select(.ok == false)) | length' target/soak-record.jsonl)
  local verdict=success reasons=()
  [ "$n_fail" -eq 0 ] || reasons+=("$n_fail failed operations")
  jq -se --argjson min "$min_span" 'map(select(.op == "sign" and .ok)) | length > 1 and ((last.process_hours // 0) >= $min)' target/soak-record.jsonl >/dev/null ||
    reasons+=("the signer process did not run for ${min_span} h")
  jq -se 'map(select(.op == "sign" and .ok)) | map(.pid) | unique | length == 1' target/soak-record.jsonl >/dev/null ||
    reasons+=("the signer process was restarted")
  jq -se 'map(select(.op == "certsvc-restart" and .ok)) | length == 1' target/soak-record.jsonl >/dev/null ||
    reasons+=("the CA service was not restarted exactly once")
  jq -se --argjson min "$cs_min" '(map(select(.op == "crl" and .ok)) | last.certsvc_hours // 0) >= $min' target/soak-record.jsonl >/dev/null ||
    reasons+=("the restarted CA service did not keep signing CRLs for ${cs_min} h")
  # At least 90 % of the expected operations (sign every 5 min, CRL every 10 min).
  jq -se --argjson min "$min_span" '(map(select(.op == "sign" and .ok)) | length) >= ($min * 12 * 0.9) and (map(select(.op == "crl" and .ok)) | length) >= ($min * 6 * 0.9)' target/soak-record.jsonl >/dev/null ||
    reasons+=("fewer operations than expected")
  # Errors fail the soak; warnings (e.g. a retried throttled request) are only reported.
  if [ -z "$events" ] || [ "$(jq -r '.errors' <<<"$events" 2>/dev/null || echo x)" != 0 ]; then
    reasons+=("provider error events: ${events:-none reported}")
  fi
  [ "${#reasons[@]}" -eq 0 ] || verdict=failure

  {
    printf '## Soak test (%s h): %s\n\n' "$hours" "$(result_label "$verdict")"
    printf '| Operation | OK | Failed | Avg ms | Span (h) | Notes |\n| --- | --- | --- | --- | --- | --- |\n'
    while IFS=$'\t' read -r a b c d e f; do printf '| %s | %s | %s | %s | %s | %s |\n' "$a" "$b" "$c" "$d" "$e" "$f"; done <<<"$rows"
    printf '\nProvider events since the start (warnings and errors): `%s`\n' "${events:-unknown}"
    for r in "${reasons[@]}"; do printf -- '- ❌ %s\n' "$r"; done
    if [ "$n_fail" -gt 0 ]; then
      printf '\n<details><summary>Failed operations</summary>\n\n~~~text\n'
      jq -c 'select(.ok == false)' target/soak-record.jsonl | head -40
      printf '~~~\n\n</details>\n'
    fi
  } | summary
  [ "$verdict" = success ]
}

collect_due() {
  : "${STATE_ACCOUNT:?}"
  local now blobs name ends run overall=0 any=0
  now=$(date -u +%Y-%m-%dT%H:%M:%SZ)
  scripts/ci/az-relogin.sh
  if ! blobs=$(az storage blob list --auth-mode login --account-name "$STATE_ACCOUNT" -c tfstate --prefix ci/ --include m \
                 --query "[?metadata.soak_ends].[name, metadata.soak_ends]" -o tsv); then
    echo "::error::could not list the soak state blobs in $STATE_ACCOUNT"
    printf '## Soak runs\n\n%s: could not list the soak state blobs in `%s`\n' "$(result_label failure)" "$STATE_ACCOUNT" | summary
    return 1
  fi
  { printf '## Soak runs\n\n| Run | Ends | Action |\n| --- | --- | --- |\n'; } | summary
  while read -r name ends; do
    [ -z "$name" ] && continue
    run=$(basename "$name" .tfstate)
    [[ "$run" =~ ^[A-Za-z0-9-]{1,40}$ ]] || continue
    if [[ "$ends" > "$now" ]]; then
      printf '| `%s` | %s | still running |\n' "$run" "$ends" | summary
      continue
    fi
    any=1
    printf '| `%s` | %s | collect + destroy |\n' "$run" "$ends" | summary
    if ! RUN_ID="$run" scripts/ci/tofu-ci.sh init > "target/soak-init-$run.log" 2>&1; then
      details "init $run" "target/soak-init-$run.log" 40; overall=1; continue
    fi
    RUN_ID="$run" collect || overall=1
    scripts/ci/az-relogin.sh
    if RUN_ID="$run" scripts/ci/tofu-ci.sh destroy > "target/soak-destroy-$run.log" 2>&1; then
      az storage blob delete --auth-mode login --account-name "$STATE_ACCOUNT" -c tfstate -n "$name" -o none || overall=1
      printf '\nDestroyed `%s`.\n' "$run" | summary
    else
      details "destroy $run" "target/soak-destroy-$run.log" 40
      overall=1
    fi
  done <<<"$blobs"
  [ "$any" = 1 ] || printf '\nNothing to collect yet.\n' | summary
  return $overall
}

# One soak at a time, repository-wide: its VM lives on after the start run, so the workflow's
# concurrency group cannot cover it. A soak counts until collect-due has destroyed it.
none_running() {
  : "${STATE_ACCOUNT:?}"
  local running
  scripts/ci/az-relogin.sh
  running=$(az storage blob list --auth-mode login --account-name "$STATE_ACCOUNT" -c tfstate --prefix ci/ --include m \
              --query "[?metadata.soak_ends].[name, metadata.soak_ends]" -o tsv) || return 1
  if [ -n "$running" ]; then
    echo "::error::a soak is still running or not yet collected; start another one after it has been collected:"
    printf '  %s\n' "$running"
    return 1
  fi
  echo "no soak running"
}

case "${1:-}" in
  start) start ;;
  none-running) none_running ;;
  collect) collect ;;
  collect-due) collect_due ;;
  *) echo "usage: $0 start|collect|collect-due|none-running" >&2; exit 2 ;;
esac
