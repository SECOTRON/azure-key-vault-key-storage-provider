# shellcheck shell=bash
# Helpers for GitHub Actions job summaries. Source this file; it writes nothing on its own.
# Outside Actions (no GITHUB_STEP_SUMMARY) everything goes to stdout, so scripts run locally.

# result_label <outcome>: success/failure/cancelled/skipped -> emoji label
result_label() {
  case "$1" in
    success) printf '✅ Passed' ;;
    failure) printf '❌ Failed' ;;
    cancelled) printf '⚪ Cancelled' ;;
    skipped) printf '⏭️ Skipped' ;;
    *) printf '❓ %s' "$1" ;;
  esac
}

# summary: append stdin to the job summary (or print it locally)
summary() {
  if [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then
    cat >> "$GITHUB_STEP_SUMMARY"
  else
    cat
  fi
}

# details <title> <file> [lines]: collapsible block with the tail of a log, ANSI stripped
details() {
  local title=$1 file=$2 lines=${3:-60}
  {
    printf '\n<details><summary>%s</summary>\n\n~~~text\n' "$title"
    tail -n "$lines" "$file" | sed -E 's/\x1B\[[0-9;]*[A-Za-z]//g'
    printf '~~~\n\n</details>\n'
  } | summary
}

# check_row <check> <outcome>: one `| check | result |` table row (pipe it to summary)
check_row() {
  printf '| %s | %s |\n' "$1" "$(result_label "$2")"
}

# failed_details <outcome> <title> <file> [lines]: the log tail, only when the step failed
# and left a log behind
failed_details() {
  if [ "$1" = failure ] && [ -s "$3" ]; then
    details "$2" "$3" "${4:-60}"
  fi
}
