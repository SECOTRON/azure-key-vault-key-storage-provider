#!/usr/bin/env bash
# Opens a pull request on microsoft/winget-pkgs with the validated manifests of one version.
# The branch is created on FORK_OWNER/winget-pkgs at upstream master (forks share objects, so
# no sync is needed) and the files are committed with the contents API: no clone of the huge
# repository. Refuses to run twice for the same version.
# Env: GH_TOKEN (classic PAT of FORK_OWNER, public_repo), FORK_OWNER, VERSION,
#      MANIFEST_DIR (folder holding manifests/s/SECOTRON/AzureKeyVaultKSP/<version>)
set -euo pipefail

: "${GH_TOKEN:?WINGET_TOKEN secret is missing in the winget environment}" "${FORK_OWNER:?}" "${VERSION:?}" "${MANIFEST_DIR:?}"
[[ "$VERSION" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo "::error::bad version '$VERSION'"; exit 1; }

UPSTREAM=microsoft/winget-pkgs
FORK="$FORK_OWNER/winget-pkgs"
ID=SECOTRON.AzureKeyVaultKSP
REL="manifests/s/SECOTRON/AzureKeyVaultKSP/$VERSION"
BRANCH="secotron-azurekeyvaultksp-$VERSION"
SRC="$MANIFEST_DIR/$REL"
[ -d "$SRC" ] || { echo "::error::no manifests in $SRC"; exit 1; }

summary() { echo "$1" >> "${GITHUB_STEP_SUMMARY:-/dev/null}"; echo "$1"; }

if gh api "repos/$UPSTREAM/contents/$REL" --silent 2>/dev/null; then
  summary "winget: $ID $VERSION is already in $UPSTREAM; nothing to do."
  exit 0
fi
open=$(gh pr list -R "$UPSTREAM" --state open --search "$ID $VERSION in:title" --json url --jq '.[0].url // empty')
if [ -n "$open" ]; then
  summary "winget: a pull request for $ID $VERSION is already open: $open"
  exit 0
fi

# Until the package exists in winget-pkgs, only one "New package" PR may be in the moderators'
# queue: a second one (another version) would compete with it. Hold this version; once the first
# PR is merged, the next release goes in as a normal update.
if ! gh api "repos/$UPSTREAM/contents/manifests/s/SECOTRON/AzureKeyVaultKSP" --silent 2>/dev/null; then
  first=$(gh pr list -R "$UPSTREAM" --state open --search "\"New package: $ID\" in:title" --json url --jq '.[0].url // empty')
  if [ -n "$first" ]; then
    summary "winget: held $ID $VERSION. The first submission is still in review: $first. Rerun winget-validate.yml (version $VERSION, submit) after it is merged."
    exit 0
  fi
fi

gh api "repos/$FORK" --silent || gh api -X POST "repos/$UPSTREAM/forks" -F default_branch_only=true --silent
base=$(gh api "repos/$UPSTREAM/git/ref/heads/master" --jq .object.sha)
if gh api "repos/$FORK/git/ref/heads/$BRANCH" --silent 2>/dev/null; then
  echo "::error::branch $BRANCH already exists on $FORK without an open PR; delete it and rerun"
  exit 1
fi
gh api "repos/$FORK/git/refs" -f ref="refs/heads/$BRANCH" -f sha="$base" --silent

if gh api "repos/$UPSTREAM/contents/manifests/s/SECOTRON/AzureKeyVaultKSP" --silent 2>/dev/null; then
  title="Update: $ID version $VERSION"
else
  title="New package: $ID version $VERSION"
fi

for f in "$SRC"/*.yaml; do
  name=$(basename "$f")
  jq -n --arg c "$(base64 < "$f" | tr -d '\n')" --arg b "$BRANCH" --arg m "$title ($name)" \
    '{message: $m, content: $c, branch: $b}' |
    gh api -X PUT "repos/$FORK/contents/$REL/$name" --input - --silent
done

body="## 📖 Description

$title. Released at https://github.com/SECOTRON/azure-key-vault-key-storage-provider/releases/tag/v$VERSION (MSI Authenticode-signed by SECOTRON).

## 📦 Manifest Checklist

- [x] Checked that there aren't other open pull requests for the same manifest update/change
- [x] This PR only modifies one (1) manifest
- [x] Validated manifest locally with \`winget validate --manifest <path>\`
- [x] Tested manifest locally with \`winget install --manifest <path>\` (clean Windows Server 2025 runner: install, provider registered with CNG, clean uninstall)
- [x] Manifest conforms to the 1.28 schema

Submitted by the release workflow of SECOTRON/azure-key-vault-key-storage-provider."
url=$(gh pr create -R "$UPSTREAM" -B master -H "$FORK_OWNER:$BRANCH" -t "$title" -b "$body")
summary "winget: opened $url"
