#!/usr/bin/env bash
# Run only from the tested workflow checkout. Each retry uses a new data snapshot
# and a private index, without replacing the executable scripts under our feet.
set -euo pipefail
: "${URMAIL_OFFICIAL_SIGNING_KEY:?missing catalog signing key}"
: "${RUNNER_TEMP:?missing runner directory}"
: "${GITHUB_SHA:?missing tested revision}"
umask 077
work=$(mktemp -d "${RUNNER_TEMP}/publish.XXXXXXXX")
trap 'rm -rf "$work"' EXIT
printf '%s\n' "$URMAIL_OFFICIAL_SIGNING_KEY" > "$work/signing.key"
unset URMAIL_OFFICIAL_SIGNING_KEY
export GIT_AUTHOR_NAME="github-actions[bot]"
export GIT_AUTHOR_EMAIL="41898282+github-actions[bot]@users.noreply.github.com"
export GIT_COMMITTER_NAME=$GIT_AUTHOR_NAME GIT_COMMITTER_EMAIL=$GIT_AUTHOR_EMAIL

for attempt in {1..10}; do
  git fetch origin main
  parent=$(git rev-parse FETCH_HEAD)
  git merge-base --is-ancestor "$GITHUB_SHA" "$parent"
  if ! git diff --quiet "$GITHUB_SHA" "$parent" -- . ':!apps' ':!index.json' ':!index.json.sig' ':!v2/index.json' ':!v2/index.json.sig'; then
    echo "Publication code or frozen history changed. Re-run on the tested main revision." >&2
    exit 1
  fi
  data="$work/data-$attempt"
  mkdir "$data"
  paths=(apps legacy index.json index.json.sig)
  if git cat-file -e "$parent:v2" 2>/dev/null; then paths+=(v2); fi
  if git ls-tree -r "$parent" -- "${paths[@]}" | grep -Ev '^100644 blob ' > "$work/disallowed"; then
    echo "Only regular data files are permitted." >&2
    exit 1
  fi
  git archive "$parent" -- "${paths[@]}" | tar -xf - -C "$data"
  args=(--out-dir "$data" --urmailctl "$RUNNER_TEMP/urmailctl" --key "$work/signing.key")
  case "$MODE" in
    refresh)
      args+=(--refresh)
      message="chore(catalog): refresh both signed snapshots"
      ;;
    restore)
      git merge-base --is-ancestor "$RESTORE_COMMIT" "$parent"
      git show "$RESTORE_COMMIT:index.json" > "$work/prior.json"
      git show "$RESTORE_COMMIT:index.json.sig" > "$work/prior.json.sig"
      args+=(--restore-index "$work/prior.json")
      message="chore(catalog): restore available versions from $RESTORE_COMMIT"
      ;;
    upsert)
      args+=(--verifier "$RUNNER_TEMP/verify-package" --upsert-archive "$RUNNER_TEMP/dl/$ASSET"
        --repo "$REPO" --tag "$TAG" --digest "$DIGEST" --notes "$RUNNER_TEMP/dl/notes.json"
        --published-at "$PUBLISHED_AT")
      message="chore(catalog): register $REPO@$TAG"
      ;;
    *) echo "Unknown catalog operation" >&2; exit 1 ;;
  esac
  python3 scripts/build-catalog.py "${args[@]}"
  export GIT_INDEX_FILE="$work/staging-$attempt"
  git read-tree "$parent"
  git --work-tree="$data" add -- apps index.json index.json.sig v2/index.json v2/index.json.sig
  tree=$(git write-tree)
  if [[ "$tree" == "$(git rev-parse "$parent^{tree}")" ]]; then
    echo "Release is already published in both signed snapshots."
    exit 0
  fi
  revision=$(git commit-tree "$tree" -p "$parent" -m "$message")
  if git push origin "$revision:refs/heads/main"; then
    echo "Published $revision on attempt $attempt"
    exit 0
  fi
  sleep $(( RANDOM % 4 + attempt ))
done
echo "Failed to publish after 10 attempts" >&2
exit 1
