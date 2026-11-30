#!/usr/bin/env bash
# Build the submission ZIP from HEAD (lane C). No AWS calls.
#
#   bash platform/tools/make_submission.sh           # checks, then build/cost-guardian-<short sha>.zip
#   bash platform/tools/make_submission.sh --check   # checks only, no ZIP; a dirty working tree is allowed
#
# Checks the files of HEAD (not the working tree) and fails, listing every hit, if any path is a secret,
# state, plan or build file, or if any path or content holds a forbidden word or an access key.
set -u

CHECK_ONLY=0
case "${1:-}" in
  "") ;;
  --check) CHECK_ONLY=1 ;;
  *) echo "usage: $0 [--check]" >&2; exit 2 ;;
esac

ROOT="$(git rev-parse --show-toplevel)" || exit 2
cd "$ROOT" || exit 2

if [ "$CHECK_ONLY" -eq 0 ] && [ -n "$(git status --porcelain)" ]; then
  echo "Working tree is not clean; commit (or stash) first:" >&2
  git status --short >&2
  exit 1
fi

SHA="$(git rev-parse --short HEAD)"
# Built from two parts so this script does not match its own check.
WORD="cla""ude"
HITS="$(mktemp)"
trap 'rm -f "$HITS"' EXIT

# 1. Paths
git ls-tree -r --name-only HEAD | while IFS= read -r p; do
  base="${p##*/}"
  reason=""
  case "$base" in
    *.tfvars.example) ;;
    *.tfvars) reason="tfvars file" ;;
  esac
  case "$base" in
    *.tfstate*) reason="Terraform state" ;;
    *.tfplan) reason="Terraform plan" ;;
    .env*) reason="env file" ;;
    *.pem) reason="key file" ;;
  esac
  case "/$p" in
    */build/*) reason="build output" ;;
    */.terraform/*) reason=".terraform directory" ;;
    */.venv/*) reason=".venv directory" ;;
  esac
  if printf '%s' "$p" | grep -qi "$WORD"; then reason="path contains '$WORD'"; fi
  if [ -n "$reason" ]; then echo "PATH    $p  ($reason)"; fi
done >>"$HITS"

# 2. Content (text files of HEAD; -I skips binaries). Output lines are HEAD:<path>:<line>:<text>.
git grep -I -n -i -e "$WORD" HEAD -- . | sed 's/^/CONTENT /' >>"$HITS"
git grep -I -n -E -e 'AKIA[0-9A-Z]{16}' HEAD -- . | sed 's/^/KEY     /' >>"$HITS"
git grep -I -n -i -E -e 'aws_secret_access_key[[:space:]]*=[[:space:]]*["'"'"']?[^t"'"'"'[:space:]]' HEAD -- . | sed 's/^/SECRET  /' >>"$HITS"

if [ -s "$HITS" ]; then
  echo "Submission check FAILED for $SHA ($(wc -l <"$HITS" | tr -d ' ') hits):"
  cat "$HITS"
  exit 1
fi

echo "Submission check passed for $SHA ($(git ls-tree -r --name-only HEAD | wc -l | tr -d ' ') files)."
if [ "$CHECK_ONLY" -eq 1 ]; then
  exit 0
fi

mkdir -p build
OUT="build/cost-guardian-$SHA.zip"
git archive --format=zip --prefix=cost-guardian/ -o "$OUT" HEAD || exit 1
SIZE="$(wc -c <"$OUT" | tr -d ' ')"
echo "Wrote $OUT: $(git ls-tree -r --name-only HEAD | wc -l | tr -d ' ') files, $SIZE bytes."
