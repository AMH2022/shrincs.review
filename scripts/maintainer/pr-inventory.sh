#!/usr/bin/env bash
# Read-only inventory of the repository's pull requests, one page at a time (issue 8303).
#
#   scripts/maintainer/pr-inventory.sh [--repo owner/name] [--state open|closed|all] [--out file] [--max-age minutes]
#
# `gh pr list --limit 3000` asks GitHub for everything in a few large GraphQL queries. With about 2,000 open PRs
# those queries came back as `HTTP 502`, and `--state all --limit 8000` stops at 8,000 rows. This script reads the
# REST listing instead, 100 PRs per call, oldest first, and tries a failed page again with a growing wait, so one
# bad answer costs one page and not the whole scan. It changes nothing: every call is a read.
#
# Output: one JSON object per line (number, state, draft, branch, kind, author, created_at, updated_at, merged_at),
# to stdout or to --out. `kind` is the branch prefix: t (task), r (review), m (platform), p (proposal) or other.
# A count per kind goes to stderr.
#
# Sharing one scan between several agents: give them the same --out file and a --max-age. A file younger than
# that many minutes is left as it is and nothing is read from GitHub. The file is replaced in one step, so a
# reader never sees half a scan.
#
# Exit 0: complete listing (or a fresh enough file). Exit 2: usage, or a page that still failed after every try;
# nothing is written then. Environment: PR_INVENTORY_TRIES (5), PR_INVENTORY_WAIT_SECONDS (2; doubles each try),
# PR_INVENTORY_MAX_PAGES (1000). Needs `gh` (any login that can read the repo) and `jq`.
set -euo pipefail

REPO="${GH_REPO:-shrincsnet/shrincs.review}"
STATE="open"
OUT=""
MAX_AGE=""
TRIES="${PR_INVENTORY_TRIES:-5}"
WAIT="${PR_INVENTORY_WAIT_SECONDS:-2}"
MAX_PAGES="${PR_INVENTORY_MAX_PAGES:-1000}"

die() { echo "pr-inventory: $*" >&2; exit 2; }
usage() { echo "usage: $0 [--repo owner/name] [--state open|closed|all] [--out file] [--max-age minutes]" >&2; exit 2; }

while [ $# -gt 0 ]; do
  case "$1" in
    --repo) [ $# -ge 2 ] || usage; REPO="$2"; shift 2 ;;
    --state) [ $# -ge 2 ] || usage; STATE="$2"; shift 2 ;;
    --out) [ $# -ge 2 ] || usage; OUT="$2"; shift 2 ;;
    --max-age) [ $# -ge 2 ] || usage; MAX_AGE="$2"; shift 2 ;;
    *) usage ;;
  esac
done
[[ "$REPO" =~ ^[A-Za-z0-9-]{1,39}/[A-Za-z0-9._-]{1,100}$ ]] || die "bad --repo: $REPO"
[[ "$STATE" =~ ^(open|closed|all)$ ]] || die "bad --state: $STATE"
for n in "$TRIES" "$WAIT" "$MAX_PAGES" ${MAX_AGE:+"$MAX_AGE"}; do [[ "$n" =~ ^[0-9]{1,6}$ ]] || die "not a whole number: $n"; done
[ "$TRIES" -ge 1 ] || die "PR_INVENTORY_TRIES must be at least 1"
[ -z "$MAX_AGE" ] || [ -n "$OUT" ] || die "--max-age needs --out"
command -v gh >/dev/null || die "gh not found"
command -v jq >/dev/null || die "jq not found"

# A shared file that is fresh enough: nothing to read.
if [ -n "$MAX_AGE" ] && [ -f "$OUT" ] && [ -n "$(find "$OUT" -mmin "-$MAX_AGE" 2>/dev/null)" ]; then
  echo "pr-inventory: $OUT is less than $MAX_AGE minutes old; kept" >&2
  exit 0
fi

TMP="$(mktemp -d)"
tmp_out=""
cleanup() {
  rm -rf "$TMP"
  if [ -n "$tmp_out" ]; then rm -f "$tmp_out"; fi
}
trap cleanup EXIT
: > "$TMP/all.jsonl"

# One page, tried again after a wait that doubles. Any failed call counts: 502 and 503, a secondary rate limit,
# a dropped connection. An answer that is not a JSON list counts too.
page() {
  local n="$1" try=1 wait="$WAIT"
  while :; do
    if gh api "repos/$REPO/pulls?state=$STATE&sort=created&direction=asc&per_page=100&page=$n" > "$TMP/page.json" 2> "$TMP/page.err" &&
       jq -e 'type == "array"' "$TMP/page.json" >/dev/null 2>&1; then
      return 0
    fi
    [ "$try" -lt "$TRIES" ] || { echo "pr-inventory: page $n failed $TRIES times: $(head -c 200 "$TMP/page.err" | tr '\n' ' ')" >&2; return 1; }
    echo "pr-inventory: page $n failed (try $try of $TRIES); waiting ${wait}s" >&2
    sleep "$wait"
    try=$((try + 1)); wait=$((wait * 2))
  done
}

n=1
while :; do
  [ "$n" -le "$MAX_PAGES" ] || die "more than $MAX_PAGES pages; raise PR_INVENTORY_MAX_PAGES"
  page "$n" || exit 2
  jq -c '.[] | (.head.ref // "") as $b | {
      number, state: (if .merged_at then "merged" else .state end), draft: (.draft // false), branch: $b,
      kind: (($b | capture("^(?<k>[trmp])/").k) // "other"), author: (.user.login // null),
      created_at, updated_at, merged_at
    }' "$TMP/page.json" >> "$TMP/all.jsonl"
  [ "$(jq 'length' "$TMP/page.json")" -eq 100 ] || break
  n=$((n + 1))
done

# A PR opened during the scan moves nothing (oldest first); one that changed state between pages can appear twice.
jq -sc 'unique_by(.number) | .[]' "$TMP/all.jsonl" > "$TMP/out.jsonl"
jq -sr '"pr-inventory: \(length) pull requests (\(group_by(.kind) | map("\(.[0].kind) \(length)") | join(", ")))"' "$TMP/out.jsonl" >&2

if [ -n "$OUT" ]; then
  tmp_out="$(mktemp "$(dirname "$OUT")/.pr-inventory.XXXXXX")"
  cp "$TMP/out.jsonl" "$tmp_out"
  mv "$tmp_out" "$OUT"
  tmp_out=""
else
  cat "$TMP/out.jsonl"
fi
