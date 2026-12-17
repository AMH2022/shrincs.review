#!/usr/bin/env bash
# Custodial protocol signing (ADR 0028). Run by the operator ONLY after the owner has explicitly said
# "sign <version>". Fetches both custodial secrets from AWS SSM Parameter Store into a private tmpfs directory, runs
# `bun run sign-protocol <version> --key <tmpfs path>` with git set (for this process only) to SSH-sign the tag with
# the custodial key and to verify it with the repo's protocol/allowed_signers, then shreds the files.
#
#   scripts/maintainer/sign-protocol-custodial.sh <version> [--dry-run] [--accept-text-key-mismatch]
#
#   --dry-run   fetches NOTHING from AWS; uses empty placeholder files and runs sign-protocol --dry-run.
#   --accept-text-key-mismatch
#               sign even though the version's text names a different minisign key ID (see below). Owner decision only.
#
# Guards: refuses under CI (CI / GITHUB_ACTIONS set) and when the working directory is not a tmpfs; refuses when the
# protocol text of <version> names a minisign key ID other than the current one in protocol/signing-keys.json (a
# custodial signature would contradict the text it signs). 0.3.0 was amended to name EB9481D5488883E6 (ADR 0028).
# Never prints key material: secrets go from `aws` stdout straight to 0600 files; only paths and parameter names are
# logged. Every SSM read is logged by CloudTrail.
#
# Env: AWS_REGION (default us-east-1), SIGN_TMPFS (default $XDG_RUNTIME_DIR, else /dev/shm),
#      SSM_MINISIGN (default /shrincs/protocol-signing/minisign-secret),
#      SSM_TAG_SSH (default /shrincs/protocol-signing/tag-ssh-secret).
# Exit: 0 ok, 1 failed, 2 usage, 3 refused (CI), 4 precondition.
set -euo pipefail
umask 077

usage() { echo "usage: scripts/maintainer/sign-protocol-custodial.sh <version> [--dry-run] [--accept-text-key-mismatch]" >&2; exit 2; }
say() { echo "sign-protocol-custodial: $*" >&2; }

for name in CI GITHUB_ACTIONS; do
  if [ -n "${!name:-}" ]; then say "refusing to run: $name is set. Custodial signing runs on the operator's machine, never on CI."; exit 3; fi
done

version="" dry=0 accept_mismatch=0
for a in "$@"; do
  case "$a" in
    --dry-run) dry=1 ;;
    --accept-text-key-mismatch) accept_mismatch=1 ;;
    -*) usage ;;
    *) [ -z "$version" ] || usage; version="$a" ;;
  esac
done
[[ "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || usage

repo="$(cd "$(dirname "$0")/../.." && pwd)"
region="${AWS_REGION:-us-east-1}"
p_minisign="${SSM_MINISIGN:-/shrincs/protocol-signing/minisign-secret}"
p_ssh="${SSM_TAG_SSH:-/shrincs/protocol-signing/tag-ssh-secret}"
allowed="$repo/protocol/allowed_signers"

for tool in aws minisign git shred bun; do
  command -v "$tool" >/dev/null 2>&1 || { say "missing tool: $tool"; exit 4; }
done
[ -f "$allowed" ] || { say "missing $allowed"; exit 4; }

base="${SIGN_TMPFS:-${XDG_RUNTIME_DIR:-/dev/shm}}"
[ -d "$base" ] || { say "tmpfs directory $base does not exist (set SIGN_TMPFS)"; exit 4; }
fstype="$(stat -f -c %T "$base" 2>/dev/null || echo unknown)"
case "$fstype" in tmpfs|ramfs) ;; *) say "refusing: $base is $fstype, not tmpfs; secrets must never touch a disk (set SIGN_TMPFS)"; exit 4 ;; esac

# The text being signed must not name a different key than the one signing it.
# In a git checkout, read from origin/main (matching sign-protocol) instead of a potentially stale working tree.
if [ -e "$repo/.git" ]; then
  remote="${SIGN_REMOTE:-origin}"
  base_ref="${SIGN_BASE:-main}"
  ref="$remote/$base_ref"
  if [ "$dry" = 0 ]; then
    git -C "$repo" fetch --quiet "$remote" "$base_ref" || { say "failed to fetch $ref"; exit 4; }
  else
    say "[dry-run] reading $ref without fetching; it may be stale"
  fi
  text_content="$(git -C "$repo" show "$ref:protocol/versions/protocol-v$version.txt" 2>/dev/null || git -C "$repo" show "$ref:protocol/protocol.txt" 2>/dev/null || true)"
  [ -n "$text_content" ] || { say "no protocol text for $version at $ref (protocol/versions/protocol-v$version.txt or protocol/protocol.txt)"; exit 4; }
  keys_content="$(git -C "$repo" show "$ref:protocol/signing-keys.json" 2>/dev/null || true)"
  [ -n "$keys_content" ] || { say "missing protocol/signing-keys.json at $ref"; exit 4; }
else
  text="$repo/protocol/versions/protocol-v$version.txt"
  [ -f "$text" ] || text="$repo/protocol/protocol.txt"
  [ -f "$text" ] || { say "no protocol text for $version (protocol/versions/protocol-v$version.txt or protocol/protocol.txt)"; exit 4; }
  text_content="$(cat "$text")"
  [ -f "$repo/protocol/signing-keys.json" ] || { say "missing protocol/signing-keys.json"; exit 4; }
  keys_content="$(cat "$repo/protocol/signing-keys.json")"
fi
grep -q "^Version: $version\$" <<< "$text_content" || { say "no protocol text for $version (protocol/versions/protocol-v$version.txt or protocol/protocol.txt)"; exit 4; }
current_id="$(grep -A2 '"status": "current"' -B4 <<< "$keys_content" | sed -n 's/.*"key_id": "\([0-9A-F]\{16\}\)".*/\1/p' | head -1)"
[ -n "$current_id" ] || { say "no current key in protocol/signing-keys.json"; exit 4; }
named_ids="$(sed -n '1,/^PART 0\./p' <<< "$text_content" | tr '\n' ' ' | grep -oE 'key ID +[0-9A-F]{16}' | grep -oE '[0-9A-F]{16}' | sort -u || true)"
for id in $named_ids; do
  if [ "$id" != "$current_id" ]; then
    if [ "$accept_mismatch" = 1 ]; then say "WARNING: protocol $version names key ID $id; signing with $current_id (--accept-text-key-mismatch)."
    else say "refusing: protocol $version names minisign key ID $id, but the current key is $current_id. Sign this version with the key it names, or release a version whose text names $current_id (owner decision; ADR 0028)."; exit 4; fi
  fi
done

dir="$(mktemp -d "$base/shrincs-sign.XXXXXX")"
cleanup() {
  local f
  for f in "$dir"/*; do [ -e "$f" ] && shred -u -z "$f" 2>/dev/null || rm -f "$f"; done
  rmdir "$dir" 2>/dev/null || rm -rf "$dir"
}
trap cleanup EXIT INT TERM HUP
mkey="$dir/minisign.key"
skey="$dir/tag-ssh.key"

if [ "$dry" = 1 ]; then
  say "[dry-run] would fetch $p_minisign and $p_ssh from SSM ($region) into $dir; fetching nothing"
  : > "$mkey"; : > "$skey"
else
  say "fetching $p_minisign and $p_ssh from SSM ($region) into $dir (CloudTrail logs both reads)"
  aws ssm get-parameter --region "$region" --name "$p_minisign" --with-decryption --query Parameter.Value --output text > "$mkey"
  aws ssm get-parameter --region "$region" --name "$p_ssh" --with-decryption --query Parameter.Value --output text > "$skey"
  [ -s "$mkey" ] && [ -s "$skey" ] || { say "an SSM parameter came back empty"; exit 1; }
fi
chmod 600 "$mkey" "$skey"

# Git configuration for this process only (no change to the operator's global config).
export GIT_CONFIG_COUNT=3
export GIT_CONFIG_KEY_0=gpg.format GIT_CONFIG_VALUE_0=ssh
export GIT_CONFIG_KEY_1=user.signingkey GIT_CONFIG_VALUE_1="$skey"
export GIT_CONFIG_KEY_2=gpg.ssh.allowedSignersFile GIT_CONFIG_VALUE_2="$allowed"
export SIGN_PROTOCOL_CUSTODIAL=1

args=("$version" --key "$mkey")
[ "$dry" = 1 ] && args+=(--dry-run)
say "running: bun run sign-protocol ${args[*]}"
set +e
(cd "$repo" && bun run sign-protocol "${args[@]}")
rc=$?
set -e
say "shredding $dir"
exit "$rc"
