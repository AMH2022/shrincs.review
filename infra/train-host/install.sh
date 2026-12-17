#!/usr/bin/env bash
# Install or upgrade one merge-train release (ADR 5098). Idempotent; run as root from inside an extracted release:
#   tar -xzf merge-train-<version>.tar.gz -C /tmp && sudo /tmp/merge-train-<version>/host/install.sh [--no-start]
# Reads /etc/shrincs/train.env (written by cloud-init; contract in README.md next to this file). The host holds no
# secret: GitHub tokens come from broker-train per use. Never prints configuration values.
set -euo pipefail
umask 022

die() { echo "install.sh: $*" >&2; exit 1; }
log() { echo "install.sh: $*"; }

START=1
for arg in "$@"; do
  case "$arg" in
    --no-start) START=0 ;;
    *) die "unknown option $arg" ;;
  esac
done

[ "$(id -u)" -eq 0 ] || die "must run as root"

ENV_FILE="${SHRINCS_ENV_FILE:-/etc/shrincs/train.env}"
PREFIX="${SHRINCS_PREFIX:-/opt/shrincs-train}"
DATA_DIR="${SHRINCS_DATA_DIR:-/var/lib/shrincs-train}"
CHECK_HOME="${SHRINCS_CHECK_HOME:-/var/lib/shrincs-validate}"
UNIT_DIR="${SHRINCS_UNIT_DIR:-/etc/systemd/system}"
TMPFILES_DIR="${SHRINCS_TMPFILES_DIR:-/etc/tmpfiles.d}"
TRAIN_USER=shrincs-train
CHECK_USER=shrincs-validate
WORK_GROUP=shrincs-work

REL_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)"
[ -f "$REL_DIR/release.json" ] || die "no release.json next to host/ (run from an extracted release)"
VERSION="$(sed -n 's/^  "version": "\([A-Za-z0-9._-]*\)",\{0,1\}$/\1/p' "$REL_DIR/release.json")"
[[ "$VERSION" =~ ^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$ ]] || die "cannot read a valid version from release.json"

log "verifying release $VERSION"
(cd "$REL_DIR" && sha256sum --quiet --strict -c SHA256SUMS) || die "SHA256SUMS check failed"
for f in bin/bun app/train.js app/checker.js host/train.nft host/shrincs-train.tmpfiles.conf; do
  [ -f "$REL_DIR/$f" ] || die "release is missing $f"
done

# ---- train.env (parsed, never sourced) -----------------------------------------------------------------
[ -f "$ENV_FILE" ] || die "$ENV_FILE is missing (cloud-init writes it)"
declare -A CFG=()
while IFS= read -r line || [ -n "$line" ]; do
  line="${line%$'\r'}"
  [[ -z "${line//[[:space:]]/}" || "$line" =~ ^[[:space:]]*# ]] && continue
  [[ "$line" =~ ^([A-Z][A-Z0-9_]*)=(.*)$ ]] || die "$ENV_FILE: bad line (expected KEY=VALUE)"
  CFG["${BASH_REMATCH[1]}"]="${BASH_REMATCH[2]}"
done < "$ENV_FILE"

for k in TRAIN_MODE CONTENT_REPO PLATFORM_REPO TASK_API_BASE AWS_REGION HTTPS_PROXY NO_PROXY EVENTS_QUEUE_URL STATE_TABLE STATUS_BUCKET BROKER_FUNCTION_NAME HYGIENE_FUNCTION_NAME LOG_GROUP MIRROR_DIR WORK_DIR; do
  [ -n "${CFG[$k]:-}" ] || die "$ENV_FILE: $k is required"
done
for k in "${!CFG[@]}"; do
  [[ "$k" =~ (TOKEN|SECRET|PRIVATE_KEY|PASSWORD) ]] && die "$ENV_FILE must not contain $k: the host holds no secret (broker-train mints tokens per use)"
done
[[ "${CFG[TRAIN_MODE]}" == dry-run || "${CFG[TRAIN_MODE]}" == live ]] || die "TRAIN_MODE must be dry-run or live"
[[ "${CFG[AWS_REGION]}" =~ ^[a-z]{2}(-[a-z]+)+-[0-9]$ ]] || die "AWS_REGION looks wrong"
for k in CONTENT_REPO PLATFORM_REPO; do
  [[ "${CFG[$k]}" =~ ^[A-Za-z0-9-]+/[A-Za-z0-9._-]+$ ]] || die "$k must be owner/name"
done
[[ "${CFG[TASK_API_BASE]}" =~ ^https://[a-z0-9.-]+$ ]] || die "TASK_API_BASE must be an https origin without a path"
[[ "${CFG[HTTPS_PROXY]}" =~ ^https?://[A-Za-z0-9.-]+:[0-9]+/?$ ]] || die "HTTPS_PROXY must be http(s)://host:port"
[[ "${CFG[EVENTS_QUEUE_URL]}" =~ ^https://sqs\.[a-z0-9-]+\.amazonaws\.com/[0-9]{12}/[A-Za-z0-9_-]+$ ]] || die "EVENTS_QUEUE_URL is not an SQS queue URL"
[[ ",${CFG[NO_PROXY]}," == *",169.254.169.254,"* ]] || die "NO_PROXY must contain 169.254.169.254 (IMDS)"
[[ "${CFG[NO_PROXY]}" == *"dynamodb.${CFG[AWS_REGION]}.amazonaws.com"* ]] || die "NO_PROXY must contain dynamodb.${CFG[AWS_REGION]}.amazonaws.com (gateway endpoint)"
[ "${CFG[MIRROR_DIR]}" = "$DATA_DIR/mirror.git" ] || die "MIRROR_DIR must be $DATA_DIR/mirror.git"
[ "${CFG[WORK_DIR]}" = "$DATA_DIR/work" ] || die "WORK_DIR must be $DATA_DIR/work"

# ---- users, groups and directories ---------------------------------------------------------------------
# shrincs-train: the daemon (mirror, IMDS, proxy, broker). shrincs-validate: the checker (no network, train.nft).
# shrincs-work: the only group they share, for batch worktrees.
getent group "$WORK_GROUP" >/dev/null || { log "creating group $WORK_GROUP"; groupadd --system "$WORK_GROUP"; }
if ! getent passwd "$TRAIN_USER" >/dev/null; then
  log "creating system user $TRAIN_USER"
  useradd --system --user-group --groups "$WORK_GROUP" --home-dir "$DATA_DIR" --no-create-home --shell /usr/sbin/nologin "$TRAIN_USER"
fi
if ! getent passwd "$CHECK_USER" >/dev/null; then
  log "creating system user $CHECK_USER"
  useradd --system --user-group --groups "$WORK_GROUP" --home-dir "$CHECK_HOME" --no-create-home --shell /usr/sbin/nologin "$CHECK_USER"
fi
id -nG "$CHECK_USER" | tr ' ' '\n' | grep -qx "$TRAIN_USER" && die "$CHECK_USER must not be in group $TRAIN_USER"

# 0751: the checker may traverse to work/, context/, and deps/, but cannot list the data dir or read mirror/staging.
install -d -o "$TRAIN_USER" -g "$TRAIN_USER" -m 0751 "$DATA_DIR"
install -d -o "$TRAIN_USER" -g "$TRAIN_USER" -m 0700 "$DATA_DIR/mirror.git"
install -d -o "$TRAIN_USER" -g "$TRAIN_USER" -m 0700 "$DATA_DIR/staging"
install -d -o "$TRAIN_USER" -g "$WORK_GROUP" -m 0750 "$DATA_DIR/work"
install -d -o "$TRAIN_USER" -g "$WORK_GROUP" -m 0750 "$DATA_DIR/context"
install -d -o "$TRAIN_USER" -g "$TRAIN_USER" -m 0755 "$DATA_DIR/deps"
install -d -o "$CHECK_USER" -g "$CHECK_USER" -m 0700 "$CHECK_HOME"
install -d -o root -g "$TRAIN_USER" -m 0750 "$(dirname "$ENV_FILE")"
chown root:"$TRAIN_USER" "$ENV_FILE"
chmod 0640 "$ENV_FILE"
install -d -o root -g root -m 0755 "$PREFIX" "$PREFIX/releases"

# ---- release -------------------------------------------------------------------------------------------
DEST="$PREFIX/releases/$VERSION"
if [ -d "$DEST" ] && cmp -s "$DEST/SHA256SUMS" "$REL_DIR/SHA256SUMS"; then
  log "release $VERSION already installed"
elif [ "$REL_DIR" != "$DEST" ]; then
  log "installing release to $DEST"
  rm -rf "$DEST.tmp"
  cp -a "$REL_DIR" "$DEST.tmp"
  chown -R root:root "$DEST.tmp"
  chmod -R go-w "$DEST.tmp"
  rm -rf "$DEST"
  mv "$DEST.tmp" "$DEST"
fi
(cd "$DEST" && sha256sum --quiet --strict -c SHA256SUMS) || die "installed release failed SHA256SUMS"

# ---- checker isolation: nftables rule and socket directory ---------------------------------------------
install -o root -g root -m 0644 "$DEST/host/train.nft" "$(dirname "$ENV_FILE")/train.nft"
install -d -o root -g root -m 0755 "$TMPFILES_DIR"
install -o root -g root -m 0644 "$DEST/host/shrincs-train.tmpfiles.conf" "$TMPFILES_DIR/shrincs-train.conf"

# ---- systemd units -------------------------------------------------------------------------------------
UNITS=(shrincs-train-firewall.service shrincs-train-checker.service shrincs-merge-train.service)
for u in "${UNITS[@]}"; do
  install -o root -g root -m 0644 "$DEST/host/systemd/$u" "$UNIT_DIR/$u"
done

# ---- activate (atomic symlink swap) --------------------------------------------------------------------
PREV="$(readlink "$PREFIX/current" 2>/dev/null || true)"
ln -sfn "releases/$VERSION" "$PREFIX/current.tmp"
mv -Tf "$PREFIX/current.tmp" "$PREFIX/current"
log "current -> releases/$VERSION${PREV:+ (was $PREV)}"

if [ "${SHRINCS_SKIP_SYSTEMCTL:-0}" != 1 ]; then
  systemd-tmpfiles --create "$TMPFILES_DIR/shrincs-train.conf"
  systemctl daemon-reload
  systemctl enable "${UNITS[@]}"
  if [ "$START" = 1 ]; then
    # The firewall must load before the checker runs anything: a failure here is fatal, never "start anyway".
    systemctl restart shrincs-train-firewall.service || die "train.nft did not load; the checker is not started"
    nft list table inet shrincs_train >/dev/null || die "nft table shrincs_train is missing after load"
    systemctl restart shrincs-train-checker.service || log "WARNING: checker first start failed; systemd retries (Restart=always)"
    systemctl restart shrincs-merge-train.service || log "WARNING: merge train first start failed; systemd retries (Restart=always)"
  fi
fi
log "done (mode ${CFG[TRAIN_MODE]})"
