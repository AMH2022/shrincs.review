#!/usr/bin/env bash
# Install or upgrade one API host release. Idempotent; run as root from inside an extracted release:
#   tar -xzf api-host-<version>.tar.gz -C /tmp && sudo /tmp/api-host-<version>/host/install.sh [--no-start]
# An upgrade that does not become healthy goes back to the release that ran before (`shrincs-release back`, ADR 5100).
# Reads /etc/shrincs/api.env (written by cloud-init; contract in host/README.md). Never prints secret values.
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

ENV_FILE="${SHRINCS_ENV_FILE:-/etc/shrincs/api.env}"
PREFIX="${SHRINCS_PREFIX:-/opt/shrincs}"
DATA_DIR=/var/lib/shrincs
UNIT_DIR="${SHRINCS_UNIT_DIR:-/etc/systemd/system}"
SVC_USER=shrincs

REL_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)"
[ -f "$REL_DIR/release.json" ] || die "no release.json next to host/ (run from an extracted release)"
VERSION="$(sed -n 's/^  "version": "\([A-Za-z0-9._-]*\)",\{0,1\}$/\1/p' "$REL_DIR/release.json")"
[[ "$VERSION" =~ ^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$ ]] || die "cannot read a valid version from release.json"

log "verifying release $VERSION"
(cd "$REL_DIR" && sha256sum --quiet --strict -c SHA256SUMS) || die "SHA256SUMS check failed"

[ -x "$REL_DIR/bin/shrincs-api" ] || die "release $VERSION has no bin/shrincs-api: it cannot run here (package it with scripts/package)"

# ---- api.env (parsed, never sourced) -------------------------------------------------------------------
[ -f "$ENV_FILE" ] || die "$ENV_FILE is missing (cloud-init writes it)"
declare -A CFG=()
while IFS= read -r line || [ -n "$line" ]; do
  line="${line%$'\r'}"
  [[ -z "${line//[[:space:]]/}" || "$line" =~ ^[[:space:]]*# ]] && continue
  [[ "$line" =~ ^([A-Z][A-Z0-9_]*)=(.*)$ ]] || die "$ENV_FILE: bad line (expected KEY=VALUE)"
  CFG["${BASH_REMATCH[1]}"]="${BASH_REMATCH[2]}"
done < "$ENV_FILE"

for k in API_PORT SITE_ORIGIN CONTENT_REPO PLATFORM_REPO AWS_REGION HTTPS_PROXY NO_PROXY BACKUP_BUCKET SITE_BUCKET SECRET_ARNS DB_PATH GITHUB_CLIENT_ID; do
  [ -n "${CFG[$k]:-}" ] || die "$ENV_FILE: $k is required"
done
for k in INTERNAL_HMAC_KEY ADDRESS_HASH_KEY BOT_REQUEST_KEY GITHUB_CLIENT_SECRET; do
  [ -z "${CFG[$k]:-}" ] || die "$ENV_FILE must not contain $k; secrets come from Secrets Manager via SECRET_ARNS"
done
[[ "${CFG[API_PORT]}" =~ ^[0-9]{2,5}$ ]] && [ "${CFG[API_PORT]}" -ge 1024 ] && [ "${CFG[API_PORT]}" -le 65535 ] || die "API_PORT must be 1024-65535"
[[ "${CFG[DB_PATH]}" =~ ^$DATA_DIR/[A-Za-z0-9._-]+\.sqlite$ ]] || die "DB_PATH must be $DATA_DIR/<name>.sqlite"
[[ "${CFG[AWS_REGION]}" =~ ^[a-z]{2}(-[a-z]+)+-[0-9]$ ]] || die "AWS_REGION looks wrong"
for k in BACKUP_BUCKET SITE_BUCKET; do
  [[ "${CFG[$k]}" =~ ^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$ ]] || die "$k is not a valid bucket name"
done
[[ "${CFG[SITE_ORIGIN]}" =~ ^https://[a-z0-9.-]+$ ]] || die "SITE_ORIGIN must be an https origin without a path"
[[ "${CFG[HTTPS_PROXY]}" =~ ^https?://[A-Za-z0-9.-]+:[0-9]+/?$ ]] || die "HTTPS_PROXY must be http(s)://host:port"
if [ -n "${CFG[AWS_S3_US_EAST_1_REGIONAL_ENDPOINT]:-}" ]; then
  [ "${CFG[AWS_S3_US_EAST_1_REGIONAL_ENDPOINT]}" = regional ] || die "AWS_S3_US_EAST_1_REGIONAL_ENDPOINT must be 'regional' (S3 via the gateway endpoint)"
fi
[[ ",${CFG[NO_PROXY]}," == *",169.254.169.254,"* ]] || die "NO_PROXY must contain 169.254.169.254 (IMDS)"
[[ "${CFG[NO_PROXY]}" == *"s3.${CFG[AWS_REGION]}.amazonaws.com"* ]] || die "NO_PROXY must contain .s3.${CFG[AWS_REGION]}.amazonaws.com (gateway endpoint)"

# ---- user and directories ------------------------------------------------------------------------------
if ! getent passwd "$SVC_USER" >/dev/null; then
  log "creating system user $SVC_USER"
  useradd --system --user-group --home-dir "$DATA_DIR" --no-create-home --shell /usr/sbin/nologin "$SVC_USER"
fi
install -d -o "$SVC_USER" -g "$SVC_USER" -m 0750 "$DATA_DIR" "$DATA_DIR/export" "$DATA_DIR/tmp"
install -d -o root -g "$SVC_USER" -m 0750 "$(dirname "$ENV_FILE")"
chown root:"$SVC_USER" "$ENV_FILE"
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

# ---- the new program, before anything that runs is touched ---------------------------------------------
# It runs on this host, takes the settings and reads the content. The environment is the one of the unit.
if [ "${SHRINCS_SKIP_SYSTEMCTL:-0}" != 1 ]; then
  SET=(-E "LAMBDA_BASE=https://lambda.${CFG[AWS_REGION]}.amazonaws.com")
  while IFS= read -r line; do SET+=(-E "${line//\/opt\/shrincs\/current/$DEST}"); done < <(sed -n 's/^Environment=//p' "$DEST/host/systemd/shrincs-api.service")
  systemd-run --quiet --pipe --wait --collect --uid="$SVC_USER" --gid="$SVC_USER" -p EnvironmentFile="$ENV_FILE" "${SET[@]}" "$DEST/bin/shrincs-api" ctl check \
    || die "nothing changed: release $VERSION cannot start on this host"
fi

# ---- Litestream config ---------------------------------------------------------------------------------
LS_CONF="$(dirname "$ENV_FILE")/litestream.yml"
sed -e "s|@DB_PATH@|${CFG[DB_PATH]}|" -e "s|@BACKUP_BUCKET@|${CFG[BACKUP_BUCKET]}|" -e "s|@AWS_REGION@|${CFG[AWS_REGION]}|" \
  "$DEST/host/litestream.yml.tmpl" > "$LS_CONF.tmp"
chown root:"$SVC_USER" "$LS_CONF.tmp"
chmod 0640 "$LS_CONF.tmp"
mv -f "$LS_CONF.tmp" "$LS_CONF"

# ---- first boot of a replaced host: restore SQLite from the Litestream replica -------------------------
# A new instance (launch-time replacement, rebuild after loss) starts with an empty data dir. If a replica exists,
# restore it before the API starts, so the API never creates a fresh database over existing history.
# UNVERIFIED: flag names follow Litestream 0.3 (`restore -if-db-not-exists -if-replica-exists`).
if [ ! -e "${CFG[DB_PATH]}" ] && [ "${SHRINCS_SKIP_RESTORE:-0}" != 1 ]; then
  log "no database at ${CFG[DB_PATH]}; restoring from s3://${CFG[BACKUP_BUCKET]}/backups/web-wal if a replica exists"
  # S3 direct via the gateway endpoint: no proxy variables, regional endpoint, NO_PROXY from api.env.
  # Run unprivileged under $SVC_USER so restore never executes as root (SEC-26).
  runuser -u "$SVC_USER" -g "$SVC_USER" -- env -u HTTPS_PROXY -u https_proxy -u HTTP_PROXY -u http_proxy \
    AWS_REGION="${CFG[AWS_REGION]}" AWS_S3_US_EAST_1_REGIONAL_ENDPOINT=regional NO_PROXY="${CFG[NO_PROXY]}" no_proxy="${CFG[NO_PROXY]}" \
    "$DEST/bin/litestream" restore -config "$LS_CONF" -if-db-not-exists -if-replica-exists "${CFG[DB_PATH]}" \
    || die "litestream restore failed; refusing to start with an empty database (set SHRINCS_SKIP_RESTORE=1 only for a deliberate fresh start)"
  if [ -e "${CFG[DB_PATH]}" ]; then
    chown "$SVC_USER":"$SVC_USER" "${CFG[DB_PATH]}"
    chmod 0600 "${CFG[DB_PATH]}"
    log "restored ${CFG[DB_PATH]} from the replica"
  else
    log "no replica found: first deployment, the API creates a new database"
  fi
fi

# ---- systemd units -------------------------------------------------------------------------------------
UNITS=(shrincs-api.service litestream.service shrincs-snapshot.service shrincs-snapshot.timer shrincs-export.service shrincs-export.timer)
for u in "${UNITS[@]}"; do
  install -o root -g root -m 0644 "$DEST/host/systemd/$u" "$UNIT_DIR/$u"
done

# ---- operator commands: shrincs-admin (ADR 0030) runs `bin/shrincs-api ctl` of the current release; shrincs-release (ADR 5100) --
SBIN_DIR="${SHRINCS_SBIN_DIR:-/usr/local/sbin}"
install -o root -g root -m 0755 "$DEST/host/shrincs-admin.sh" "$SBIN_DIR/shrincs-admin"
install -o root -g root -m 0755 "$DEST/host/shrincs-release.sh" "$SBIN_DIR/shrincs-release.tmp"
mv -f "$SBIN_DIR/shrincs-release.tmp" "$SBIN_DIR/shrincs-release" # A `shrincs-release back` may be reading the old one.
log "installed $SBIN_DIR/shrincs-admin and $SBIN_DIR/shrincs-release"

# ---- activate (atomic symlink swap) --------------------------------------------------------------------
PREV="$(readlink "$PREFIX/current" 2>/dev/null || true)"
WAS_HEALTHY=0
if curl -fsS --max-time 2 --noproxy '*' "http://127.0.0.1:${CFG[API_PORT]}/healthz" >/dev/null 2>&1; then WAS_HEALTHY=1; fi
# Releases with a TypeScript server ran the Rust one through a drop-in (ADR 5099). The unit does that itself now. The drop-in stays
# for the way back to that release, outside systemd's directories. One in /run was on trial only.
DROP_IN="$UNIT_DIR/shrincs-api.service.d/50-rust.conf"
if [ -f "$DROP_IN" ]; then
  OF="$(sed -n 's/^# release: //p' "$DROP_IN")"
  if [[ "$OF" =~ ^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$ ]]; then install -D -o root -g root -m 0644 "$DROP_IN" "$(dirname "$ENV_FILE")/before/$OF/50-rust.conf"; fi
  rm -f "$DROP_IN"
  log "removed $DROP_IN: the unit starts the API directly"
fi
rm -f /run/systemd/system/shrincs-api.service.d/50-rust.conf "$SBIN_DIR/shrincs-server"
rmdir --ignore-fail-on-non-empty "$(dirname "$DROP_IN")" 2>/dev/null || true
ln -sfn "releases/$VERSION" "$PREFIX/current.tmp"
mv -Tf "$PREFIX/current.tmp" "$PREFIX/current"
log "current -> releases/$VERSION${PREV:+ (was $PREV)}"

if [ "${SHRINCS_SKIP_SYSTEMCTL:-0}" != 1 ]; then
  systemctl daemon-reload
  systemctl enable litestream.service shrincs-api.service shrincs-snapshot.timer shrincs-export.timer
  if [ "$START" = 1 ]; then
    # Timers and Litestream first, independently of the API: a failed first API start (egress proxy not ready,
    # fetch-secrets giving up) must not leave the 15-minute snapshot/export timers unstarted (ADR 5070).
    systemctl restart litestream.service || log "WARNING: litestream.service failed to start; systemd retries (Restart=always)"
    systemctl start shrincs-snapshot.timer shrincs-export.timer
    # A failed start is not fatal here: Restart=always with no start limit keeps retrying, and the healthz wait
    # below is the real check.
    systemctl restart shrincs-api.service || log "WARNING: shrincs-api.service first start failed; systemd retries it (Restart=always), waiting for healthz"
    # First boot can be slow (proxy still starting, secrets fetch backing off): wait up to SHRINCS_HEALTHZ_TIMEOUT s. An upgrade of
    # a healthy host has no such excuse: 120 s, or until the program ended twice.
    HEALTHZ_TIMEOUT="${SHRINCS_HEALTHZ_TIMEOUT:-$([ "$WAS_HEALTHY" = 1 ] && echo 120 || echo 300)}"
    [[ "$HEALTHZ_TIMEOUT" =~ ^[0-9]{1,4}$ ]] || die "SHRINCS_HEALTHZ_TIMEOUT must be a number of seconds"
    healthy=0
    for _ in $(seq 1 "$HEALTHZ_TIMEOUT"); do
      if curl -fsS --max-time 2 --noproxy '*' "http://127.0.0.1:${CFG[API_PORT]}/healthz" >/dev/null 2>&1; then
        healthy=1
        log "healthz OK"
        break
      fi
      if [ "$WAS_HEALTHY" = 1 ] && [ "$(systemctl show -p NRestarts --value shrincs-api.service)" -ge 2 ]; then log "the API ended twice"; break; fi
      sleep 1
    done
    if [ "$healthy" != 1 ]; then
      log "API did not become healthy within ${HEALTHZ_TIMEOUT}s; see journalctl -u shrincs-api"
      if [ "$WAS_HEALTHY" = 1 ] && [ "${SHRINCS_NO_BACK:-0}" != 1 ] && [ "$PREV" != "releases/$VERSION" ] && [ -x "$PREFIX/$PREV/bin/shrincs-api" ]; then
        SHRINCS_FROM_FAILED=1 SHRINCS_HEALTHZ_TIMEOUT=120 "$SBIN_DIR/shrincs-release" back "${PREV#releases/}" || die "release $VERSION failed, and so did the way back to ${PREV#releases/}"
        die "release $VERSION failed: ${PREV#releases/} runs again"
      fi
      die "release $VERSION is installed but not healthy"
    fi
  fi
fi

# For `shrincs-release back`. Not before this release runs: a failed one leaves the way back as it was. `back` sets it itself.
if [ "${SHRINCS_NO_BACK:-0}" != 1 ] && [ -n "$PREV" ] && [ "$PREV" != "releases/$VERSION" ] && [ -d "$PREFIX/$PREV" ]; then ln -sfn "$PREV" "$PREFIX/previous"; fi

# ---- keep the current release, the one before it and the three newest others --------------------------------------------
mapfile -t OLD < <(ls -1t "$PREFIX/releases" | grep -Fvx "$VERSION" | grep -Fvx "$(basename "$(readlink "$PREFIX/previous" 2>/dev/null || echo none)")" | grep -v '\.tmp$' | tail -n +4 || true)
for r in "${OLD[@]}"; do
  [ -n "$r" ] && rm -rf "${PREFIX:?}/releases/$r"
done
log "done ($VERSION)"
