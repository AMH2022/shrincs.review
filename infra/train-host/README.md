# infra/train-host — merge-train host release

The host half of the merge train (ADR 5098): everything in the merge-train release tarball apart from the bundled
code. `modules/merge-train` boots stock Ubuntu 24.04 arm64 with the API host's boot steps (ADR 5070, 5071) and runs
`shrincs-install-release <version> <sha256>`, which fetches `releases/merge-train/<version>.tar.gz` from the
artifacts bucket through the S3 gateway endpoint, checks the sha256 and runs `merge-train-<version>/host/install.sh`.

## Build (admin machine, Bun 1.4.5)

    bun run package -- --train-only                    # dist/merge-train/merge-train-<git sha>.tar.gz (+ .sha256, manifest.json)
    aws s3 cp dist/merge-train/merge-train-<v>.tar.gz s3://shrincs-review-artifacts-<account>/releases/merge-train/<v>.tar.gz

The packager refuses a Bun tarball that fails `infra/host/pins.json` or a Node tarball that fails `pins.json` here
(both hashes: the `.tar.xz` and the extracted binary). Set `merge_train_release_version` and
`merge_train_release_sha256` from `manifest.json`; the instance refuses to boot without them. Upgrades:
`sudo shrincs-install-release <version> <sha256>` over SSM Run Command.

Evidence (2026-12-14, `ubuntu:24.04` container as root, `SHRINCS_SKIP_SYSTEMCTL=1`): `install.sh` created the users
and groups and the modes below; `shrincs-validate` got "Permission denied" on the mirror and on `train.env` and could
write `work/`; with `train.nft` loaded (twice: it is idempotent) `shrincs-train` reached `https://github.com/` (200)
while `shrincs-validate` could reach neither GitHub nor IMDS (the rule's counter rose); a `GITHUB_TOKEN` line in
`train.env` made `install.sh` refuse.

## Release layout (`merge-train-<version>/`)

| Path | What |
|---|---|
| `release.json` | `{"version": ..., "commit": ...}` |
| `SHA256SUMS` | every other file; `install.sh` checks it before and after copying |
| `bin/bun` | Bun 1.4.5 linux-aarch64, pinned in `infra/host/pins.json` (the API host's pin) |
| `bin/node` | Node 22 linux-arm64 (`pins.json` here): ci.yml runs Vitest on Node 22, so the checker does too |
| `app/train.js`, `app/checker.js` | the daemon and the checker |
| `host/` | this directory: `install.sh`, `train.nft`, `shrincs-train.tmpfiles.conf`, `systemd/` |

## Runtime contract: `/etc/shrincs/train.env`

Written by cloud-init, `root:shrincs-train 0640`, non-secret only. `install.sh` parses it (never sources it), requires
every key below and refuses any key that looks like a secret (`TOKEN`, `SECRET`, `PRIVATE_KEY`, `PASSWORD`).

| Key | Meaning |
|---|---|
| `TRAIN_MODE` | `dry-run` (build and check batches, record what would be pushed, never push) or `live` |
| `CONTENT_REPO`, `PLATFORM_REPO` | `owner/name` |
| `TASK_API_BASE` | `https://<canonical hostname>`; the implementer context index is `/api/v1/implementer/context-index` |
| `AWS_REGION`, `HTTPS_PROXY`, `NO_PROXY` | `NO_PROXY` holds IMDS, the S3 gateway names and `dynamodb.<region>.amazonaws.com` |
| `EVENTS_QUEUE_URL` | SQS queue fed by `webhook-ingest`'s `train` route (wake-ups only) |
| `STATE_TABLE` | DynamoDB table: single-writer lock, per-PR states, batch history (the status API reads it) |
| `STATUS_BUCKET` | the site bucket: the public status documents go to `data/api/merge-train/` (see below) |
| `BROKER_FUNCTION_NAME` | `broker-train`, the only source of GitHub tokens |
| `HYGIENE_FUNCTION_NAME` | `hygiene`, asked synchronously for the merge-group gate verdict of a batch's PRs (`train.verdict`) |
| `LOG_GROUP` | CloudWatch log group |
| `MIRROR_DIR`, `WORK_DIR` | `/var/lib/shrincs-train/mirror.git` and `/var/lib/shrincs-train/work` |

Moving from `dry-run` to `live` is an edit of `TRAIN_MODE` in place over SSM plus `systemctl restart
shrincs-merge-train`, after `merge_train_mode = "live"` is applied (that is what gives broker-train write scope).

## Users, processes and what each can reach

| Unit | User | Can reach | Cannot reach |
|---|---|---|---|
| `shrincs-merge-train` | `shrincs-train` | the mirror, IMDS (instance role), the egress proxy (`allowlist-train.txt`), SQS, DynamoDB, broker-train | — |
| `shrincs-train-checker` | `shrincs-validate` | batch worktrees (`work/`, `0750` group `shrincs-work`, writable only inside `node_modules/`), `context/` & `deps/` read-only, its socket | any network (`PrivateNetwork=yes`, `IPAddressDeny=any`, and `train.nft`), host `127.0.0.53:53` DNS, IMDS, the mirror, `staging/`, `/etc/shrincs` |
| `shrincs-train-firewall` | root, oneshot | loads `train.nft` before the checker starts | — |

The checker parses PR content (`bun run validate`, the `seed` and `baseline-r1` Vitest files), so it gets no network
and no credentials. The daemon builds every merge commit from git objects (`git merge-tree --write-tree`,
`git commit-tree`) before it asks for a verdict, and pushes those objects: a compromised checker cannot change what is
pushed, only the verdict. `bun install` from `main`'s lockfile runs as the daemon into `deps/<lockfile sha256>/`.

Directories: `/var/lib/shrincs-train` `0751`, `mirror.git` `0700`, `staging` `0700`, `work` `0750 shrincs-train:shrincs-work`,
`context` `0750 shrincs-train:shrincs-work`, `deps` `0755`; `/var/lib/shrincs-validate` `0700`; `/run/shrincs-train` `2770 shrincs-validate:shrincs-train` (tmpfiles.d).

## Operations (SSM Session Manager only; there is no SSH)

    sudo shrincs-install-release <version> <sha256>      # upgrade
    systemctl status shrincs-merge-train shrincs-train-checker
    journalctl -u shrincs-merge-train -f
    sudo nft list table inet shrincs_train               # the checker's network rule, with its counter
    sudo -u shrincs-validate curl -m 3 http://169.254.169.254/   # must fail: evidence for the isolation test

## Status API

After every cycle the daemon writes three public JSON documents (`Cache-Control: max-age=15`) that the site
distribution serves, like the API exports, from the site bucket:

| URL | Contents |
|---|---|
| `https://<site>/data/api/merge-train/status.json` | mode, hold reason, eligible count, skip reasons, the last cycle's timings, GraphQL points left |
| `https://<site>/data/api/merge-train/prs.json` | per PR: `eligible`, `skipped` (reason), `would-merge` (dry run), `merged` (tip), `dropped` (reason); final states for 24 h |
| `https://<site>/data/api/merge-train/batches.json` | the last 100 cycles that built a batch: PRs, drops, checks, gate verdict, base, tip, pushed or not |

Example: `curl -s https://staging.shrincs.review/data/api/merge-train/prs.json | jq '.prs["27026"]'`. The role may
`PutObject` under `data/api/merge-train/` only. The lock and the per-PR history also live in the DynamoDB table.
