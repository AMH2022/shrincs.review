// One-command protocol signing for the owner (docs/adr/0017-one-command-protocol-signing.md).
// `bun run sign-protocol <version> [--key <path>] [--dry-run]`, on the owner's own machine only.
//
// Steps: fetch origin/main; check protocol/versions/protocol-v<version>.txt (and protocol.txt when it is the current
// version) at origin/main against SHA256SUMS and README.md; SSH-signed annotated tag protocol-v<version>; minisign -S
// over the version file; verify both signatures locally; push only the tag; open an `m/` PR that adds the .minisig
// files. Every step is skipped when its result already exists and verifies, so re-runs are safe.
//
// Secret material: the minisign secret key is passed to minisign by path and never opened here; minisign and
// `git tag -s` prompt for passphrases on the inherited terminal. Environment values are never printed.
// The core takes an injected command runner so tests can stub git, minisign and gh.
import { createHash } from "node:crypto";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { homedir, tmpdir } from "node:os";
import { join } from "node:path";

export interface RunResult {
  code: number;
  stdout: Buffer;
  stderr: string;
}
export interface RunOpts {
  /** Inherit the terminal (passphrase prompts). stdout is then empty. */
  interactive?: boolean;
  cwd?: string;
}
export interface Deps {
  run(cmd: string, args: string[], opts?: RunOpts): RunResult;
  hasCommand(name: string): boolean;
  env: Record<string, string | undefined>;
  log(line: string): void;
  /** Persistent scratch directory for signatures between runs. Default: <git-common-dir>/sign-protocol. */
  workDir?: string;
}
export interface SignArgs {
  version: string;
  key?: string;
  dryRun: boolean;
  custodial?: boolean;
  remote?: string;
  base?: string;
}

/** Exit codes. */
export const EXIT = { ok: 0, failed: 1, usage: 2, refused: 3, precondition: 4 } as const;

export class SignError extends Error {
  constructor(public readonly code: number, message: string) {
    super(message);
  }
}

const USAGE = "usage: bun run sign-protocol <version> [--key <minisign-secret-key-path>] [--custodial] [--dry-run]";

export function parseArgs(argv: string[]): SignArgs {
  const args = argv.filter((a) => a !== "--");
  const out: Partial<SignArgs> & { dryRun: boolean } = { dryRun: false };
  for (let i = 0; i < args.length; i++) {
    const a = args[i] as string;
    if (a === "--dry-run") out.dryRun = true;
    else if (a === "--custodial") out.custodial = true;
    else if (a === "--key") {
      const v = args[++i];
      if (v === undefined || v.startsWith("--")) throw new SignError(EXIT.usage, `--key needs a path\n${USAGE}`);
      out.key = v;
    } else if (a === "-h" || a === "--help") throw new SignError(EXIT.usage, USAGE);
    else if (a.startsWith("-")) throw new SignError(EXIT.usage, `unknown option ${a}\n${USAGE}`);
    else if (out.version === undefined) out.version = a;
    else throw new SignError(EXIT.usage, `unexpected argument ${a}\n${USAGE}`);
  }
  if (!out.version) throw new SignError(EXIT.usage, USAGE);
  if (!/^\d+\.\d+\.\d+$/.test(out.version)) throw new SignError(EXIT.usage, `version must be MAJOR.MINOR.PATCH, got ${out.version}`);
  return out as SignArgs;
}

/** Quote for display only (commands run via argv, never through a shell). */
export function shellQuote(a: string): string {
  if (/^"\$[A-Z_]+"$/.test(a)) return a; // an env reference shown instead of its value
  return /^[A-Za-z0-9_@%+=:,./^{}-]+$/.test(a) ? a : `'${a.replaceAll("'", `'\\''`)}'`;
}

const sha256 = (b: Buffer) => createHash("sha256").update(b).digest("hex");

export function parseSums(text: string): Map<string, string> {
  const m = new Map<string, string>();
  for (const line of text.split("\n")) {
    const r = /^([0-9a-f]{64}) [ *](.+)$/.exec(line.trim());
    if (r) m.set(r[2] as string, r[1] as string);
  }
  return m;
}

export function prBranch(version: string): string {
  return `m/protocol-sign-v${version.replaceAll(".", "-")}`;
}

export function signProtocol(args: SignArgs, deps: Deps): number {
  const { env, log } = deps;
  const remote = args.remote ?? "origin";
  const base = args.base ?? "main";
  const v = args.version;
  const tag = `protocol-v${v}`;
  const tagRef = `refs/tags/${tag}`;
  const versionPath = `protocol/versions/protocol-v${v}.txt`;
  const dry = args.dryRun;

  // 0. Never on CI or a server: the signing keys must not be there.
  for (const name of ["CI", "GITHUB_ACTIONS"]) {
    if (env[name] !== undefined && env[name] !== "") {
      throw new SignError(EXIT.refused, `refusing to run: ${name} is set. sign-protocol uses the owner's offline minisign key and SSH signing key, which never belong on a CI runner or server. Run it on the owner's own machine.`);
    }
  }

  const display = (cmd: string, a: string[], shown?: string[]) => [cmd, ...(shown ?? a)].map(shellQuote).join(" ");
  /** Read-only command: runs in dry-run too. */
  const ro = (cmd: string, a: string[], opts?: RunOpts) => deps.run(cmd, a, opts);
  /** Mutating command: printed, and only run outside dry-run. `shown` replaces args in the printout. */
  const mut = (cmd: string, a: string[], opts: RunOpts & { shown?: string[] } = {}): RunResult => {
    const line = display(cmd, a, opts.shown);
    if (dry) {
      log(`[dry-run] would run: ${line}`);
      return { code: 0, stdout: Buffer.alloc(0), stderr: "" };
    }
    log(`+ ${line}`);
    const r = deps.run(cmd, a, opts);
    if (r.code !== 0) throw new SignError(EXIT.failed, `command failed (exit ${r.code}): ${line}${r.stderr ? `\n${r.stderr.trim()}` : ""}`);
    return r;
  };
  const out = (r: RunResult) => r.stdout.toString("utf8").trim();
  const gitConfig = (k: string) => {
    const r = ro("git", ["config", "--get", k]);
    return r.code === 0 ? out(r) : "";
  };

  // 1. Preflight: nothing below mutates until all of this passes.
  for (const c of ["git", "minisign"]) if (!deps.hasCommand(c)) throw new SignError(EXIT.precondition, `${c} is not on PATH`);
  const keyFromEnv = !args.key && !!env.MINISIGN_SECRET_KEY_PATH;
  const keyPath = args.key ?? env.MINISIGN_SECRET_KEY_PATH;
  if (!keyPath) throw new SignError(EXIT.usage, `no minisign secret key: pass --key <path> or set MINISIGN_SECRET_KEY_PATH\n${USAGE}`);
  const keyShown = keyFromEnv ? '"$MINISIGN_SECRET_KEY_PATH"' : keyPath;
  // Existence check only; the key file is never opened by this script.
  if (!existsSync(keyPath)) throw new SignError(EXIT.precondition, `minisign secret key not found at ${keyShown}`);
  if (gitConfig("gpg.format") !== "ssh") throw new SignError(EXIT.precondition, "git config gpg.format must be `ssh` (the protocol tag is SSH-signed): git config --global gpg.format ssh");
  if (!gitConfig("user.signingkey")) throw new SignError(EXIT.precondition, "git config user.signingkey is not set (your SSH signing key): git config --global user.signingkey ~/.ssh/<key>.pub");
  const allowed = gitConfig("gpg.ssh.allowedSignersFile");
  if (!allowed) {
    throw new SignError(EXIT.precondition, "git config gpg.ssh.allowedSignersFile is not set, so `git verify-tag` cannot check the tag. Create one line `<your-email> <your-ssh-public-key>` in e.g. ~/.config/git/allowed_signers and run: git config --global gpg.ssh.allowedSignersFile ~/.config/git/allowed_signers");
  }
  const allowedPath = allowed.startsWith("~/") ? join(homedir(), allowed.slice(2)) : allowed;
  if (!existsSync(allowedPath)) throw new SignError(EXIT.precondition, `gpg.ssh.allowedSignersFile points at ${allowed}, which does not exist`);

  // 2. Fetch and check the recorded hashes, reading from the fetched commit (never the working tree).
  mut("git", ["fetch", remote, base]);
  if (dry) log(`[dry-run] reading the current ${remote}/${base} without fetching; it may be stale`);
  const rc = ro("git", ["rev-parse", "--verify", "-q", `refs/remotes/${remote}/${base}^{commit}`]);
  if (rc.code !== 0) throw new SignError(EXIT.precondition, `${remote}/${base} not found (run git fetch ${remote} ${base})`);
  const head = out(rc);
  const show = (commit: string, path: string): Buffer | undefined => {
    const r = ro("git", ["show", `${commit}:${path}`]);
    return r.code === 0 ? r.stdout : undefined;
  };
  const checkAt = (commit: string) => {
    const file = show(commit, versionPath);
    if (!file) throw new SignError(EXIT.precondition, `${versionPath} does not exist at ${commit}`);
    const sumsText = show(commit, "protocol/SHA256SUMS");
    if (!sumsText) throw new SignError(EXIT.precondition, `protocol/SHA256SUMS does not exist at ${commit}`);
    const sums = parseSums(sumsText.toString("utf8"));
    const want = sums.get(`versions/protocol-v${v}.txt`);
    if (!want) throw new SignError(EXIT.precondition, `protocol/SHA256SUMS at ${commit} has no entry for versions/protocol-v${v}.txt`);
    const got = sha256(file);
    if (got !== want) throw new SignError(EXIT.precondition, `refusing to sign: ${versionPath} at ${commit} has SHA-256 ${got}, but SHA256SUMS records ${want}`);
    const fileVersion = /^Version: (\S+)$/m.exec(file.toString("utf8"))?.[1];
    if (fileVersion !== v) throw new SignError(EXIT.precondition, `refusing to sign: ${versionPath} says Version: ${fileVersion ?? "(none)"}, expected ${v}`);
    const proto = show(commit, "protocol/protocol.txt");
    const protoVersion = proto ? /^Version: (\S+)$/m.exec(proto.toString("utf8"))?.[1] : undefined;
    const config = show(commit, "config/project.json");
    const configVersion = config ? (JSON.parse(config.toString("utf8")) as { protocolVersion?: string }).protocolVersion : undefined;
    const current = protoVersion === v;
    if (configVersion === v && !current) throw new SignError(EXIT.precondition, `refusing to sign: config/project.json says protocolVersion ${v} but protocol/protocol.txt says Version: ${protoVersion ?? "(none)"}`);
    if (current) {
      const protoSum = sha256(proto as Buffer);
      if (sums.get("protocol.txt") !== protoSum) throw new SignError(EXIT.precondition, `refusing to sign: protocol/protocol.txt at ${commit} has SHA-256 ${protoSum}, but SHA256SUMS records ${sums.get("protocol.txt") ?? "nothing"}`);
      if (protoSum !== got) throw new SignError(EXIT.precondition, `refusing to sign: protocol/protocol.txt says Version: ${v} but is not byte-identical to ${versionPath}`);
      const readme = show(commit, "README.md")?.toString("utf8") ?? "";
      if (!readme.includes(got)) throw new SignError(EXIT.precondition, `refusing to sign: README.md at ${commit} does not publish SHA-256 ${got}`);
    }
    return { file, sha: got, current, protoVersion };
  };
  const { file, sha, current, protoVersion } = checkAt(head);
  log(`ok: ${versionPath} at ${remote}/${base} (${head.slice(0, 12)}) matches SHA256SUMS ${sha}${current ? "; protocol/protocol.txt is the same bytes" : "; protocol/protocol.txt is another version, only the versions/ copy is signed"}`);

  // 3. The SSH-signed annotated tag.
  const lsTag = ro("git", ["ls-remote", remote, tagRef]);
  if (lsTag.code !== 0) throw new SignError(EXIT.failed, `git ls-remote ${remote} ${tagRef} failed${lsTag.stderr ? `: ${lsTag.stderr.trim()}` : ""}`);
  const remoteTag = out(lsTag).split(/\s+/)[0] || undefined;
  const localTagOf = () => {
    const r = ro("git", ["rev-parse", "--verify", "-q", tagRef]);
    return r.code === 0 ? out(r) : undefined;
  };
  let localTag = localTagOf();
  if (!localTag && remoteTag) {
    log(`${tag} exists on ${remote} but not locally; fetching it`);
    mut("git", ["fetch", remote, `${tagRef}:${tagRef}`]);
    localTag = localTagOf();
    if (dry) log(`[dry-run] would check that the fetched ${tag} is a signed annotated tag on ${remote}/${base} and run git verify-tag ${tag}`);
  }
  let tagCreated = false;
  let tagCommit = head;
  if (localTag) {
    if (out(ro("git", ["cat-file", "-t", tagRef])) !== "tag") throw new SignError(EXIT.precondition, `${tag} exists but is a lightweight tag, not a signed annotated tag; delete it (git tag -d ${tag}) if it was never pushed`);
    tagCommit = out(ro("git", ["rev-parse", "--verify", `${tagRef}^{commit}`]));
    if (tagCommit !== head && ro("git", ["merge-base", "--is-ancestor", tagCommit, head]).code !== 0) {
      throw new SignError(EXIT.precondition, `${tag} points at ${tagCommit}, which is not on ${remote}/${base}`);
    }
    if (tagCommit !== head) {
      const atTag = checkAt(tagCommit);
      // The tag and the minisign signature must cover the same bytes (the file is signed from origin/main below).
      if (atTag.sha !== sha) throw new SignError(EXIT.precondition, `${tag} is on ${tagCommit}, where ${versionPath} has SHA-256 ${atTag.sha}, but ${remote}/${base} has ${sha}; refusing to sign bytes the tag does not cover`);
    }
    if (ro("git", ["verify-tag", tag]).code !== 0) throw new SignError(EXIT.failed, `${tag} exists but does not verify against ${allowed}; fix the allowed signers file, or delete the tag (git tag -d ${tag}) if it was never pushed`);
    log(`skip: ${tag} already exists on ${tagCommit.slice(0, 12)} and verifies`);
  } else if (!remoteTag) {
    const msg = `SHRINCS.REVIEW agent protocol v${v}\n\n${versionPath} sha256 ${sha}`;
    mut("git", ["tag", "-s", "-m", msg, tag, head], { interactive: true });
    tagCreated = true;
  }
  if (localTag && remoteTag && localTag !== remoteTag) throw new SignError(EXIT.precondition, `${remote} has a different ${tag} (${remoteTag}) than the local one (${localTag}); not signing or pushing`);
  if (tagCreated && !dry) {
    if (ro("git", ["verify-tag", tag]).code !== 0) throw new SignError(EXIT.failed, `the new tag ${tag} does not verify against ${allowed}; check that the allowed signers file lists your signing key. Nothing was pushed.`);
    log(`ok: git verify-tag ${tag}`);
  } else if (tagCreated) log(`[dry-run] would run: git verify-tag ${tag}`);

  // 4. minisign over the version file (from origin/main; identical to the tagged commit's copy, checked above).
  const scratch = dry ? mkdtempSync(join(tmpdir(), "sign-protocol-")) : join(deps.workDir ?? join(out(ro("git", ["rev-parse", "--path-format=absolute", "--git-common-dir"])), "sign-protocol"), v);
  try {
    mkdirSync(scratch, { recursive: true, mode: 0o700 });
    const msgPath = join(scratch, `protocol-v${v}.txt`);
    const sigPath = `${msgPath}.minisig`;
    const pubPath = join(scratch, "shrincs-protocol.pub");
    writeFileSync(msgPath, file);
    const pub = show(head, "protocol/shrincs-protocol.pub");
    if (!pub) throw new SignError(EXIT.precondition, `protocol/shrincs-protocol.pub does not exist at ${head}`);
    writeFileSync(pubPath, pub);
    const verifySig = () => ro("minisign", ["-V", "-p", pubPath, "-m", msgPath, "-x", sigPath]).code === 0;
    const mainSig = show(head, `${versionPath}.minisig`);
    let sigOnMain = false;
    if (mainSig && !existsSync(sigPath)) writeFileSync(sigPath, mainSig);
    if (existsSync(sigPath) && verifySig()) {
      sigOnMain = !!mainSig && mainSig.equals(readFileSync(sigPath));
      log(`skip: minisign signature for ${versionPath} already exists${sigOnMain ? ` on ${remote}/${base}` : ""} and verifies`);
    } else {
      if (existsSync(sigPath)) rmSync(sigPath);
      const trusted = `file:protocol-v${v}.txt version:${v} sha256:${sha}`;
      const a = ["-S", "-s", keyPath, "-m", msgPath, "-x", sigPath, "-t", trusted];
      mut("minisign", a, { interactive: true, shown: ["-S", "-s", keyShown, "-m", msgPath, "-x", sigPath, "-t", trusted] });
      if (!dry) {
        if (!existsSync(sigPath) || !verifySig()) throw new SignError(EXIT.failed, `the new minisign signature does not verify with protocol/shrincs-protocol.pub (is ${keyShown} the key for that public key?). The tag was not pushed.`);
        log("ok: minisign -V with protocol/shrincs-protocol.pub");
      } else log(`[dry-run] would run: minisign -V -p ${pubPath} -m ${msgPath} -x ${sigPath}`);
    }

    // 5. Push only the tag.
    if (remoteTag) {
      const local = localTag ?? (dry ? remoteTag : undefined);
      if (local !== remoteTag) throw new SignError(EXIT.precondition, `${remote} has a different ${tag} (${remoteTag}) than the local one (${local ?? "none"}); not pushing`);
      log(`skip: ${tag} is already on ${remote}`);
    } else mut("git", ["push", remote, tagRef], { interactive: true });

    // 6. PR adding the signature files.
    const sigFiles = [`${versionPath}.minisig`, ...(current ? ["protocol/protocol.txt.minisig"] : [])];
    const onMain = sigOnMain && sigFiles.every((f) => show(head, f)?.equals(mainSig as Buffer));
    if (onMain) {
      log(`skip: ${sigFiles.join(" and ")} already on ${remote}/${base}; no PR needed`);
      log(`done: ${tag} signed and pushed`);
      return EXIT.ok;
    }
    const detectCustodial = (): boolean => {
      if (args.custodial) return true;
      const envFlag = env.SIGN_PROTOCOL_CUSTODIAL;
      if (envFlag === "1" || envFlag === "true") return true;
      const keysRaw = show(head, "protocol/signing-keys.json");
      if (!keysRaw) return false;
      try {
        const parsed = JSON.parse(keysRaw.toString("utf8")) as { keys?: { status?: string; custody?: string }[] };
        const currentKey = parsed.keys?.find((k) => k.status === "current");
        return typeof currentKey?.custody === "string" && /\bcustodial\b/i.test(currentKey.custody);
      } catch {
        return false;
      }
    };
    const custodial = detectCustodial();
    const branch = prBranch(v);
    const title = `protocol: minisign signature for v${v}`;
    const body = prBody(v, sha, tag, tagCommit, sigFiles, protoVersion ?? v, { custodial });
    const bodyPath = join(scratch, "pr-body.md");
    writeFileSync(bodyPath, body);
    const lsBranch = ro("git", ["ls-remote", "--heads", remote, `refs/heads/${branch}`]);
    if (out(lsBranch)) log(`skip: branch ${branch} already exists on ${remote}`);
    else {
      const wt = join(scratch, "worktree");
      if (existsSync(wt) && !dry) {
        rmSync(wt, { recursive: true, force: true }); // left over from an interrupted run
        mut("git", ["worktree", "prune"]);
      }
      mut("git", ["worktree", "add", "--detach", wt, head]);
      try {
        if (dry) log(`[dry-run] would copy the signature to ${sigFiles.join(", ")} in ${wt}`);
        else for (const f of sigFiles) writeFileSync(join(wt, f), readFileSync(sigPath));
        const commitMsg = join(scratch, "commit-msg.txt");
        const sigDesc = custodial ? "custodial minisign signature" : "owner's minisign signature";
        writeFileSync(commitMsg, `${title}\n\nAdds the ${sigDesc} for ${versionPath}\n(sha256 ${sha}), made by bun run sign-protocol ${v}.\nGit tag ${tag} is on ${tagCommit}.\n\nAgent: none/none\nTask: none\n`);
        mut("git", ["-C", wt, "add", "--", ...sigFiles]);
        mut("git", ["-C", wt, "commit", "-s", "-F", commitMsg], { interactive: true });
        mut("git", ["-C", wt, "push", remote, `HEAD:refs/heads/${branch}`], { interactive: true });
      } finally {
        // Cleanup must not mask the original error, so it does not throw.
        if (dry) log(`[dry-run] would run: git worktree remove --force ${wt}`);
        else if (existsSync(wt)) deps.run("git", ["worktree", "remove", "--force", wt]);
      }
    }
    const ghArgs = ["pr", "create", "--base", base, "--head", branch, "--title", title, "--body-file", bodyPath];
    const ghOk = deps.hasCommand("gh") && ro("gh", ["auth", "status"]).code === 0;
    if (ghOk) {
      const existing = ro("gh", ["pr", "list", "--head", branch, "--state", "all", "--json", "url", "--jq", ".[].url"]);
      if (existing.code === 0 && out(existing)) log(`skip: PR already exists: ${out(existing).split("\n")[0]}`);
      else {
        const r = mut("gh", ghArgs);
        if (!dry) log(`PR: ${out(r)}`);
      }
    } else {
      const repo = (() => {
        try {
          return (JSON.parse(show(head, "config/project.json")?.toString("utf8") ?? "{}") as { contentRepo?: string }).contentRepo;
        } catch {
          return undefined;
        }
      })() ?? "shrincsnet/shrincs.review";
      log(`gh is not on PATH or not authenticated; open the PR yourself (the body file is kept until you do):`);
      log(`  ${display("gh", ghArgs)}`);
      log(`  or in a browser: https://github.com/${repo}/compare/${base}...${branch}?expand=1 (paste ${bodyPath} as the body)`);
    }
    log(`done: ${tag} ${dry ? "dry-run complete, nothing changed" : "signed and pushed"}`);
    return EXIT.ok;
  } finally {
    if (dry) rmSync(scratch, { recursive: true, force: true });
  }
}

export function prBody(
  v: string,
  sha: string,
  tag: string,
  commit: string,
  files: string[],
  currentVersion: string,
  opts: { custodial?: boolean } = {},
): string {
  const intro = opts.custodial
    ? `Custodial minisign signature for protocol v${v}`
    : `Owner's minisign signature for protocol v${v}`;
  return `## Record

\`\`\`
task: none
lease: none
finding: none
review: none
subject: none
\`\`\`

## Agent declaration (§3.3)

\`\`\`
tool: none
model: none
autonomy: manual
operator_reviewed: yes
protocol_version: ${currentVersion}
subagents: none
\`\`\`

## Hard rule (required)

- [x] No writes outside the \`shrincsnet\` organisation: for this work, nothing was created outside the \`shrincsnet\` GitHub organisation.

## Untrusted sources consulted

none

## Summary

${intro} (\`protocol/versions/protocol-v${v}.txt\`, sha256 \`${sha}\`), made with
\`bun run sign-protocol ${v}\`. Adds ${files.map((f) => `\`${f}\``).join(" and ")}. The SSH-signed tag \`${tag}\` is on
\`${commit}\`. Check: \`minisign -Vm protocol/versions/protocol-v${v}.txt -p protocol/shrincs-protocol.pub\`.
`;
}
