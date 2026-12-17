import { existsSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { describe, expect, it } from "vitest";
import {
  buildSandboxCommandSpec,
  buildZeroSecretSandboxEnv,
  probeSandboxIsolator,
  resolveSandboxIsolation,
  runSandboxTestCommand,
} from "../src/sandbox.ts";

describe("mirror-patcher sandbox containment", () => {
  it("never exposes host process.env.HOME in buildZeroSecretSandboxEnv and isolates git/XDG/GPG config", () => {
    const env = buildZeroSecretSandboxEnv();
    try {
      expect(env.HOME).toBeTruthy();
      expect(env.HOME).not.toBe(process.env.HOME);
      expect(env.HOME).not.toBe("/tmp");
      expect(existsSync(env.HOME!)).toBe(true);
      expect(env.XDG_CONFIG_HOME).toBe(join(env.HOME!, ".config"));
      expect(env.XDG_CACHE_HOME).toBe(join(env.HOME!, ".cache"));
      expect(env.GNUPGHOME).toBe(join(env.HOME!, ".gnupg"));
      expect(env.GIT_CONFIG_GLOBAL).toBe("/dev/null");
      expect(env.GIT_CONFIG_NOSYSTEM).toBe("1");
      expect(env.AWS_ACCESS_KEY_ID).toBeUndefined();
      expect(env.AWS_SECRET_ACCESS_KEY).toBeUndefined();
      expect(env.GITHUB_TOKEN).toBeUndefined();
    } finally {
      if (env.HOME && env.HOME !== process.env.HOME) {
        rmSync(env.HOME, { recursive: true, force: true });
      }
    }
  });

  it("constructs rootless podman command with --network none, --read-only, --cap-drop ALL, no-new-privileges, pids-limit, tmpfs /tmp, and isolated HOME", () => {
    const root = mkdtempSync(join(tmpdir(), "shrincs-podman-spec-"));
    try {
      const sandboxDir = join(root, "work");
      const homeDir = join(root, "eph-home");
      const cacheDir = join(root, "cache");
      const fakeHostHome = join(root, "host-home");
      mkdirSync(sandboxDir, { recursive: true });
      mkdirSync(homeDir, { recursive: true });
      mkdirSync(cacheDir, { recursive: true });
      mkdirSync(fakeHostHome, { recursive: true });

      const env = buildZeroSecretSandboxEnv({ cacheDir, homeDir });
      env.CARGO_HOME = join(fakeHostHome, ".cargo");
      env.RUSTUP_HOME = join(fakeHostHome, ".rustup");

      const spec = buildSandboxCommandSpec({
        backend: "podman",
        sandboxDir,
        homeDir,
        cacheDir,
        testCommand: "pytest -q",
        env,
        podmanImage: "ghcr.io/shrincsnet/sandbox:test",
        hostHome: fakeHostHome,
      });

      expect(spec.command).toBe("podman");
      expect(spec.args.slice(0, 14)).toEqual([
        "run",
        "--rm",
        "--network",
        "none",
        "--read-only",
        "--cap-drop",
        "ALL",
        "--security-opt",
        "no-new-privileges",
        "--pids-limit",
        "256",
        "--tmpfs",
        "/tmp:rw,nosuid,nodev",
        "-v",
      ]);
      expect(spec.args).toContain(`${resolve(sandboxDir)}:/workspace:rw`);
      expect(spec.args).toContain(`${resolve(homeDir)}:/sandbox-home:rw`);
      expect(spec.args).toContain(`${resolve(cacheDir)}:${resolve(cacheDir)}:rw`);
      expect(spec.args).toContain("HOME=/sandbox-home");
      expect(spec.args).not.toContain(`HOME=${fakeHostHome}`);
      expect(spec.args.some((a) => a.startsWith("CARGO_HOME="))).toBe(false);
      expect(spec.args.some((a) => a.startsWith("RUSTUP_HOME="))).toBe(false);
      expect(spec.args.slice(-4)).toEqual(["ghcr.io/shrincsnet/sandbox:test", "bash", "-lc", "pytest -q"]);
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  it("constructs bwrap command with --unshare-net, --unshare-pid, --die-with-parent, masked host HOME, and read-only root", () => {
    const root = mkdtempSync(join(tmpdir(), "shrincs-bwrap-spec-"));
    try {
      const sandboxDir = join(root, "work");
      const homeDir = join(root, "eph-home");
      const fakeHostHome = join(root, "host-home");
      const fakeCargoBin = join(fakeHostHome, ".cargo", "bin");
      mkdirSync(sandboxDir, { recursive: true });
      mkdirSync(homeDir, { recursive: true });
      mkdirSync(fakeCargoBin, { recursive: true });
      writeFileSync(join(fakeHostHome, ".cargo", "credentials.toml"), "secret-token", "utf8");

      const env = buildZeroSecretSandboxEnv({ homeDir });
      env.CARGO_HOME = join(fakeHostHome, ".cargo");

      const spec = buildSandboxCommandSpec({
        backend: "bwrap",
        sandboxDir,
        homeDir,
        testCommand: "cargo test --offline",
        env,
        hostHome: fakeHostHome,
      });

      expect(spec.command).toBe("bwrap");
      expect(spec.args).toContain("--ro-bind");
      expect(spec.args).toContain("--unshare-net");
      expect(spec.args).toContain("--unshare-pid");
      expect(spec.args).toContain("--die-with-parent");
      expect(spec.args).toContain("--clearenv");
      // Host HOME is masked with an empty tmpfs; cargo/bin is ro-bound without exposing credentials.toml.
      const tmpfsHostIdx = spec.args.findIndex((a, i) => a === "--tmpfs" && spec.args[i + 1] === resolve(fakeHostHome));
      expect(tmpfsHostIdx).toBeGreaterThan(-1);
      const boundTargets: string[] = [];
      for (let i = 0; i < spec.args.length; i++) {
        if (spec.args[i] === "--bind" || spec.args[i] === "--ro-bind") {
          boundTargets.push(spec.args[i + 1]!);
        }
      }
      expect(boundTargets).toContain(resolve(fakeCargoBin));
      expect(boundTargets).not.toContain(resolve(join(fakeHostHome, ".cargo")));
      expect(boundTargets).not.toContain(resolve(join(fakeHostHome, ".cargo", "credentials.toml")));
      // Ephemeral HOME is passed via --setenv HOME <homeDir>.
      const setHomeIdx = spec.args.findIndex((a, i) => a === "--setenv" && spec.args[i + 1] === "HOME");
      expect(setHomeIdx).toBeGreaterThan(-1);
      expect(spec.args[setHomeIdx + 2]).toBe(resolve(homeDir));
      expect(spec.args.slice(-4)).toEqual(["--", "bash", "-lc", "cargo test --offline"]);
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  it("selects isolators in preference order and fails closed when SHRINCS_SANDBOX_STRICT=1 has no isolator", () => {
    expect(
      resolveSandboxIsolation({
        isolation: "auto",
        probeIsolator: (b) => b === "podman" || b === "bwrap",
      }),
    ).toMatchObject({ ok: true, backend: "podman" });

    expect(
      resolveSandboxIsolation({
        isolation: "auto",
        probeIsolator: (b) => b === "bwrap",
      }),
    ).toMatchObject({ ok: true, backend: "bwrap" });

    expect(
      resolveSandboxIsolation({
        isolation: "auto",
        strict: false,
        probeIsolator: () => false,
      }),
    ).toMatchObject({ ok: true, backend: "none" });

    const strictEnvFail = resolveSandboxIsolation({
      isolation: "auto",
      env: { SHRINCS_SANDBOX_STRICT: "1" },
      probeIsolator: () => false,
    });
    expect(strictEnvFail.ok).toBe(false);

    const strictNoneFail = resolveSandboxIsolation({
      isolation: "none",
      env: { SHRINCS_SANDBOX_STRICT: "1" },
    });
    expect(strictNoneFail.ok).toBe(false);

    const explicitPodmanFail = resolveSandboxIsolation({
      isolation: "podman",
      probeIsolator: () => false,
    });
    expect(explicitPodmanFail.ok).toBe(false);
  });

  it("runSandboxTestCommand fails closed in strict mode when no isolator is installed and never runs the command", () => {
    const dir = mkdtempSync(join(tmpdir(), "shrincs-strict-run-"));
    try {
      const marker = join(dir, "should-not-exist");
      const res = runSandboxTestCommand(dir, `touch ${marker}`, 10_000, undefined, {
        strict: true,
        probeIsolator: () => false,
      });
      expect(res.passed).toBe(false);
      expect(res.exitCode).toBe(126);
      expect(res.output).toMatch(/SHRINCS_SANDBOX_STRICT=1/);
      expect(existsSync(marker)).toBe(false);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("runs with an isolated ephemeral HOME that is cleaned up afterwards (and enforces network/fs isolation when bwrap is available)", () => {
    const dir = mkdtempSync(join(tmpdir(), "shrincs-ephemeral-run-"));
    try {
      const res = runSandboxTestCommand(dir, 'printf "HOME=%s" "$HOME"', 10_000, undefined, {
        isolation: "none",
        strict: false,
      });
      expect(res.passed).toBe(true);
      expect(res.isolation).toBe("none");
      const m = /^HOME=(.+)$/.exec(res.output.trim());
      expect(m).toBeTruthy();
      const usedHome = m![1]!;
      expect(usedHome).not.toBe(process.env.HOME);
      expect(existsSync(usedHome)).toBe(false);

      if (probeSandboxIsolator("bwrap")) {
        const bwrapRes = runSandboxTestCommand(
          dir,
          [
            'test "$HOME" != "' + (process.env.HOME ?? "") + '"',
            'python3 -c "import socket; s=socket.socket(); s.settimeout(1); s.connect((\'1.1.1.1\', 80))" 2>/dev/null && exit 99 || true',
            'touch /var/tmp/shrincs-ro-check 2>/dev/null && exit 98 || true',
            'echo "ISOLATED_OK"',
          ].join(" && "),
          15_000,
          undefined,
          { isolation: "bwrap", strict: true },
        );
        expect(bwrapRes.passed).toBe(true);
        expect(bwrapRes.isolation).toBe("bwrap");
        expect(bwrapRes.output).toContain("ISOLATED_OK");
      }
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
