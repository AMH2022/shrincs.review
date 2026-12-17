#!/usr/bin/env python3
"""Offline Lean 4 axiom & sorry audit helper for shrincs.review runner VMs.

Stdlib only (Python 3.12+). Scans Lean proof files under `proofs/lean/review/` (or specified paths) for:
  1. Static forbidden constructs outside comments: `sorry`, `admit`, `native_decide`, `ofReduceBool`,
     `trustCompiler`, `axiom` (with any modifier), `unsafe`, `partial`, `implemented_by`, `extern`.
  2. Optional dynamic module-wide environment audit via `lake env lean` (when `--run-lean` is passed
     and `lake` is available), inspecting EVERY constant declared in each target module (no truncation)
     via `env.header.moduleData` + `Lean.collectAxioms`, asserting zero custom axioms, zero unsafe
     declarations, and only Lean's three standard axioms (`propext`, `Classical.choice`, `Quot.sound`).

Outputs a structured JSON summary to stdout and exits 0 iff zero violations are found.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

STANDARD_AXIOMS = {"propext", "Classical.choice", "Quot.sound"}
FORBIDDEN_TOKEN_RE = re.compile(r"\b(sorry|admit|native_decide|ofReduceBool|trustCompiler)\b")
CUSTOM_AXIOM_RE = re.compile(r"(?<!\.)\baxiom\b(?:\s+([A-Za-z_«][A-Za-z0-9_'.»]*))?")
UNSAFE_MODIFIER_RE = re.compile(r"(?<!\.)\b(unsafe|partial)\b")
UNSAFE_ATTR_RE = re.compile(r"@\[[^\]]*\b(implemented_by|extern)\b[^\]]*\]")
VALID_MODULE_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_']*(?:\.[A-Za-z_][A-Za-z0-9_']*)*$")
VIOLATION_LINE_RE = re.compile(r"^SHRINCS_VIOLATION\s+([A-Za-z0-9_-]+)\s+(.*)$", re.MULTILINE)
AUDIT_OK_RE = re.compile(r"^SHRINCS_AUDIT_OK\s+checked=(\d+)$", re.MULTILINE)
PRINT_AXIOMS_RE = re.compile(r"depends on axioms:\s*\[([^\]]*)\]")


def _is_ident_char(ch: str) -> bool:
    return bool(ch) and (ch.isalnum() or ch in "_'")


def _match_char_literal(src: str, i: int) -> int:
    """Return index past closing quote if `src[i]` starts a Lean character literal, else 0."""
    n = len(src)
    if i >= n or src[i] != "'":
        return 0
    if i > 0 and _is_ident_char(src[i - 1]):
        return 0  # identifier prime suffix such as `f'` or `h''`
    if i + 2 >= n:
        return 0
    if src[i + 1] == "\\":
        if i + 3 < n and src[i + 2] in ("x", "X"):
            if i + 5 < n and all(c in "0123456789abcdefABCDEF" for c in src[i + 3 : i + 5]) and src[i + 5] == "'":
                return i + 6
        if i + 3 < n and src[i + 2] == "u":
            if i + 7 < n and all(c in "0123456789abcdefABCDEF" for c in src[i + 3 : i + 7]) and src[i + 7] == "'":
                return i + 8
        if i + 3 < n and src[i + 2] != "\n" and src[i + 3] == "'":
            return i + 4
        return 0
    if src[i + 1] not in ("\n", "'") and src[i + 2] == "'":
        return i + 3
    return 0


def _match_raw_string(src: str, i: int) -> int:
    """Return index past closing delimiter if `src[i]` starts a Lean raw string `r#*"..."#*`, else 0."""
    n = len(src)
    if i >= n or src[i] != "r":
        return 0
    if i > 0 and _is_ident_char(src[i - 1]):
        return 0
    j = i + 1
    while j < n and src[j] == "#":
        j += 1
    hashes = j - (i + 1)
    if j >= n or src[j] != '"':
        return 0
    end_delim = '"' + ("#" * hashes)
    end_idx = src.find(end_delim, j + 1)
    if end_idx < 0:
        return n
    return end_idx + len(end_delim)


def strip_lean_comments(src: str) -> str:
    """Remove Lean line (`-- ...`) and nested block (`/- ... -/`) comments while preserving newlines.

    Handles Lean character literals (`'"'`, `'\\''`, `'\\u0022'`), raw strings (`r#"..."#`),
    and guillemet-escaped identifiers (`«...»`) so comment/string state cannot be desynchronized.
    """
    out: list[str] = []
    i = 0
    n = len(src)
    depth = 0
    in_str = False
    while i < n:
        ch = src[i]
        nxt = src[i + 1] if i + 1 < n else ""
        if depth > 0:
            if ch == "/" and nxt == "-":
                depth += 1
                i += 2
            elif ch == "-" and nxt == "/":
                depth -= 1
                i += 2
            else:
                if ch == "\n":
                    out.append("\n")
                i += 1
            continue
        if in_str:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(src[i + 1])
                i += 2
                continue
            if ch == '"':
                in_str = False
            i += 1
            continue
        if ch == "«":
            end_ident = src.find("»", i + 1)
            if end_ident < 0:
                out.append(src[i:])
                break
            out.append(src[i : end_ident + 1])
            i = end_ident + 1
            continue
        if ch == "r":
            raw_end = _match_raw_string(src, i)
            if raw_end:
                out.append(src[i:raw_end])
                i = raw_end
                continue
        if ch == "'":
            char_end = _match_char_literal(src, i)
            if char_end:
                out.append(src[i:char_end])
                i = char_end
                continue
        if ch == '"':
            in_str = True
            out.append(ch)
            i += 1
        elif ch == "/" and nxt == "-":
            depth = 1
            i += 2
        elif ch == "-" and nxt == "-":
            while i < n and src[i] != "\n":
                i += 1
        else:
            out.append(ch)
            i += 1
    return "".join(out)


def scan_file(path: Path) -> list[dict]:
    text = path.read_text(encoding="utf-8", errors="replace")
    cleaned = strip_lean_comments(text)
    violations: list[dict] = []
    for m in FORBIDDEN_TOKEN_RE.finditer(cleaned):
        line = cleaned.count("\n", 0, m.start()) + 1
        violations.append({"file": str(path), "line": line, "kind": m.group(1), "detail": f"forbidden `{m.group(1)}`"})
    for m in CUSTOM_AXIOM_RE.finditer(cleaned):
        line = cleaned.count("\n", 0, m.start()) + 1
        name = m.group(1) or "<unnamed>"
        violations.append({"file": str(path), "line": line, "kind": "custom-axiom", "detail": f"custom axiom `{name}`"})
    for m in UNSAFE_MODIFIER_RE.finditer(cleaned):
        line = cleaned.count("\n", 0, m.start()) + 1
        violations.append({"file": str(path), "line": line, "kind": m.group(1), "detail": f"forbidden `{m.group(1)}` declaration"})
    for m in UNSAFE_ATTR_RE.finditer(cleaned):
        line = cleaned.count("\n", 0, m.start()) + 1
        violations.append({"file": str(path), "line": line, "kind": m.group(1), "detail": f"unsafe attribute `{m.group(1)}`"})
    return violations


def collect_lean_files(targets: list[str]) -> list[Path]:
    files: list[Path] = []
    for t in targets:
        p = Path(t)
        if p.is_file() and p.suffix == ".lean":
            files.append(p)
        elif p.is_dir():
            files.extend(sorted(p.rglob("*.lean")))
    return sorted(set(files))


def build_lean_audit_snippet(mod: str) -> str:
    """Build a Lean 4 metaprogram inspecting EVERY constant declared in `mod` (no 100-cap)."""
    return "\n".join([
        "import Lean",
        f"import {mod}",
        "",
        "open Lean in",
        "#eval show CoreM Unit from do",
        "  let env ← getEnv",
        f"  let some modIdx := env.getModuleIdx? `{mod}",
        f"    | throwError \"SHRINCS_AUDIT_ERROR: module not found: {mod}\"",
        "  let modData := env.header.moduleData[modIdx.toNat]!",
        "  let allowed : Array Name := #[`propext, `Classical.choice, `Quot.sound]",
        "  let mut checked : Nat := 0",
        "  let mut failed : Bool := false",
        "  for info in modData.constants do",
        "    let name := info.name",
        "    checked := checked + 1",
        "    match info with",
        "    | .axiomInfo _ =>",
        "      if !allowed.contains name then",
        "        IO.println s!\"SHRINCS_VIOLATION custom-axiom {name}\"",
        "        failed := true",
        "    | _ => pure ()",
        "    if info.isUnsafe then",
        "      IO.println s!\"SHRINCS_VIOLATION unsafe-decl {name}\"",
        "      failed := true",
        "    let axioms ← Lean.collectAxioms name",
        "    let bad := axioms.filter fun a => !allowed.contains a",
        "    if !bad.isEmpty then",
        "      let badList := \", \".intercalate (bad.toList.map toString)",
        "      IO.println s!\"SHRINCS_VIOLATION non-standard-axiom {name}: [{badList}]\"",
        "      failed := true",
        "  IO.println s!\"SHRINCS_AUDIT_OK checked={checked}\"",
        "  if failed then",
        "    throwError \"SHRINCS_AUDIT_FAILED\"",
    ])


def run_lean_axiom_print(lean_dir: Path, files: list[Path]) -> list[dict]:
    """Dynamic module-wide axiom and safety audit using `lake env lean` (offline, no truncation)."""
    if not shutil.which("lake"):
        return [{"file": str(lean_dir), "line": 0, "kind": "toolchain-missing", "detail": "`lake` not found on PATH"}]
    violations: list[dict] = []
    review_dir = lean_dir / "review"
    for f in files:
        try:
            rel = f.resolve().relative_to(review_dir.resolve())
        except ValueError:
            violations.append({
                "file": str(f),
                "line": 0,
                "kind": "outside-review-dir",
                "detail": f"file is outside {review_dir}",
            })
            continue
        mod = ".".join(rel.with_suffix("").parts)
        if not VALID_MODULE_RE.fullmatch(mod):
            violations.append({
                "file": str(f),
                "line": 0,
                "kind": "invalid-module-name",
                "detail": f"unsafe Lean module name `{mod}`",
            })
            continue
        snippet = build_lean_audit_snippet(mod)
        proc = subprocess.run(
            ["lake", "env", "lean", "--stdin"],
            cwd=str(lean_dir),
            input=snippet.encode("utf-8"),
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            timeout=180,
            env={**os.environ, "LAKE_NO_FETCH": "1"},
        )
        output = proc.stdout.decode("utf-8", errors="replace")
        file_violations: list[dict] = []
        for m in VIOLATION_LINE_RE.finditer(output):
            file_violations.append({"file": str(f), "line": 0, "kind": m.group(1), "detail": m.group(2).strip()})
        for m in PRINT_AXIOMS_RE.finditer(output):
            axioms = [a.strip() for a in m.group(1).split(",") if a.strip()]
            bad = [a for a in axioms if a not in STANDARD_AXIOMS]
            if bad:
                file_violations.append({
                    "file": str(f),
                    "line": 0,
                    "kind": "non-standard-axiom",
                    "detail": f"non-standard axioms: {', '.join(bad)}",
                })
        if file_violations:
            violations.extend(file_violations)
            continue
        if proc.returncode != 0:
            violations.append({
                "file": str(f),
                "line": 0,
                "kind": "lean-check-failed",
                "detail": f"lake env lean exited {proc.returncode}: {output.strip()[:200]}",
            })
            continue
        if not AUDIT_OK_RE.search(output):
            violations.append({
                "file": str(f),
                "line": 0,
                "kind": "lean-check-failed",
                "detail": f"lake env lean did not emit SHRINCS_AUDIT_OK sentinel: {output.strip()[:200]}",
            })
    return violations


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Check Lean 4 files for sorry/admit/custom axioms.")
    ap.add_argument("targets", nargs="*", default=["proofs/lean/review"], help="Lean files or directories to audit")
    ap.add_argument("--lean-dir", default="proofs/lean", help="Lake project root directory")
    ap.add_argument("--run-lean", action="store_true", help="Also run offline `lake env lean` full module axiom audit")
    args = ap.parse_args(argv)

    files = collect_lean_files(args.targets)
    violations: list[dict] = []
    for f in files:
        violations.extend(scan_file(f))
    if args.run_lean and files:
        violations.extend(run_lean_axiom_print(Path(args.lean_dir), files))

    summary = {
        "schema": "shrincs-lean-axioms/1",
        "files_checked": len(files),
        "passed": len(files) if not violations else max(0, len(files) - len({v["file"] for v in violations})),
        "failed": len({v["file"] for v in violations}),
        "skipped": 0,
        "total": len(files),
        "violations": violations,
    }
    print(json.dumps(summary, sort_keys=True))
    return 0 if not violations else 1


if __name__ == "__main__":
    sys.exit(main())
