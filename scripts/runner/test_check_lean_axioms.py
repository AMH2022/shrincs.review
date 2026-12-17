#!/usr/bin/env python3
"""Unit tests for scripts/runner/check-lean-axioms.py (SEC-38)."""

from __future__ import annotations

import importlib.util
import json
import os
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

SCRIPT_PATH = Path(__file__).resolve().parent / "check-lean-axioms.py"
SPEC = importlib.util.spec_from_file_location("check_lean_axioms", SCRIPT_PATH)
assert SPEC and SPEC.loader
MOD = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MOD)


class CheckLeanAxiomsTests(unittest.TestCase):
    def _scan_text(self, text: str) -> list[dict]:
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "Sample.lean"
            p.write_text(text, encoding="utf-8")
            return MOD.scan_file(p)

    def test_clean_lean_with_comments_primes_and_char_literals(self) -> None:
        src = """
        -- Comments mentioning sorry, admit, native_decide, axiom, unsafe, partial are ignored.
        /- Nested /- sorry axiom unsafe partial native_decide -/ comment -/
        /-- Doc comment discussing partial_sum and sorry. -/
        def quoteChar : Char := '"'
        def escapedQuote : Char := '\\''
        def unicodeQuote : Char := '\\u0022'
        def hexQuote : Char := '\\x22'
        def rawStr : String := r#"not a comment /- still string"#
        def partial_sum (n : Nat) : Nat := n
        theorem f' (h' : True) : True := h'
        """
        self.assertEqual(self._scan_text(src), [])

    def test_char_literal_double_quote_cannot_desync_comment_stripper(self) -> None:
        src = """
        def q : Char := '"'
        def s : String := "/- "
        axiom hidden_evil : False
        def t : String := " -/"
        """
        violations = self._scan_text(src)
        self.assertEqual([v["kind"] for v in violations], ["custom-axiom"])
        self.assertIn("hidden_evil", violations[0]["detail"])

    def test_static_regexes_catch_all_sec38_constructs(self) -> None:
        cases = [
            ("theorem t : False := sorry", "sorry"),
            ("theorem t : False := by admit", "admit"),
            ("theorem t : true = true := by native_decide", "native_decide"),
            ("def b := Lean.ofReduceBool true", "ofReduceBool"),
            ("noncomputable axiom bad1 : False", "custom-axiom"),
            ("local axiom bad2 : False", "custom-axiom"),
            ("private noncomputable axiom bad3 : False", "custom-axiom"),
            ("unsafe def loop : Nat := 0", "unsafe"),
            ("partial def diverge (n : Nat) : Nat := diverge (n + 1)", "partial"),
            ("@[implemented_by fakeImpl] def f : Nat := 0", "implemented_by"),
            ('@[extern "c_bad"] opaque g : Nat', "extern"),
        ]
        for snippet, expected_kind in cases:
            with self.subTest(snippet=snippet):
                kinds = [v["kind"] for v in self._scan_text(snippet)]
                self.assertIn(expected_kind, kinds)

        # unsafe axiom triggers both custom-axiom and unsafe
        ua_kinds = {v["kind"] for v in self._scan_text("unsafe axiom bad4 : False")}
        self.assertEqual(ua_kinds, {"custom-axiom", "unsafe"})

    def test_run_lean_inspects_all_constants_without_100_cap_and_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            review = root / "review"
            review.mkdir()
            lean_file = review / "ManyDecls.lean"
            # Generate 150 theorems + 1 def to verify there is no [:100] truncation
            decls = [f"theorem t_{i} : True := trivial" for i in range(150)]
            decls.append("def d_proof : True := trivial")
            lean_file.write_text("\n".join(decls) + "\n", encoding="utf-8")

            bin_dir = root / "bin"
            bin_dir.mkdir()
            captured = root / "captured.lean"
            fake_lake = bin_dir / "lake"
            fake_lake.write_text(
                f"""#!/usr/bin/env python3
import os, sys
stdin_text = sys.stdin.read()
with open({str(captured)!r}, "w", encoding="utf-8") as fh:
    fh.write(stdin_text)
mode = os.environ.get("FAKE_LAKE_MODE", "ok")
if mode == "ok":
    print("SHRINCS_AUDIT_OK checked=151")
    sys.exit(0)
elif mode == "violation":
    print("SHRINCS_VIOLATION non-standard-axiom t_149: [sorryAx]")
    print("SHRINCS_VIOLATION unsafe-decl d_proof")
    print("SHRINCS_AUDIT_OK checked=151")
    sys.exit(1)
elif mode == "missing_sentinel":
    print("silent output without sentinel")
    sys.exit(0)
else:
    print("build error")
    sys.exit(1)
""",
                encoding="utf-8",
            )
            fake_lake.chmod(fake_lake.stat().st_mode | stat.S_IXUSR)

            base_env = {**os.environ, "PATH": f"{bin_dir}:{os.environ.get('PATH', '')}"}

            # 1. Clean run passes and emits full module-wide Lean metaprogram (no [:100] cap)
            r_ok = subprocess.run(
                [sys.executable, str(SCRIPT_PATH), "--lean-dir", str(root), "--run-lean", str(lean_file)],
                env={**base_env, "FAKE_LAKE_MODE": "ok"},
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(r_ok.returncode, 0, r_ok.stdout + r_ok.stderr)
            payload = json.loads(r_ok.stdout)
            self.assertEqual(payload["violations"], [])
            sent = captured.read_text(encoding="utf-8")
            self.assertIn("import ManyDecls", sent)
            self.assertIn("modData.constants", sent)
            self.assertIn("Lean.collectAxioms", sent)
            self.assertIn("info.isUnsafe", sent)
            self.assertNotIn("[:100]", sent)

            # 2. Violations from Lean metaprogram are parsed and fail exit code
            r_viol = subprocess.run(
                [sys.executable, str(SCRIPT_PATH), "--lean-dir", str(root), "--run-lean", str(lean_file)],
                env={**base_env, "FAKE_LAKE_MODE": "violation"},
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(r_viol.returncode, 1)
            v_payload = json.loads(r_viol.stdout)
            self.assertEqual(
                [(v["kind"], v["detail"]) for v in v_payload["violations"]],
                [("non-standard-axiom", "t_149: [sorryAx]"), ("unsafe-decl", "d_proof")],
            )

            # 3. Missing SHRINCS_AUDIT_OK sentinel fails closed even with exit 0 from lake
            r_nosent = subprocess.run(
                [sys.executable, str(SCRIPT_PATH), "--lean-dir", str(root), "--run-lean", str(lean_file)],
                env={**base_env, "FAKE_LAKE_MODE": "missing_sentinel"},
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(r_nosent.returncode, 1)
            self.assertEqual(json.loads(r_nosent.stdout)["violations"][0]["kind"], "lean-check-failed")

            # 4. File outside review/ fails closed in --run-lean mode
            outside = root / "Outside.lean"
            outside.write_text("theorem ok : True := trivial\n", encoding="utf-8")
            r_out = subprocess.run(
                [sys.executable, str(SCRIPT_PATH), "--lean-dir", str(root), "--run-lean", str(outside)],
                env={**base_env, "FAKE_LAKE_MODE": "ok"},
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(r_out.returncode, 1)
            self.assertEqual(json.loads(r_out.stdout)["violations"][0]["kind"], "outside-review-dir")


if __name__ == "__main__":
    unittest.main()
