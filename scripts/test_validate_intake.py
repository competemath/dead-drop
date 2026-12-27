from __future__ import annotations

import copy
import hashlib
import json
from pathlib import Path
import tempfile
import unittest

import validate_intake as vi
import validate_patch as vp

REPO_ROOT = Path(__file__).resolve().parents[1]

VALID_PATCH = (
    "diff --git a/Lib/Foo.lean b/Lib/Foo.lean\n"
    "--- a/Lib/Foo.lean\n"
    "+++ b/Lib/Foo.lean\n"
    "@@ -1,3 +1,3 @@\n"
    " theorem foo : 1 + 1 = 2 := by\n"
    "-  simp\n"
    "+  omega\n"
)


class TestValidateIntake(unittest.TestCase):
    def setUp(self) -> None:
        self.valid = json.loads((REPO_ROOT / "intake.json").read_text(encoding="utf-8"))

    def test_repo_default_config_is_valid_and_paused(self) -> None:
        self.assertEqual(vi.validate_repo(REPO_ROOT), [])
        self.assertTrue(self.valid["global"]["paused"])
        for entry in self.valid["sources"].values():
            self.assertFalse(entry["enabled"])
        self.assertEqual(self.valid["sources"]["tengoku-self"]["preservation_floor_bps"], 9999)

    def test_rejects_unknown_fields_and_out_of_bounds_caps(self) -> None:
        bad_extra = copy.deepcopy(self.valid)
        bad_extra["extra"] = 1
        self.assertTrue(any("unknown keys" in e for e in vi.validate_intake_obj(bad_extra)))

        bad_cap = copy.deepcopy(self.valid)
        bad_cap["global"]["max_concurrent_sources"] = 5
        bad_cap["sources"]["flt-anthropic"]["options"]["heavy_swap_gb"] = 128
        errs = vi.validate_intake_obj(bad_cap)
        self.assertTrue(any("max_concurrent_sources" in e for e in errs))
        self.assertTrue(any("heavy_swap_gb" in e for e in errs))

    def test_self_bump_validation_and_floor_override_rules(self) -> None:
        good_enabled = copy.deepcopy(self.valid)
        good_enabled["sources"]["tengoku-self"]["enabled"] = True
        self.assertEqual(good_enabled["sources"]["tengoku-self"]["evolution_branch"], "evolution")
        self.assertEqual(vi.validate_intake_obj(good_enabled), [])

        legacy_branch = copy.deepcopy(good_enabled)
        tm = legacy_branch["sources"]["tengoku-self"]["target_mathlib"]
        legacy_branch["sources"]["tengoku-self"]["evolution_branch"] = f"evolution/{tm}"
        self.assertEqual(vi.validate_intake_obj(legacy_branch), [])

        bad_branch = copy.deepcopy(self.valid)
        bad_branch["sources"]["tengoku-self"]["evolution_branch"] = "evolution/v4.36.0"
        self.assertTrue(any("evolution_branch" in e for e in vi.validate_intake_obj(bad_branch)))

        bad_branch_other = copy.deepcopy(self.valid)
        bad_branch_other["sources"]["tengoku-self"]["evolution_branch"] = "feature/evil"
        self.assertTrue(any("evolution_branch" in e for e in vi.validate_intake_obj(bad_branch_other)))

        bad_tc = copy.deepcopy(self.valid)
        bad_tc["sources"]["tengoku-self"]["target_toolchain"] = "leanprover/lean4:v4.32.0"
        self.assertTrue(any("target_toolchain" in e for e in vi.validate_intake_obj(bad_tc)))

        bad_floor_no_reason = copy.deepcopy(self.valid)
        bad_floor_no_reason["sources"]["tengoku-self"]["preservation_floor_bps"] = 9950
        self.assertTrue(any("override_reason" in e for e in vi.validate_intake_obj(bad_floor_no_reason)))

        # With a reason, schema accepts it, but PR policy strictly restricts lowering < 9999 to mikaelbashir14096545!
        waived = copy.deepcopy(bad_floor_no_reason)
        waived["sources"]["tengoku-self"]["override_reason"] = "Explicitly waiving 3 obsolete theorems after manual review."
        self.assertEqual(vi.validate_intake_obj(waived), [])
        errs_main = vi.validate_pr_policy(self.valid, waived, actor="mikael-bashir")
        self.assertTrue(any("mikaelbashir14096545" in e for e in errs_main), errs_main)
        self.assertEqual(vi.validate_pr_policy(self.valid, waived, actor="mikaelbashir14096545"), [])
        self.assertEqual(vi.validate_pr_policy(self.valid, waived, actor="mikael-bashir", approved_by={"mikaelbashir14096545"}), [])

    def test_pr_policy_blocks_non_maintainer_retry_or_unpause(self) -> None:
        head = copy.deepcopy(self.valid)
        head["global"]["paused"] = False
        head["sources"]["flt-anthropic"]["retry_nonce"] = 1
        errs_guest = vi.validate_pr_policy(self.valid, head, actor="random-user")
        self.assertEqual(len(errs_guest), 2)
        self.assertEqual(vi.validate_pr_policy(self.valid, head, actor="mikael-bashir"), [])

    def test_ledger_validation(self) -> None:
        good_ledger = {
            "source": "flt-anthropic",
            "last_commit": "a" * 40,
            "config_hash": "sha256:" + "b" * 64,
            "retry_nonce": 0,
            "status": "succeeded",
            "updated_at": "2026-12-25T00:00:00Z",
        }
        self.assertEqual(vi.validate_ledger_obj("flt-anthropic", good_ledger), [])
        bad_ledger = dict(good_ledger, status="unknown")
        self.assertTrue(vi.validate_ledger_obj("flt-anthropic", bad_ledger))

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "schema").mkdir()
            (root / "ledger").mkdir()
            (root / "schema" / "intake.schema.json").write_text("{}", encoding="utf-8")
            (root / "intake.json").write_text(json.dumps(self.valid), encoding="utf-8")
            (root / "ledger" / "flt-anthropic.json").write_text(json.dumps(good_ledger), encoding="utf-8")
            self.assertEqual(vi.validate_repo(root), [])

    def test_updates_catalog_validation(self) -> None:
        good_updates = {
            "version": 1,
            "generated_at": "2026-12-26T10:00:00+00:00",
            "updates": {
                "flt-anthropic": {
                    "key": "flt-anthropic",
                    "label": "flt-anthropic",
                    "repo": "https://github.com/anthropics/fermats-last-theorem",
                    "registered_commit": "a" * 40,
                    "latest_commit": "b" * 40,
                    "commits_ahead": 42,
                    "files_changed": 15,
                    "lean_files_changed": 12,
                    "lean_additions": 1200,
                    "lean_deletions": 140,
                    "registered_toolchain": "leanprover/lean4:v4.33.0",
                    "latest_toolchain": "leanprover/lean4:v4.34.0",
                    "toolchain_changed": True,
                    "current_theorems": 180,
                    "latest_theorems": 265,
                    "theorem_delta": 85,
                    "sorry_declarations": 1,
                    "sorry_ratio": 0.0038,
                    "lean_files": 48,
                    "licence": "Apache-2.0",
                    "roots": ["Theorems", "Definitions"],
                    "subdir": None,
                    "stars": 950,
                    "pushed_at": "2026-12-25T12:00:00Z",
                    "scan_mode": "archive",
                    "sampled_files": None,
                    "in_tengoku_main": True,
                    "meets_criteria": True,
                    "reasons": ["42 commits ahead", "+1,200 Lean lines (12 files)", "+85 proved theorems (180 → 265)"],
                    "compare_url": f"https://github.com/anthropics/fermats-last-theorem/compare/{'a' * 12}...{'b' * 12}",
                    "checked_at": "2026-12-26T10:00:00+00:00",
                }
            },
        }
        self.assertEqual(vi.validate_updates_obj(good_updates), [])

        bad_same_sha = copy.deepcopy(good_updates)
        bad_same_sha["updates"]["flt-anthropic"]["latest_commit"] = "a" * 40
        self.assertTrue(any("must differ" in e for e in vi.validate_updates_obj(bad_same_sha)))

        bad_lic = copy.deepcopy(good_updates)
        bad_lic["updates"]["flt-anthropic"]["licence"] = "GPL-3.0"
        self.assertTrue(any("licence" in e for e in vi.validate_updates_obj(bad_lic)))

        bad_url = copy.deepcopy(good_updates)
        bad_url["updates"]["flt-anthropic"]["repo"] = "https://evil.example/foo/bar"
        self.assertTrue(any("repo" in e for e in vi.validate_updates_obj(bad_url)))

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "schema").mkdir()
            (root / "schema" / "intake.schema.json").write_text("{}", encoding="utf-8")
            (root / "schema" / "updates.schema.json").write_text("{}", encoding="utf-8")
            (root / "intake.json").write_text(json.dumps(self.valid), encoding="utf-8")
            (root / "updates.json").write_text(json.dumps(good_updates), encoding="utf-8")
            self.assertEqual(vi.validate_repo(root), [])


class TestValidateColabPatches(unittest.TestCase):
    def test_valid_minimal_lean_patch_passes(self) -> None:
        touched, errs = vp.validate_patch_bytes(VALID_PATCH.encode("utf-8"))
        self.assertEqual(errs, [])
        self.assertEqual(touched, ["Lib/Foo.lean"])

    def test_rejects_non_lean_traversal_binary_and_banned_constructs(self) -> None:
        cases = [
            ("non-lean", VALID_PATCH.replace("Lib/Foo.lean", "lakefile.toml")),
            ("root lakefile.lean", VALID_PATCH.replace("Lib/Foo.lean", "lakefile.lean")),
            ("traversal", VALID_PATCH.replace("Lib/Foo.lean", "../evil.lean")),
            ("binary header", "diff --git a/Lib/A.lean b/Lib/A.lean\nGIT binary patch\n"),
            ("eval RCE", VALID_PATCH.replace("+  omega", "+  #eval IO.println 1")),
            ("IO access", VALID_PATCH.replace("+  omega", "+  let _ := IO.FS.readFile")),
            ("unsafe", VALID_PATCH.replace("+  omega", "+unsafe def pwn : Unit := ()")),
            ("sorry", VALID_PATCH.replace("+  omega", "+  sorry")),
            ("native_decide", VALID_PATCH.replace("+  omega", "+  native_decide")),
            ("axiom", VALID_PATCH.replace("+  omega", "+axiom bad : False")),
            ("disallowed set_option", VALID_PATCH.replace("+  omega", "+set_option pp.proofs true in")),
            ("elab macro", VALID_PATCH.replace("+  omega", "+elab \"pwn\" : term => pure ()")),
        ]
        for label, payload in cases:
            with self.subTest(label):
                _, errs = vp.validate_patch_bytes(payload.encode("utf-8"))
                self.assertTrue(errs, f"{label} should be rejected")

    def test_allowed_set_option_passes(self) -> None:
        ok_opt = VALID_PATCH.replace("+  omega", "+  set_option maxHeartbeats 400000 in omega")
        _, errs = vp.validate_patch_bytes(ok_opt.encode("utf-8"))
        self.assertEqual(errs, [])

    def test_patches_directory_validation_and_sha_binding(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            pdir = Path(td) / "patches" / "v4.37.1"
            pdir.mkdir(parents=True)
            patch_bytes = VALID_PATCH.encode("utf-8")
            (pdir / "demo-lib.patch").write_bytes(patch_bytes)
            meta = {
                "version": 1,
                "bump_id": "v4.37.1",
                "source": "demo-lib",
                "base_commit": "a" * 40,
                "target_toolchain": "leanprover/lean4:v4.37.1",
                "patch_sha256": hashlib.sha256(patch_bytes).hexdigest(),
                "rescued_modules": ["Lib.Foo"],
                "generator": "colab-highram-v1",
            }
            (pdir / "demo-lib.meta.json").write_text(json.dumps(meta), encoding="utf-8")
            self.assertEqual(vp.validate_patches_dir(Path(td) / "patches"), [])

            # Tamper patch -> SHA mismatch caught immediately
            (pdir / "demo-lib.patch").write_bytes(patch_bytes + b" \n")
            errs = vp.validate_patches_dir(Path(td) / "patches")
            self.assertTrue(any("patch_sha256" in e for e in errs), errs)

    def test_long_intake_library_key_69_chars_accepted(self) -> None:
        long_key = "the-iwasawa-tower-law-for-ramanujan-s-third-order-mock-theta-function"
        self.assertEqual(len(long_key), 69)
        self.assertIsNotNone(vi.KEY_RE.fullmatch(long_key))
        self.assertIsNotNone(vp.KEY_RE.fullmatch(long_key))
        doc = {
            "version": 1,
            "global": {"paused": False, "max_concurrent_sources": 1, "max_daily_dispatches": 2, "default_target": "prod"},
            "sources": {
                long_key: {
                    "kind": "library",
                    "enabled": True,
                    "target": "prod",
                    "commit": "a" * 40,
                    "retry_nonce": 0,
                    "options": {
                        "frugal_fallback": "auto",
                        "per_module_export": "on",
                        "split_check": "auto",
                        "heavy_swap_gb": 48,
                        "parts_size": 300,
                        "only_modules": [],
                    },
                }
            },
        }
        self.assertEqual(vi.validate_intake_obj(doc), [])


if __name__ == "__main__":
    unittest.main()
