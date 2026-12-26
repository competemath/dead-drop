from __future__ import annotations

import copy
import json
from pathlib import Path
import tempfile
import unittest

import validate_intake as vi

REPO_ROOT = Path(__file__).resolve().parents[1]


class TestValidateIntake(unittest.TestCase):
    def setUp(self) -> None:
        self.valid = json.loads((REPO_ROOT / "intake.json").read_text(encoding="utf-8"))

    def test_repo_default_config_is_valid_and_paused(self) -> None:
        self.assertEqual(vi.validate_repo(REPO_ROOT), [])
        self.assertTrue(self.valid["global"]["paused"])
        for entry in self.valid["sources"].values():
            self.assertFalse(entry["enabled"])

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

        bad_self = copy.deepcopy(self.valid)
        bad_self["sources"]["tengoku-self"]["enabled"] = True
        self.assertTrue(any("self-bump is reserved" in e for e in vi.validate_intake_obj(bad_self)))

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


if __name__ == "__main__":
    unittest.main()
