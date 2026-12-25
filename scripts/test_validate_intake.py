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


if __name__ == "__main__":
    unittest.main()
