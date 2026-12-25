#!/usr/bin/env python3
"""Pure-stdlib schema, hard-cap, ledger, and PR maintainer-policy validator for `competemath/dead-drop`."""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
from pathlib import Path
from typing import Any

KEY_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,63}$")
SHA_RE = re.compile(r"^[0-9a-f]{40}$")
MOD_RE = re.compile(r"^[^\x00-\x1f/\\]{1,200}$")
MAINTAINERS = frozenset({"mikael-bashir", "mikaelbashir14096545"})

LEDGER_STATUSES = frozenset({"running", "succeeded", "failed", "skipped"})


def _expect_exact_keys(obj: dict[str, Any], required: set[str], optional: set[str], ctx: str) -> list[str]:
    errs: list[str] = []
    keys = set(obj.keys())
    missing = sorted(required - keys)
    extra = sorted(keys - (required | optional))
    if missing:
        errs.append(f"{ctx}: missing required keys {missing}")
    if extra:
        errs.append(f"{ctx}: unknown keys {extra}")
    return errs


def _is_int(v: Any) -> bool:
    return isinstance(v, int) and not isinstance(v, bool)


def validate_intake_obj(data: Any) -> list[str]:
    if not isinstance(data, dict):
        return ["root: must be a JSON object"]
    errs = _expect_exact_keys(data, {"version", "global", "sources"}, set(), "root")
    if errs:
        return errs

    if not _is_int(data["version"]) or data["version"] != 1:
        errs.append("version: must be integer 1")

    g = data["global"]
    if not isinstance(g, dict):
        errs.append("global: must be an object")
    else:
        errs.extend(
            _expect_exact_keys(
                g,
                {"paused", "max_concurrent_sources", "max_daily_dispatches", "default_target"},
                set(),
                "global",
            )
        )
        if not isinstance(g.get("paused"), bool):
            errs.append("global.paused: must be boolean")
        mcs = g.get("max_concurrent_sources")
        if not _is_int(mcs) or not (1 <= mcs <= 2):
            errs.append("global.max_concurrent_sources: must be integer in 1..2")
        mdd = g.get("max_daily_dispatches")
        if not _is_int(mdd) or not (0 <= mdd <= 4):
            errs.append("global.max_daily_dispatches: must be integer in 0..4")
        if g.get("default_target") not in ("sandbox", "prod"):
            errs.append("global.default_target: must be 'sandbox' or 'prod'")

    sources = data["sources"]
    if not isinstance(sources, dict):
        errs.append("sources: must be an object")
        return errs

    for key, entry in sources.items():
        ctx = f"sources.{key}"
        if not KEY_RE.match(key):
            errs.append(f"{ctx}: invalid source key format")
        if not isinstance(entry, dict):
            errs.append(f"{ctx}: must be an object")
            continue
        kind = entry.get("kind")
        if kind == "self-bump":
            errs.extend(_expect_exact_keys(entry, {"kind", "enabled"}, {"_comment"}, ctx))
            if entry.get("enabled") is not False:
                errs.append(f"{ctx}.enabled: self-bump is reserved and must remain false")
            if "_comment" in entry and (not isinstance(entry["_comment"], str) or len(entry["_comment"]) > 500):
                errs.append(f"{ctx}._comment: must be string <= 500 chars")
        elif kind == "library":
            errs.extend(
                _expect_exact_keys(
                    entry,
                    {"kind", "enabled", "target", "commit", "retry_nonce", "options"},
                    {"_comment"},
                    ctx,
                )
            )
            if not isinstance(entry.get("enabled"), bool):
                errs.append(f"{ctx}.enabled: must be boolean")
            if entry.get("target") not in ("sandbox", "prod"):
                errs.append(f"{ctx}.target: must be 'sandbox' or 'prod'")
            commit = entry.get("commit")
            if not isinstance(commit, str) or not SHA_RE.match(commit):
                errs.append(f"{ctx}.commit: must be 40-char lowercase hex SHA")
            rn = entry.get("retry_nonce")
            if not _is_int(rn) or not (0 <= rn <= 20):
                errs.append(f"{ctx}.retry_nonce: must be integer in 0..20")
            if "_comment" in entry and (not isinstance(entry["_comment"], str) or len(entry["_comment"]) > 500):
                errs.append(f"{ctx}._comment: must be string <= 500 chars")

            opts = entry.get("options")
            if not isinstance(opts, dict):
                errs.append(f"{ctx}.options: must be an object")
                continue
            errs.extend(
                _expect_exact_keys(
                    opts,
                    {
                        "frugal_fallback",
                        "per_module_export",
                        "split_check",
                        "heavy_swap_gb",
                        "parts_size",
                        "only_modules",
                    },
                    set(),
                    f"{ctx}.options",
                )
            )
            if opts.get("frugal_fallback") not in ("off", "auto", "on"):
                errs.append(f"{ctx}.options.frugal_fallback: must be off, auto, or on")
            if opts.get("per_module_export") not in ("off", "fallback", "on", "shadow"):
                errs.append(f"{ctx}.options.per_module_export: must be off, fallback, on, or shadow")
            if opts.get("split_check") not in ("off", "auto", "on"):
                errs.append(f"{ctx}.options.split_check: must be off, auto, or on")
            swap = opts.get("heavy_swap_gb")
            if not _is_int(swap) or not (0 <= swap <= 64):
                errs.append(f"{ctx}.options.heavy_swap_gb: must be integer in 0..64")
            ps = opts.get("parts_size")
            if not _is_int(ps) or not (50 <= ps <= 1000):
                errs.append(f"{ctx}.options.parts_size: must be integer in 50..1000")
            om = opts.get("only_modules")
            if not isinstance(om, list) or len(om) > 200 or any(not isinstance(m, str) or not MOD_RE.match(m) for m in om):
                errs.append(f"{ctx}.options.only_modules: must be array of <= 200 valid module strings")
        else:
            errs.append(f"{ctx}.kind: must be 'library' or 'self-bump'")
    return errs


def validate_ledger_obj(key: str, data: Any) -> list[str]:
    ctx = f"ledger/{key}.json"
    if not KEY_RE.match(key):
        return [f"{ctx}: invalid key filename"]
    if not isinstance(data, dict):
        return [f"{ctx}: must be a JSON object"]
    errs = _expect_exact_keys(
        data,
        {"source", "last_commit", "config_hash", "retry_nonce", "status", "updated_at"},
        {"run_url", "pr_urls", "failure_reason", "target"},
        ctx,
    )
    if data.get("source") != key:
        errs.append(f"{ctx}: source field {data.get('source')!r} must match filename key {key!r}")
    lc = data.get("last_commit")
    if not isinstance(lc, str) or not SHA_RE.match(lc):
        errs.append(f"{ctx}.last_commit: must be 40-char hex SHA")
    ch = data.get("config_hash")
    if not isinstance(ch, str) or not re.match(r"^sha256:[0-9a-f]{64}$", ch):
        errs.append(f"{ctx}.config_hash: must be sha256:<64-hex>")
    rn = data.get("retry_nonce")
    if not _is_int(rn) or not (0 <= rn <= 20):
        errs.append(f"{ctx}.retry_nonce: must be integer in 0..20")
    if data.get("status") not in LEDGER_STATUSES:
        errs.append(f"{ctx}.status: must be one of {sorted(LEDGER_STATUSES)}")
    return errs


def validate_pr_policy(base_obj: dict[str, Any], head_obj: dict[str, Any], actor: str | None, approved_by: set[str] | None = None) -> list[str]:
    """Reject privileged mutations (`retry_nonce` changes or `self-bump` edits) unless authored or approved by a maintainer."""
    approvers = set(approved_by or set())
    if actor:
        approvers.add(actor)
    is_maintainer = bool(approvers & MAINTAINERS)
    if is_maintainer:
        return []

    errs: list[str] = []
    base_sources = base_obj.get("sources", {})
    head_sources = head_obj.get("sources", {})
    if base_obj.get("global", {}).get("paused") is True and head_obj.get("global", {}).get("paused") is False:
        errs.append("policy: unpausing global.paused requires maintainer authorship or approval")

    for key, h_entry in head_sources.items():
        b_entry = base_sources.get(key)
        if h_entry.get("kind") == "self-bump" and h_entry != b_entry:
            errs.append(f"policy: editing self-bump entry '{key}' requires maintainer authorship or approval")
        if b_entry and h_entry.get("retry_nonce") != b_entry.get("retry_nonce"):
            errs.append(f"policy: modifying retry_nonce on '{key}' requires maintainer authorship or approval")
    return errs


def validate_repo(root: Path, base_intake_path: Path | None = None, actor: str | None = None) -> list[str]:
    errs: list[str] = []
    schema_p = root / "schema" / "intake.schema.json"
    intake_p = root / "intake.json"
    if not schema_p.is_file():
        return [f"missing schema file: {schema_p}"]
    if not intake_p.is_file():
        return [f"missing intake file: {intake_p}"]

    try:
        json.loads(schema_p.read_text(encoding="utf-8"))
    except ValueError as exc:
        errs.append(f"schema/intake.schema.json: invalid JSON: {exc}")

    try:
        intake_obj = json.loads(intake_p.read_text(encoding="utf-8"))
    except ValueError as exc:
        return [f"intake.json: invalid JSON: {exc}"]

    errs.extend(validate_intake_obj(intake_obj))

    if base_intake_path and base_intake_path.is_file() and not errs:
        base_obj = json.loads(base_intake_path.read_text(encoding="utf-8"))
        errs.extend(validate_pr_policy(base_obj, intake_obj, actor=actor))

    ledger_dir = root / "ledger"
    if ledger_dir.is_dir():
        for p in sorted(ledger_dir.glob("*.json")):
            try:
                l_obj = json.loads(p.read_text(encoding="utf-8"))
            except ValueError as exc:
                errs.append(f"ledger/{p.name}: invalid JSON: {exc}")
                continue
            errs.extend(validate_ledger_obj(p.stem, l_obj))
    return errs


def main(argv: list[str] | None = None) -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--root", default=".", help="repository root directory")
    ap.add_argument("--base-intake", help="optional base branch intake.json for PR policy check")
    ap.add_argument("--actor", default=os.environ.get("PR_AUTHOR"), help="PR author login")
    args = ap.parse_args(argv)

    root = Path(os.path.realpath(args.root))
    base_p = Path(os.path.realpath(args.base_intake)) if args.base_intake else None
    errs = validate_repo(root, base_intake_path=base_p, actor=args.actor)
    if errs:
        for e in errs:
            print(f"ERROR: {e}", file=sys.stderr)
        sys.exit(1)
    print("dead-drop validation passed: intake.json, schema, and ledger entries are valid.")


if __name__ == "__main__":
    main()
