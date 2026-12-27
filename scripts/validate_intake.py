#!/usr/bin/env python3
"""Pure-stdlib schema, hard-cap, ledger, patch-drop, and PR maintainer-policy validator for `competemath/dead-drop`."""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
from pathlib import Path
from typing import Any

try:
    from . import validate_patch as _vp
except ImportError:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    import validate_patch as _vp  # type: ignore[no-redef]

KEY_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,127}$")
SHA_RE = re.compile(r"^[0-9a-f]{40}$")
MOD_RE = re.compile(r"^[^\x00-\x1f/\\]{1,200}$")
TOOLCHAIN_RE = re.compile(r"^leanprover/lean4:v4\.(?:3[3-9]|[4-9][0-9])\.[0-9]+(?:-rc[0-9]+)?$")
MATHLIB_RE = re.compile(r"^v4\.(?:3[3-9]|[4-9][0-9])\.[0-9]+(?:-rc[0-9]+)?$")
EVO_BRANCH_RE = re.compile(r"^(?:evolution|evolution/v4\.(?:3[3-9]|[4-9][0-9])\.[0-9]+(?:-rc[0-9]+)?)$")

MAINTAINERS = frozenset({"mikael-bashir", "mikaelbashir14096545"})
OVERRIDE_APPROVER = "mikaelbashir14096545"
MIN_PRESERVATION_FLOOR_BPS = 9999  # 99.99% exact basis points

LEDGER_STATUSES = frozenset({"running", "succeeded", "failed", "skipped"})
APPROVED_LICENCES = frozenset(
    {
        "Apache-2.0",
        "MIT",
        "BSD-2-Clause",
        "BSD-3-Clause",
        "CC0-1.0",
        "ISC",
        "Unlicense",
        "MPL-2.0",
    }
)
GH_REPO_URL_RE = re.compile(r"^https://github\.com/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
GH_COMPARE_URL_RE = re.compile(
    r"^https://github\.com/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+/compare/[0-9a-f]{7,40}\.{2,3}[0-9a-f]{7,40}$"
)
UPDATE_REQUIRED_KEYS = {
    "key",
    "label",
    "repo",
    "registered_commit",
    "latest_commit",
    "commits_ahead",
    "files_changed",
    "lean_files_changed",
    "lean_additions",
    "lean_deletions",
    "latest_theorems",
    "sorry_declarations",
    "sorry_ratio",
    "lean_files",
    "meets_criteria",
    "reasons",
}
UPDATE_OPTIONAL_KEYS = {
    "registered_toolchain",
    "latest_toolchain",
    "toolchain_changed",
    "current_theorems",
    "theorem_delta",
    "licence",
    "roots",
    "subdir",
    "stars",
    "pushed_at",
    "scan_mode",
    "sampled_files",
    "in_tengoku_main",
    "compare_url",
    "checked_at",
}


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


def _validate_options(opts: Any, ctx: str) -> list[str]:
    if not isinstance(opts, dict):
        return [f"{ctx}.options: must be an object"]
    errs = _expect_exact_keys(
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
    return errs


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
            errs.extend(
                _expect_exact_keys(
                    entry,
                    {
                        "kind",
                        "enabled",
                        "target",
                        "target_toolchain",
                        "target_mathlib",
                        "evolution_branch",
                        "preservation_floor_bps",
                        "step_minors",
                        "allow_colab_patches",
                        "upstream_updated_libs",
                        "retry_nonce",
                        "options",
                    },
                    {"override_reason", "_comment"},
                    ctx,
                )
            )
            if not isinstance(entry.get("enabled"), bool):
                errs.append(f"{ctx}.enabled: must be boolean")
            if entry.get("target") not in ("sandbox", "prod"):
                errs.append(f"{ctx}.target: must be 'sandbox' or 'prod'")
            tc = entry.get("target_toolchain")
            if not isinstance(tc, str) or not TOOLCHAIN_RE.fullmatch(tc):
                errs.append(f"{ctx}.target_toolchain: must be a supported Lean v4.33+ release or RC")
            tm = entry.get("target_mathlib")
            if not isinstance(tm, str) or not MATHLIB_RE.fullmatch(tm):
                errs.append(f"{ctx}.target_mathlib: must be a valid Mathlib tag (v4.33+)")
            eb = entry.get("evolution_branch")
            if not isinstance(eb, str) or not EVO_BRANCH_RE.fullmatch(eb):
                errs.append(f"{ctx}.evolution_branch: must be 'evolution' or match evolution/v4.XX.Y(-rcN)?")
            elif isinstance(tm, str) and eb not in ("evolution", f"evolution/{tm}"):
                errs.append(f"{ctx}.evolution_branch: must be 'evolution' or match evolution/{tm}")
            floor = entry.get("preservation_floor_bps")
            if not _is_int(floor) or not (0 <= floor <= 10000):
                errs.append(f"{ctx}.preservation_floor_bps: must be integer in 0..10000")
            elif floor < MIN_PRESERVATION_FLOOR_BPS:
                reason = entry.get("override_reason")
                if not isinstance(reason, str) or len(reason.strip()) < 20 or len(reason) > 500:
                    errs.append(
                        f"{ctx}.override_reason: lowering preservation_floor_bps below {MIN_PRESERVATION_FLOOR_BPS} (99.99%) requires an override_reason (20..500 chars)"
                    )
            if "override_reason" in entry and (
                not isinstance(entry["override_reason"], str)
                or len(entry["override_reason"].strip()) < 20
                or len(entry["override_reason"]) > 500
            ):
                errs.append(f"{ctx}.override_reason: must be string (20..500 chars)")
            sm = entry.get("step_minors")
            if not _is_int(sm) or not (1 <= sm <= 3):
                errs.append(f"{ctx}.step_minors: must be integer in 1..3")
            if not isinstance(entry.get("allow_colab_patches"), bool):
                errs.append(f"{ctx}.allow_colab_patches: must be boolean")
            uul = entry.get("upstream_updated_libs")
            if (
                not isinstance(uul, list)
                or len(uul) > 200
                or len(set(uul)) != len(uul)
                or any(not isinstance(u, str) or not KEY_RE.fullmatch(u) for u in uul)
            ):
                errs.append(f"{ctx}.upstream_updated_libs: must be array of <= 200 unique valid library keys")
            rn = entry.get("retry_nonce")
            if not _is_int(rn) or not (0 <= rn <= 20):
                errs.append(f"{ctx}.retry_nonce: must be integer in 0..20")
            if "_comment" in entry and (not isinstance(entry["_comment"], str) or len(entry["_comment"]) > 500):
                errs.append(f"{ctx}._comment: must be string <= 500 chars")
            errs.extend(_validate_options(entry.get("options"), ctx))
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
            errs.extend(_validate_options(entry.get("options"), ctx))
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
        {"run_url", "pr_urls", "failure_reason", "target", "action", "evolution_branch", "target_toolchain"},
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


def validate_updates_obj(data: Any) -> list[str]:
    """Validate optional `updates.json` OSINT catalog of significant upstream upgrades."""
    if not isinstance(data, dict):
        return ["updates.json: root must be a JSON object"]
    errs = _expect_exact_keys(data, {"version", "generated_at", "updates"}, set(), "updates.json")
    if errs:
        return errs
    if not _is_int(data["version"]) or data["version"] != 1:
        errs.append("updates.json.version: must be integer 1")
    gen = data.get("generated_at")
    if not isinstance(gen, str) or not (1 <= len(gen) <= 64):
        errs.append("updates.json.generated_at: must be non-empty string <= 64 chars")
    updates = data.get("updates")
    if not isinstance(updates, dict):
        errs.append("updates.json.updates: must be an object")
        return errs

    for key, entry in updates.items():
        ctx = f"updates.json.updates.{key}"
        if not KEY_RE.match(key):
            errs.append(f"{ctx}: invalid source key format")
        if not isinstance(entry, dict):
            errs.append(f"{ctx}: must be an object")
            continue
        errs.extend(_expect_exact_keys(entry, UPDATE_REQUIRED_KEYS, UPDATE_OPTIONAL_KEYS, ctx))
        if entry.get("key") != key:
            errs.append(f"{ctx}.key: must match object key {key!r}")
        label = entry.get("label")
        if not isinstance(label, str) or not (1 <= len(label) <= 160):
            errs.append(f"{ctx}.label: must be non-empty string <= 160 chars")
        repo = entry.get("repo")
        if not isinstance(repo, str) or not GH_REPO_URL_RE.match(repo):
            errs.append(f"{ctx}.repo: must be https://github.com/<owner>/<repo>")
        reg_sha = entry.get("registered_commit")
        lat_sha = entry.get("latest_commit")
        if not isinstance(reg_sha, str) or not SHA_RE.match(reg_sha):
            errs.append(f"{ctx}.registered_commit: must be 40-char lowercase hex SHA")
        if not isinstance(lat_sha, str) or not SHA_RE.match(lat_sha):
            errs.append(f"{ctx}.latest_commit: must be 40-char lowercase hex SHA")
        if isinstance(reg_sha, str) and isinstance(lat_sha, str) and reg_sha == lat_sha:
            errs.append(f"{ctx}.latest_commit: must differ from registered_commit")
        if not _is_int(entry.get("commits_ahead")) or entry["commits_ahead"] < 1:
            errs.append(f"{ctx}.commits_ahead: must be integer >= 1")
        for fld in (
            "files_changed",
            "lean_files_changed",
            "lean_additions",
            "lean_deletions",
            "latest_theorems",
            "sorry_declarations",
            "lean_files",
        ):
            if not _is_int(entry.get(fld)) or entry[fld] < 0:
                errs.append(f"{ctx}.{fld}: must be integer >= 0")
        sr = entry.get("sorry_ratio")
        if isinstance(sr, bool) or not isinstance(sr, (int, float)) or not (0.0 <= float(sr) <= 1.0):
            errs.append(f"{ctx}.sorry_ratio: must be number in 0..1")
        for opt_int in ("current_theorems", "sampled_files"):
            v = entry.get(opt_int)
            if v is not None and (not _is_int(v) or v < 0):
                errs.append(f"{ctx}.{opt_int}: must be null or integer >= 0")
        td = entry.get("theorem_delta")
        if td is not None and not _is_int(td):
            errs.append(f"{ctx}.theorem_delta: must be null or integer")
        if "stars" in entry and (not _is_int(entry["stars"]) or entry["stars"] < 0):
            errs.append(f"{ctx}.stars: must be integer >= 0")
        if "toolchain_changed" in entry and not isinstance(entry["toolchain_changed"], bool):
            errs.append(f"{ctx}.toolchain_changed: must be boolean")
        if "in_tengoku_main" in entry and not isinstance(entry["in_tengoku_main"], bool):
            errs.append(f"{ctx}.in_tengoku_main: must be boolean")
        if not isinstance(entry.get("meets_criteria"), bool):
            errs.append(f"{ctx}.meets_criteria: must be boolean")
        lic = entry.get("licence")
        if lic is not None and (not isinstance(lic, str) or lic not in APPROVED_LICENCES):
            errs.append(f"{ctx}.licence: must be null or an approved OSI SPDX identifier")
        if entry.get("meets_criteria") is True and (not isinstance(lic, str) or lic not in APPROVED_LICENCES):
            errs.append(f"{ctx}.licence: meets_criteria=true requires an approved OSI SPDX licence")
        if "scan_mode" in entry and entry["scan_mode"] not in ("archive", "tree", "github_tree"):
            errs.append(f"{ctx}.scan_mode: must be 'archive', 'tree', or 'github_tree'")
        if "roots" in entry:
            roots = entry["roots"]
            if not isinstance(roots, list) or len(roots) > 256 or any(not isinstance(r, str) or not r for r in roots):
                errs.append(f"{ctx}.roots: must be array of <= 256 non-empty strings")
        subdir = entry.get("subdir")
        if subdir is not None:
            if not isinstance(subdir, str) or len(subdir) > 120 or ".." in subdir.split("/"):
                errs.append(f"{ctx}.subdir: must be null or clean relative path <= 120 chars")
        reasons = entry.get("reasons")
        if (
            not isinstance(reasons, list)
            or len(reasons) > 10
            or any(not isinstance(r, str) or not (1 <= len(r) <= 200) for r in reasons)
        ):
            errs.append(f"{ctx}.reasons: must be array of <= 10 non-empty strings")
        cmp_url = entry.get("compare_url")
        if cmp_url is not None and (not isinstance(cmp_url, str) or not GH_COMPARE_URL_RE.match(cmp_url)):
            errs.append(f"{ctx}.compare_url: must be null or a GitHub compare URL")
    return errs


def validate_pr_policy(
    base_obj: dict[str, Any],
    head_obj: dict[str, Any],
    actor: str | None,
    approved_by: set[str] | None = None,
) -> list[str]:
    """Reject privileged mutations unless appropriately authorized.

    - Unpausing `global.paused`, modifying `retry_nonce`, or editing `self-bump` requires a maintainer.
    - Lowering `preservation_floor_bps < 9999` (below 99.99%) on any `self-bump` entry requires
      explicit authorship or approval by `mikaelbashir14096545` specifically.
    """
    approvers = {a.lower() for a in (approved_by or set()) if a}
    if actor:
        approvers.add(actor.lower())
    is_maintainer = bool(approvers & MAINTAINERS)
    is_override_approver = OVERRIDE_APPROVER.lower() in approvers

    errs: list[str] = []
    base_sources = base_obj.get("sources", {})
    head_sources = head_obj.get("sources", {})

    # Strict override guard applies even to the main maintainer account: ONLY mikaelbashir14096545 may waive 99.99%.
    for key, h_entry in head_sources.items():
        if not isinstance(h_entry, dict) or h_entry.get("kind") != "self-bump":
            continue
        b_entry = base_sources.get(key) if isinstance(base_sources.get(key), dict) else {}
        h_floor = h_entry.get("preservation_floor_bps", MIN_PRESERVATION_FLOOR_BPS)
        b_floor = b_entry.get("preservation_floor_bps", MIN_PRESERVATION_FLOOR_BPS)
        if isinstance(h_floor, int) and not isinstance(h_floor, bool) and h_floor < MIN_PRESERVATION_FLOOR_BPS:
            if (h_floor != b_floor or h_entry.get("override_reason") != b_entry.get("override_reason")) and not is_override_approver:
                errs.append(
                    f"policy: lowering preservation_floor_bps below {MIN_PRESERVATION_FLOOR_BPS} (99.99%) on '{key}' requires authorship or approval by {OVERRIDE_APPROVER}"
                )

    if is_maintainer:
        return errs

    if base_obj.get("global", {}).get("paused") is True and head_obj.get("global", {}).get("paused") is False:
        errs.append("policy: unpausing global.paused requires maintainer authorship or approval")

    for key, h_entry in head_sources.items():
        b_entry = base_sources.get(key)
        if isinstance(h_entry, dict) and h_entry.get("kind") == "self-bump" and h_entry != b_entry:
            errs.append(f"policy: editing self-bump entry '{key}' requires maintainer authorship or approval")
        if isinstance(b_entry, dict) and isinstance(h_entry, dict) and h_entry.get("retry_nonce") != b_entry.get("retry_nonce"):
            errs.append(f"policy: modifying retry_nonce on '{key}' requires maintainer authorship or approval")
    return errs


def validate_repo(
    root: Path,
    base_intake_path: Path | None = None,
    actor: str | None = None,
    approved_by: set[str] | None = None,
) -> list[str]:
    errs: list[str] = []
    schema_p = root / "schema" / "intake.schema.json"
    intake_p = root / "intake.json"
    if not schema_p.is_file():
        return [f"missing schema file: {schema_p}"]
    if not intake_p.is_file():
        return [f"missing intake file: {intake_p}"]

    for sf in ("intake.schema.json", "patch.schema.json"):
        sp = root / "schema" / sf
        if sp.is_file():
            try:
                json.loads(sp.read_text(encoding="utf-8"))
            except ValueError as exc:
                errs.append(f"schema/{sf}: invalid JSON: {exc}")

    try:
        intake_obj = json.loads(intake_p.read_text(encoding="utf-8"))
    except ValueError as exc:
        return [f"intake.json: invalid JSON: {exc}"]

    errs.extend(validate_intake_obj(intake_obj))

    if base_intake_path and base_intake_path.is_file() and not errs:
        base_obj = json.loads(base_intake_path.read_text(encoding="utf-8"))
        errs.extend(validate_pr_policy(base_obj, intake_obj, actor=actor, approved_by=approved_by))

    updates_schema_p = root / "schema" / "updates.schema.json"
    if updates_schema_p.is_file():
        try:
            json.loads(updates_schema_p.read_text(encoding="utf-8"))
        except ValueError as exc:
            errs.append(f"schema/updates.schema.json: invalid JSON: {exc}")

    updates_p = root / "updates.json"
    if updates_p.is_file():
        try:
            u_obj = json.loads(updates_p.read_text(encoding="utf-8"))
        except ValueError as exc:
            errs.append(f"updates.json: invalid JSON: {exc}")
        else:
            errs.extend(validate_updates_obj(u_obj))

    ledger_dir = root / "ledger"
    if ledger_dir.is_dir():
        for p in sorted(ledger_dir.glob("*.json")):
            try:
                l_obj = json.loads(p.read_text(encoding="utf-8"))
            except ValueError as exc:
                errs.append(f"ledger/{p.name}: invalid JSON: {exc}")
                continue
            errs.extend(validate_ledger_obj(p.stem, l_obj))

    errs.extend(_vp.validate_patches_dir(root / "patches"))
    return errs


def main(argv: list[str] | None = None) -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--root", default=".", help="repository root directory")
    ap.add_argument("--base-intake", help="optional base branch intake.json for PR policy check")
    ap.add_argument("--actor", default=os.environ.get("PR_AUTHOR"), help="PR author login")
    ap.add_argument("--approved-by", default=os.environ.get("PR_APPROVED_BY", ""), help="comma-separated approving reviewer logins")
    args = ap.parse_args(argv)

    root = Path(os.path.realpath(args.root))
    base_p = Path(os.path.realpath(args.base_intake)) if args.base_intake else None
    approved = {x.strip() for x in args.approved_by.split(",") if x.strip()}
    errs = validate_repo(root, base_intake_path=base_p, actor=args.actor, approved_by=approved)
    if errs:
        for e in errs:
            print(f"ERROR: {e}", file=sys.stderr)
        sys.exit(1)
    print("dead-drop validation passed: intake.json, schemas, ledger entries, and patches are valid.")


if __name__ == "__main__":
    main()
