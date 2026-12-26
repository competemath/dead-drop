#!/usr/bin/env python3
"""Zero-trust static validator for Colab-contributed Lean proof repair patches in `patches/<bump-id>/<key>.patch`.

Defense-in-depth Layer 1 (enforced in dead-drop CI before a patch even reaches emissary-archangel, and
re-enforced independently by emissary-archangel's `scripts/evolution/safe_patch.py` before Lean runs):
  - Pure UTF-8 unified diff only (<= 2 MiB, no NUL/control bytes, no symlinks, no binary patches,
    no mode/rename/symlink git headers).
  - Targets strictly `.lean` files with safe relative paths (no `..`, no absolute paths, no leading `-`,
    no build/toolchain/workflow/script files).
  - Rejects metaprogramming, IO, FFI, unsafe, compiler-trust, and soundness-escape tokens on every added line
    before Lean ever sees the patch.
  - Companion `.meta.json` must bind `patch_sha256` to the exact `.patch` bytes.
"""

from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path
from typing import Any

BUMP_ID_RE = re.compile(r"^v4\.(?:3[3-9]|[4-9][0-9])\.[0-9]+(?:-rc[0-9]+)?$")
KEY_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,63}$")
SHA_RE = re.compile(r"^[0-9a-f]{40}$")
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
TOOLCHAIN_RE = re.compile(r"^leanprover/lean4:v4\.(?:3[3-9]|[4-9][0-9])\.[0-9]+(?:-rc[0-9]+)?$")
MOD_RE = re.compile(r"^[^\x00-\x1f\s/\\;`|&$<>\"']{1,200}$")
SAFE_REL_LEAN_RE = re.compile(r"^[A-Za-z0-9_./«»'-]+\.lean$")

MAX_PATCH_BYTES = 2 * 1024 * 1024
MAX_FILES_PER_PATCH = 200

# Strictly forbidden Lean constructs on added (`+`) lines of an untrusted Colab repair patch.
# Any legitimate tactic/proof repair needs none of these; any attacker seeking RCE, IO, or soundness
# bypasses during elaboration needs them.
BANNED_ADDED_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("#eval/#run_cmd/#exit/meta command", re.compile(r"(?:^|\s)#(?:eval|run_cmd|guard_msgs|synth|compile|check_tactic|exit|print|reduce)\b")),
    ("run_cmd/run_elab/run_meta/run_tac", re.compile(r"\b(?:run_cmd|run_elab|run_meta|run_tac)\b")),
    (
        "IO/System/Lean metaprogramming access",
        re.compile(r"\b(?:IO|System|Lean\.(?:Elab|Meta|Core|Compiler|Parser|Server|Environment|addDecl|loadDynlib))\b"),
    ),
    ("open IO/System/Lean namespace", re.compile(r"\bopen\b[^\n;]*\b(?:IO|System|Lean)\b")),
    ("added import line", re.compile(r"(?:^|[;\s])(?:public\s+|meta\s+)?import\s+")),
    ("FFI/extern/implemented_by/csimp", re.compile(r"\b(?:extern|implemented_by|loadDynlib|csimp)\b")),
    ("unsafe", re.compile(r"(?:^|[\s(\[])unsafe\b")),
    ("initialize/builtin_initialize", re.compile(r"\b(?:builtin_initialize|initialize)\b")),
    (
        "metaprogramming/FFI/global attribute",
        re.compile(r"(?:@\[[^\]]*\b(?:extern|export|implemented_by|init|builtin_init|macro|elab|term_elab|command_elab|tactic|csimp)\b|\battribute\s+\[)"),
    ),
    ("deriving/added instance", re.compile(r"(?:\bderiving\s+instance\b|(?:^|[\s;])(?:(?:local|scoped|private|protected)\s+)*instance\b)")),
    (
        "elab/macro/syntax extension",
        re.compile(r"(?:^|\s)(?:(?:local|scoped|private|protected|partial|noncomputable)\s+)*(?:elab|elab_rules|builtin_elab|declare_syntax_cat|syntax|macro|macro_rules|notation|notation3|infixl?|infixr|prefix|postfix)\b"),
    ),
    (
        "soundness escape (sorry/admit/axiom/native_decide)",
        re.compile(r"(?:^|[^A-Za-z0-9_'])(?:sorry|sorryAx|admit|axiom|native_decide|ofReduceBool|ofReduceNat|trustCompiler|lcProof|unsafeCast)(?![A-Za-z0-9_'])"),
    ),
    ("include_str/file read", re.compile(r"\binclude_str\b")),
    ("block-comment delimiter smuggling", re.compile(r"(?:/-|-/)")),
)

SET_OPTION_RE = re.compile(r"\bset_option\s+([A-Za-z0-9_.]+)")

ALLOWED_SET_OPTIONS = frozenset(
    {
        "linter.all",
        "linter.unusedVariables",
        "linter.style.longLine",
        "linter.style.setOption",
        "maxRecDepth",
        "maxHeartbeats",
        "synthInstance.maxHeartbeats",
        "synthInstance.maxSize",
        "backward.isDefEq.respectTransparency",
        "backward.isDefEq.respectTransparency.types",
        "backward.privateInPublic",
        "backward.privateInPublic.warn",
        "exponentiation.threshold",
        "pp.all",
        "autoImplicit",
        "relaxedAutoImplicit",
        "warn.classDefReducibility",
        "linter.style.header",
        "linter.unusedSectionVars",
        "linter.unusedTactic",
        "linter.flexible",
        "linter.unnecessarySimpa",
        "linter.unnecessarySeqFocus",
        "linter.unusedSimpArgs",
        "linter.unreachableTactic",
    }
)

FORBIDDEN_DIFF_HEADERS = (
    "GIT binary patch",
    "Binary files ",
    "rename from ",
    "rename to ",
    "copy from ",
    "copy to ",
    "old mode ",
    "new mode ",
    "new file mode 120",
    "deleted file mode 120",
    "symlink ",
)


def _strip_inline_lean_comment(line: str) -> str:
    """Conservatively strip `--` trailing comment outside double quotes for token inspection."""
    in_str = False
    esc = False
    for idx, ch in enumerate(line):
        if esc:
            esc = False
            continue
        if ch == "\\" and in_str:
            esc = True
        elif ch == '"':
            in_str = not in_str
        elif not in_str and ch == "-" and idx + 1 < len(line) and line[idx + 1] == "-":
            return line[:idx]
    return line


def _validate_rel_lean_path(raw: str, ctx: str) -> tuple[str | None, str | None]:
    if raw == "/dev/null":
        return None, f"{ctx}: Colab rescue patches may only modify existing .lean files (not /dev/null)"
    if raw.startswith(("a/", "b/")):
        rel = raw[2:]
    else:
        return None, f"{ctx}: diff path must start with a/ or b/: {raw!r}"
    if rel.startswith(("/", "-", ".")) or ".." in rel.split("/") or "\\" in rel or "\t" in rel:
        return None, f"{ctx}: forbidden path traversal or leading prefix: {rel!r}"
    if not SAFE_REL_LEAN_RE.fullmatch(rel):
        return None, f"{ctx}: only safe relative .lean paths are permitted: {rel!r}"
    base = rel.rsplit("/", 1)[-1].lower()
    if base.startswith("lakefile") or base in {"tengoku.lean", "all.lean"}:
        return None, f"{ctx}: forbidden root/build file target: {rel!r}"
    return rel, None


def validate_patch_bytes(raw: bytes, ctx: str = "patch") -> tuple[list[str], list[str]]:
    """Validate raw patch bytes. Returns `(touched_files, errors)`."""
    if len(raw) == 0:
        return [], [f"{ctx}: patch file is empty"]
    if len(raw) > MAX_PATCH_BYTES:
        return [], [f"{ctx}: patch exceeds {MAX_PATCH_BYTES} byte cap ({len(raw)} bytes)"]
    if b"\x00" in raw:
        return [], [f"{ctx}: NUL byte detected (binary data forbidden)"]
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        return [], [f"{ctx}: invalid UTF-8: {exc}"]

    for ch in text:
        code = ord(ch)
        if code < 32 and ch not in ("\n", "\r", "\t"):
            return [], [f"{ctx}: forbidden control character U+{code:04X}"]

    errs: list[str] = []
    touched: list[str] = []
    in_hunk = False
    pending_old: str | None = None
    hunk_count = 0

    for lineno, line in enumerate(text.splitlines(), start=1):
        for bad_hdr in FORBIDDEN_DIFF_HEADERS:
            if line.startswith(bad_hdr):
                errs.append(f"{ctx}:{lineno}: forbidden git diff header {bad_hdr!r}")
        if line.startswith("diff --git "):
            in_hunk = False
            pending_old = None
            parts = line.split()
            if len(parts) != 4:
                errs.append(f"{ctx}:{lineno}: malformed diff --git header")
            else:
                rel_a, err_a = _validate_rel_lean_path(parts[2], f"{ctx}:{lineno}")
                rel_b, err_b = _validate_rel_lean_path(parts[3], f"{ctx}:{lineno}")
                if err_a:
                    errs.append(err_a)
                if err_b:
                    errs.append(err_b)
                if rel_a and rel_b and rel_a != rel_b:
                    errs.append(f"{ctx}:{lineno}: cross-file rename/patch forbidden ({rel_a} != {rel_b})")
            continue
        if line.startswith("--- "):
            in_hunk = False
            rel, err = _validate_rel_lean_path(line[4:].strip(), f"{ctx}:{lineno}")
            if err:
                errs.append(err)
                pending_old = None
            else:
                pending_old = rel
            continue
        if line.startswith("+++ "):
            in_hunk = False
            rel, err = _validate_rel_lean_path(line[4:].strip(), f"{ctx}:{lineno}")
            if err:
                errs.append(err)
            elif pending_old is None:
                errs.append(f"{ctx}:{lineno}: +++ header without matching --- header")
            elif rel != pending_old:
                errs.append(f"{ctx}:{lineno}: mismatched file paths ({pending_old} != {rel})")
            elif rel not in touched:
                touched.append(rel)
            pending_old = None
            continue
        if line.startswith("@@ "):
            if not touched:
                errs.append(f"{ctx}:{lineno}: hunk before file header")
            in_hunk = True
            hunk_count += 1
            continue
        if in_hunk and line.startswith("-"):
            old_body = line[1:]
            if "/-" in old_body or "-/" in old_body or re.match(r"^\s*--", old_body):
                errs.append(f"{ctx}:{lineno}: deleting comment delimiters (uncommenting pre-existing code) is forbidden in Colab patches")
            continue
        if in_hunk and line.startswith("+"):
            body = line[1:]
            stripped = _strip_inline_lean_comment(body)
            for label, rx in BANNED_ADDED_PATTERNS:
                if rx.search(stripped):
                    errs.append(f"{ctx}:{lineno}: forbidden Lean construct ({label}) in added line")
            for opt_m in SET_OPTION_RE.finditer(stripped):
                opt_name = opt_m.group(1)
                if opt_name not in ALLOWED_SET_OPTIONS:
                    errs.append(f"{ctx}:{lineno}: disallowed set_option {opt_name!r} in Colab patch")

    if not touched or hunk_count == 0:
        errs.append(f"{ctx}: patch contains no valid unified diff hunks")
    if len(touched) > MAX_FILES_PER_PATCH:
        errs.append(f"{ctx}: patch touches {len(touched)} files (cap {MAX_FILES_PER_PATCH})")
    return touched, errs


def validate_patch_meta(meta: Any, bump_id: str, key: str, expected_sha256: str, ctx: str) -> list[str]:
    if not isinstance(meta, dict):
        return [f"{ctx}: metadata must be a JSON object"]
    required = {"version", "bump_id", "source", "base_commit", "target_toolchain", "patch_sha256", "rescued_modules"}
    optional = {"generator"}
    keys = set(meta.keys())
    errs: list[str] = []
    if required - keys:
        errs.append(f"{ctx}: missing required keys {sorted(required - keys)}")
    if keys - (required | optional):
        errs.append(f"{ctx}: unknown keys {sorted(keys - (required | optional))}")
    if meta.get("version") != 1 or isinstance(meta.get("version"), bool):
        errs.append(f"{ctx}.version: must be integer 1")
    if meta.get("bump_id") != bump_id:
        errs.append(f"{ctx}.bump_id: must match directory {bump_id!r}")
    if meta.get("source") != key:
        errs.append(f"{ctx}.source: must match patch key {key!r}")
    bc = meta.get("base_commit")
    if not isinstance(bc, str) or not SHA_RE.fullmatch(bc):
        errs.append(f"{ctx}.base_commit: must be 40-char lowercase hex SHA")
    tc = meta.get("target_toolchain")
    if not isinstance(tc, str) or not TOOLCHAIN_RE.fullmatch(tc):
        errs.append(f"{ctx}.target_toolchain: invalid Lean >= v4.33 toolchain")
    ps = meta.get("patch_sha256")
    if not isinstance(ps, str) or not SHA256_RE.fullmatch(ps) or ps != expected_sha256:
        errs.append(f"{ctx}.patch_sha256: does not match actual SHA-256 of {key}.patch")
    rm = meta.get("rescued_modules")
    if not isinstance(rm, list) or not (1 <= len(rm) <= 500) or any(not isinstance(m, str) or not MOD_RE.fullmatch(m) for m in rm):
        errs.append(f"{ctx}.rescued_modules: must be non-empty array of <= 500 valid module names")
    if "generator" in meta and (not isinstance(meta["generator"], str) or len(meta["generator"]) > 120):
        errs.append(f"{ctx}.generator: must be string <= 120 chars")
    return errs


def validate_patches_dir(patches_root: Path) -> list[str]:
    """Validate all zero-trust Colab patch drops under `patches/`."""
    if not patches_root.exists():
        return []
    if patches_root.is_symlink() or not patches_root.is_dir():
        return ["patches: must be a regular directory, never a symlink"]

    errs: list[str] = []
    for child in sorted(patches_root.iterdir()):
        if child.name == ".gitkeep":
            continue
        if child.is_symlink() or not child.is_dir():
            errs.append(f"patches/{child.name}: only <bump-id>/ directories allowed under patches/")
            continue
        bump_id = child.name
        if not BUMP_ID_RE.fullmatch(bump_id):
            errs.append(f"patches/{bump_id}: invalid bump_id directory name")
            continue
        seen_patches: dict[str, str] = {}
        seen_metas: set[str] = set()
        for f in sorted(child.iterdir()):
            if f.name == ".gitkeep":
                continue
            if f.is_symlink() or not f.is_file():
                errs.append(f"patches/{bump_id}/{f.name}: must be a regular file (no symlinks or subdirs)")
                continue
            if f.name.endswith(".patch"):
                key = f.name[: -len(".patch")]
                if not KEY_RE.fullmatch(key):
                    errs.append(f"patches/{bump_id}/{f.name}: invalid library key")
                    continue
                raw = f.read_bytes()
                _, p_errs = validate_patch_bytes(raw, ctx=f"patches/{bump_id}/{f.name}")
                errs.extend(p_errs)
                seen_patches[key] = hashlib.sha256(raw).hexdigest()
            elif f.name.endswith(".meta.json"):
                key = f.name[: -len(".meta.json")]
                if not KEY_RE.fullmatch(key):
                    errs.append(f"patches/{bump_id}/{f.name}: invalid library key")
                    continue
                seen_metas.add(key)
            else:
                errs.append(f"patches/{bump_id}/{f.name}: only <key>.patch and <key>.meta.json files are permitted")

        for key, digest in sorted(seen_patches.items()):
            meta_p = child / f"{key}.meta.json"
            if not meta_p.is_file():
                errs.append(f"patches/{bump_id}/{key}.patch: missing required companion {key}.meta.json")
                continue
            try:
                meta_obj = json.loads(meta_p.read_text(encoding="utf-8"))
            except ValueError as exc:
                errs.append(f"patches/{bump_id}/{key}.meta.json: invalid JSON: {exc}")
                continue
            errs.extend(validate_patch_meta(meta_obj, bump_id, key, digest, f"patches/{bump_id}/{key}.meta.json"))
        for orphan in sorted(seen_metas - set(seen_patches)):
            errs.append(f"patches/{bump_id}/{orphan}.meta.json: orphan metadata with no {orphan}.patch")
    return errs
