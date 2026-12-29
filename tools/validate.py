#!/usr/bin/env python3
"""Validate plugin pointer files in Dither-shell/plugins.

Checks every `plugins/<owner>.<name>.json`:
  - Pointer schema (`schema: 1`, `id`, `repo`, 40-char `commit`).
  - Filename matches `<id>.json`, and `<owner>` matches GitHub repo owner.
  - Typosquat guard (edit distance against existing plugin IDs).
  - Fetches the exact pinned commit (shallow `git fetch` + `git archive`),
    validates `arctic-plugin.json` (OSI license, API format, relative .qml
    entries, size <= 50 MB, no unexpected native binaries).
  - In `--github` mode on PRs, verifies the PR author owns the repo (or is a
    repo maintainer) and emits a Markdown report with compare links and
    capability diffs.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PLUGINS_DIR = ROOT / "plugins"
REVOKED_FILE = ROOT / "revoked.json"

ID_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,38})\.[a-z0-9](?:[a-z0-9-]{0,47})$")
COMMIT_RE = re.compile(r"^[0-9a-f]{40}$")
API_RE = re.compile(r"^(\d{1,3})\.(\d{1,3})$")
SEMVER_RE = re.compile(r"^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$")
REPO_RE = re.compile(r"^https://github\.com/([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+?)(?:\.git)?/?$")

OSI_LICENSES = {
    "MIT", "Apache-2.0", "BSD-2-Clause", "BSD-3-Clause", "ISC", "MPL-2.0",
    "GPL-2.0-only", "GPL-2.0-or-later", "GPL-3.0-only", "GPL-3.0-or-later",
    "LGPL-2.1-only", "LGPL-2.1-or-later", "LGPL-3.0-only", "LGPL-3.0-or-later",
    "AGPL-3.0-only", "AGPL-3.0-or-later", "Unlicense", "0BSD", "Zlib",
    "BSL-1.0", "EPL-2.0", "EUPL-1.2", "BlueOak-1.0.0",
}

DISALLOWED_BIN_EXTS = {".so", ".dll", ".exe", ".dylib", ".elf", ".bin", ".AppImage"}
MB = 1024 * 1024
MAX_PLUGIN_BYTES = 50 * MB

STYLE_ID_RE = re.compile(r"^[a-z][a-zA-Z0-9]{0,23}\Z")
MAX_STYLES = 4
MAX_STYLE_OPTIONS = 6
# Mirrors Placement.js; unknown kinds warn instead of failing so newer plugins pass.
WIDGET_KINDS = {
    "dial", "pixel", "date", "lyrics", "cover", "music", "weather", "calendar", "globe",
    "cpu", "gpu", "ram", "disk", "battery", "network",
    "note", "todo", "timer", "prompt", "profile", "image", "sticker",
}
# The parts of the top bar a style can draw as well. The first two go
# together; the sheet the notch opens into is up to the style.
BAR_PARTS = ("bar", "notch", "panel", "sidebar", "control", "tile", "dock", "launcher")


def parse_api(version: str) -> tuple[int, int] | None:
    m = API_RE.match(str(version or "").strip())
    return (int(m.group(1)), int(m.group(2))) if m else None


def valid_entry_path(rel) -> bool:
    if not isinstance(rel, str) or not rel:
        return False
    if rel.startswith("/") or "\\" in rel or not rel.endswith(".qml"):
        return False
    return not any(p in ("", ".", "..") for p in rel.split("/"))


def _title(value, most: int = 24) -> str:
    text = value.strip() if isinstance(value, str) else ""
    return text if 0 < len(text) <= most and text.isprintable() else ""


def _id_lists(block, field: str, faces: dict, errors: list[str]) -> dict:
    if block is None:
        return {}
    if not isinstance(block, dict) or not all(
        isinstance(v, list) and len(v) <= 16 and all(isinstance(i, str) and STYLE_ID_RE.match(i) for i in v)
        for v in block.values()
    ):
        errors.append(f"{field} must map widget kinds to lists of ids")
        return {}
    for kind in block:
        if kind not in faces:
            errors.append(f"{field}.{kind} has no face")
    return {k: list(v) for k, v in block.items()}


def _check_style_options(block, field: str, faces: dict, errors: list[str]) -> list[dict]:
    if block is None:
        return []
    if not isinstance(block, list) or len(block) > MAX_STYLE_OPTIONS:
        errors.append(f"{field} must be a list of at most {MAX_STYLE_OPTIONS} options")
        return []
    out: list[dict] = []
    for i, opt in enumerate(block):
        at = f"{field}[{i}]"
        oid = opt.get("id") if isinstance(opt, dict) else None
        if not isinstance(oid, str) or not STYLE_ID_RE.match(oid) or any(o["id"] == oid for o in out):
            errors.append(f"{at}.id must be a unique id like 'sheet'")
            continue
        title = _title(opt.get("title"))
        if not title:
            errors.append(f"{at}.title is required (1..24 characters)")
        choices, seen = [], set()
        for c in opt.get("choices") if isinstance(opt.get("choices"), list) else []:
            cid = c.get("id") if isinstance(c, dict) else None
            ctitle = _title(c.get("title"), 14) if isinstance(c, dict) else ""
            if not isinstance(cid, str) or not STYLE_ID_RE.match(cid) or cid in seen or not ctitle:
                errors.append(f"{at}.choices need unique ids and titles of 1..14 characters")
                break
            seen.add(cid)
            choices.append({"id": cid, "title": ctitle})
        if not 2 <= len(choices) <= 4:
            errors.append(f"{at}.choices must list 2 to 4 choices")
        clean = {"id": oid, "title": title, "choices": choices}
        kinds = opt.get("kinds")
        if kinds is not None:
            if not isinstance(kinds, list) or not kinds or not all(isinstance(k, str) and k in faces for k in kinds):
                errors.append(f"{at}.kinds must list widgets the style has a face for")
            else:
                clean["kinds"] = list(dict.fromkeys(kinds))
        out.append(clean)
    return out


def _inside(root: Path, rel) -> Path | None:
    """`rel` as a path inside the plugin folder, or None."""
    if not isinstance(rel, str) or not rel or rel.startswith("/") or "\\" in rel or any(p in ("", ".", "..") for p in rel.split("/")):
        return None
    path = (root / rel).resolve()
    return path if path.is_relative_to(root) else None


def _check_bar(block, field: str, faces: dict, root: Path, errors: list[str]) -> dict | None:
    """What the shell writes with on a style's bar and notch."""
    parts = [k for k in BAR_PARTS if k in faces]
    if not parts and block is None:
        return None
    if not {"bar", "notch"} <= set(parts) or not isinstance(block, dict):
        errors.append(f"{field}: a bar style needs a 'bar' face, a 'notch' face and a 'bar' block")
        return None
    if ("control" in faces) != ("tile" in faces):
        errors.append(f"{field}: a 'control' face and a 'tile' face go together")
    if ("dock" in faces) != ("launcher" in faces):
        errors.append(f"{field}: a 'dock' face and a 'launcher' face go together")
    ink, scale, font, icons = block.get("ink"), block.get("fontScale", 1), block.get("font"), block.get("icons")
    if not isinstance(ink, str) or not re.fullmatch(r"#[0-9a-fA-F]{6}", ink):
        errors.append(f"{field}.ink must be a colour like '#1f1d1c'")
    if isinstance(scale, bool) or not isinstance(scale, (int, float)) or not 0.8 <= scale <= 1.5:
        errors.append(f"{field}.fontScale must be between 0.8 and 1.5")
    if not isinstance(block.get("greyApps", False), bool):
        errors.append(f"{field}.greyApps must be true or false")
    path = _inside(root, font)
    if font is not None and (not path or path.suffix not in (".ttf", ".otf") or not path.is_file()):
        errors.append(f"{field}.font must be a .ttf or .otf file inside the plugin folder")
    path = _inside(root, icons)
    if icons is not None and (not path or not path.is_dir()):
        errors.append(f"{field}.icons must be a folder of .svg files inside the plugin folder")
        path = None
    return {
        "ink": ink,
        "fontScale": scale,
        "font": font or "",
        "greyApps": block.get("greyApps") is True,
        "icons": icons or "",
        "glyphs": sorted(f.stem for f in path.glob("*.svg"))[:128] if path else [],
    }


def _check_widget_styles(block, root: Path, errors: list[str], warnings: list[str]) -> list[dict]:
    if block is None:
        return []
    if not isinstance(block, list) or len(block) > MAX_STYLES:
        errors.append(f"widgetStyles must be a list of at most {MAX_STYLES} styles")
        return []
    out: list[dict] = []
    for i, style in enumerate(block):
        at = f"widgetStyles[{i}]"
        sid = style.get("id") if isinstance(style, dict) else None
        if not isinstance(sid, str) or not STYLE_ID_RE.match(sid) or any(s["id"] == sid for s in out):
            errors.append(f"{at}.id must be a unique id like 'paper'")
            continue
        title = _title(style.get("title"))
        if not title:
            errors.append(f"{at}.title is required (1..24 characters)")
        faces = style.get("faces")
        if not isinstance(faces, dict) or not 1 <= len(faces) <= 32 or not all(isinstance(k, str) and STYLE_ID_RE.match(k) for k in faces):
            errors.append(f"{at}.faces must map 1 to 32 widget kinds to .qml files")
            continue
        for kind, rel in faces.items():
            if not valid_entry_path(rel):
                errors.append(f"{at}.faces.{kind} must be a relative .qml path inside the plugin folder")
            elif not (root / rel).resolve().is_relative_to(root) or not (root / rel).is_file():
                errors.append(f"{at}.faces.{kind} points to a missing file: {rel}")
            elif kind not in WIDGET_KINDS and kind not in BAR_PARTS:
                warnings.append(f"{at}.faces.{kind}: unknown widget kind (ignored on older Arctic)")
        out.append({
            "id": sid,
            "title": title,
            "faces": dict(faces),
            "variants": _id_lists(style.get("variants"), f"{at}.variants", faces, errors),
            "uses": _id_lists(style.get("uses"), f"{at}.uses", faces, errors),
            "options": _check_style_options(style.get("options"), f"{at}.options", faces, errors),
            "bar": _check_bar(style.get("bar"), f"{at}.bar", faces, root, errors),
        })
    return out


def _levenshtein(a: str, b: str) -> int:
    if len(a) < len(b):
        a, b = b, a
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        curr = [i]
        for j, cb in enumerate(b, 1):
            curr.append(min(prev[j] + 1, curr[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = curr
    return prev[-1]


def fetch_commit(repo_url: str, commit: str, dest: Path) -> str | None:
    allow_local = os.environ.get("ARCTIC_PLUGINS_ALLOW_LOCAL_GIT") == "1"
    if not REPO_RE.match(repo_url):
        if not (allow_local and (repo_url.startswith("file://") or Path(repo_url).is_dir())):
            return f"repo must be https://github.com/<owner>/<repo> (got {repo_url!r})"
    if not COMMIT_RE.match(commit):
        return f"commit must be a 40-char lowercase hex SHA (got {commit!r})"

    with tempfile.TemporaryDirectory(prefix="reg-git-") as tmp:
        git_dir = Path(tmp) / "repo"
        git_dir.mkdir()
        env = {**os.environ, "GIT_TERMINAL_PROMPT": "0"}
        if not allow_local:
            env["GIT_ALLOW_PROTOCOL"] = "https"

        def run_git(*args: str) -> subprocess.CompletedProcess:
            return subprocess.run(
                ["git", "-C", str(git_dir), *args],
                env=env,
                capture_output=True,
                text=True,
                timeout=60,
            )

        for cmd in (("init", "-q"), ("remote", "add", "origin", repo_url), ("fetch", "--depth", "1", "origin", commit)):
            r = run_git(*cmd)
            if r.returncode != 0:
                return f"git {cmd[0]} failed: {r.stderr.strip()}"

        head = run_git("rev-parse", "FETCH_HEAD")
        if head.returncode != 0 or head.stdout.strip() != commit:
            return f"commit SHA mismatch: expected {commit}, got {head.stdout.strip()}"

        tar_path = Path(tmp) / "src.tar"
        arch = subprocess.run(
            ["git", "-C", str(git_dir), "archive", "--format=tar", "-o", str(tar_path), commit],
            env=env,
            capture_output=True,
            text=True,
            timeout=60,
        )
        if arch.returncode != 0:
            return f"git archive failed: {arch.stderr.strip()}"

        dest.mkdir(parents=True, exist_ok=True)
        with tarfile.open(tar_path, "r") as tf:
            for member in tf.getmembers():
                if member.isdev() or member.isfifo() or member.issym() or member.islnk():
                    return f"disallowed link/device in archive: {member.name}"
                member_path = (dest / member.name).resolve()
                if not str(member_path).startswith(str(dest.resolve()) + os.sep) and member_path != dest.resolve():
                    return f"archive path escapes root: {member.name}"
            tf.extractall(dest, filter="data")
    return None


def validate_extracted(
    folder: Path, expected_id: str, warnings: list[str] | None = None
) -> tuple[dict | None, list[str]]:
    errors: list[str] = []
    warn = warnings if warnings is not None else []
    root = folder.resolve()
    manifest_path = root / "arctic-plugin.json"
    if not manifest_path.is_file():
        return None, ["arctic-plugin.json is missing at repository root"]

    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    except Exception as exc:
        return None, [f"arctic-plugin.json invalid JSON: {exc}"]

    if not isinstance(manifest, dict):
        return None, ["arctic-plugin.json must be an object"]

    if manifest.get("schema") != 1:
        errors.append("manifest schema must be 1")
    if manifest.get("id") != expected_id:
        errors.append(f"manifest id {manifest.get('id')!r} != pointer id {expected_id!r}")
    if not str(manifest.get("name") or "").strip():
        errors.append("manifest name is required")
    if not SEMVER_RE.match(str(manifest.get("version") or "")):
        errors.append(f"manifest version must be semver (got {manifest.get('version')!r})")
    api_ver = parse_api(str(manifest.get("api") or ""))
    if api_ver is None:
        errors.append(f"manifest api must look like '1.0' (got {manifest.get('api')!r})")
    if not str(manifest.get("description") or "").strip():
        errors.append("manifest description is required")
    if str(manifest.get("license") or "") not in OSI_LICENSES:
        errors.append(f"manifest license must be OSI-approved SPDX (got {manifest.get('license')!r})")

    entry = manifest.get("entry")
    if not isinstance(entry, dict):
        if entry is not None or not manifest.get("widgetStyles"):
            errors.append("manifest entry must be an object with 'main' and/or 'settings'")
        entry = {}

    main_rel = entry.get("main") or ""
    settings_rel = entry.get("settings") or ""
    if not main_rel and not settings_rel and not manifest.get("widgetStyles"):
        errors.append("a plugin needs entry.main, entry.settings or widgetStyles")

    for key, rel in (("main", main_rel), ("settings", settings_rel)):
        if not rel:
            continue
        if not valid_entry_path(rel):
            errors.append(f"entry.{key} must be a relative .qml path")
        elif not (root / rel).resolve().is_relative_to(root) or not (root / rel).is_file():
            errors.append(f"entry.{key} missing file: {rel}")

    styles = _check_widget_styles(manifest.get("widgetStyles"), root, errors, warn)
    if styles and (api_ver or (9, 9)) < (1, 2):
        errors.append('widgetStyles needs "api": "1.2" or later')

    total_bytes = 0
    for fp in root.rglob("*"):
        if not fp.is_file():
            continue
        total_bytes += fp.stat().st_size
        if fp.suffix in DISALLOWED_BIN_EXTS:
            errors.append(f"disallowed binary file: {fp.relative_to(root)}")
        if fp.suffix == ".qsb":
            # Require companion shader source (.frag or .vert)
            stem = fp.name[: -len(".qsb")]
            if not (fp.parent / stem).is_file():
                errors.append(f"compiled shader {fp.relative_to(root)} is missing companion source {stem}")

    if total_bytes > MAX_PLUGIN_BYTES:
        errors.append(f"extracted size {total_bytes / MB:.1f} MB exceeds 50 MB limit")

    return (manifest if not errors else None), errors


def validate_pointer(pointer_path: Path, existing_ids: set[str], pr_author: str | None = None) -> tuple[dict | None, list[str]]:
    errors: list[str] = []
    try:
        ptr = json.loads(pointer_path.read_text(encoding="utf-8"))
    except Exception as exc:
        return None, [f"{pointer_path.name}: invalid JSON ({exc})"]

    if not isinstance(ptr, dict):
        return None, [f"{pointer_path.name}: must be a JSON object"]
    if ptr.get("schema") != 1:
        errors.append("pointer schema must be 1")

    pid = str(ptr.get("id") or "")
    if not ID_RE.match(pid):
        errors.append(f"invalid id: {pid!r}")
    if pointer_path.name != f"{pid}.json":
        errors.append(f"filename {pointer_path.name} must equal '<id>.json' ({pid}.json)")

    repo = str(ptr.get("repo") or "")
    commit = str(ptr.get("commit") or "")
    m_repo = REPO_RE.match(repo)
    allow_local = os.environ.get("ARCTIC_PLUGINS_ALLOW_LOCAL_GIT") == "1"
    if m_repo:
        repo_owner = m_repo.group(1).lower()
        id_owner = pid.split(".")[0] if "." in pid else ""
        if repo_owner != id_owner:
            errors.append(f"id owner {id_owner!r} must match GitHub repo owner {repo_owner!r}")
        if pr_author and pr_author.lower() != repo_owner:
            errors.append(f"PR author @{pr_author} does not match plugin owner @{repo_owner}")
    elif not (allow_local and (repo.startswith("file://") or Path(repo).is_dir())):
        errors.append(f"repo must be https://github.com/<owner>/<repo> (got {repo!r})")

    if not COMMIT_RE.match(commit):
        errors.append(f"commit must be a 40-char lowercase hex SHA (got {commit!r})")

    # Typosquatting check on the plugin name suffix
    if "." in pid:
        _, pname = pid.split(".", 1)
        for other in existing_ids:
            if other == pid or "." not in other:
                continue
            _, oname = other.split(".", 1)
            if len(pname) >= 5 and len(oname) >= 5 and _levenshtein(pname, oname) == 1:
                errors.append(f"plugin name {pname!r} is too similar to existing plugin {other!r} (typosquat guard)")

    if errors:
        return None, errors

    with tempfile.TemporaryDirectory(prefix="reg-check-") as tmp:
        stage = Path(tmp) / "src"
        fetch_err = fetch_commit(repo, commit, stage)
        if fetch_err:
            return None, [fetch_err]
        warnings: list[str] = []
        manifest, m_errs = validate_extracted(stage, pid, warnings=warnings)
        if m_errs or manifest is None:
            return None, m_errs

    return {"pointer": ptr, "manifest": manifest, "warnings": warnings}, []


def validate_revoked(revoked_path: Path) -> list[str]:
    if not revoked_path.is_file():
        return ["revoked.json is missing"]
    try:
        data = json.loads(revoked_path.read_text(encoding="utf-8"))
    except Exception as exc:
        return [f"revoked.json invalid JSON: {exc}"]
    if not isinstance(data, dict):
        return ["revoked.json must be a JSON object"]
    return []


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Validate Arctic plugin registry pointers")
    ap.add_argument("--plugins-dir", type=Path, default=PLUGINS_DIR)
    ap.add_argument("--revoked", type=Path, default=REVOKED_FILE)
    ap.add_argument("--changed", type=Path, default=None)
    ap.add_argument("--pr-author", default=os.environ.get("PR_AUTHOR") or None)
    ap.add_argument("--report", type=Path, default=None)
    args = ap.parse_args(argv)

    all_pointers = sorted(p for p in args.plugins_dir.glob("*.json")) if args.plugins_dir.is_dir() else []
    existing_ids = {p.stem for p in all_pointers}

    if args.changed and args.changed.is_file():
        changed = [line.strip() for line in args.changed.read_text(encoding="utf-8").splitlines() if line.strip()]
        targets = [
            args.plugins_dir / Path(c).name
            for c in changed
            if c.startswith("plugins/") and c.endswith(".json") and (args.plugins_dir / Path(c).name).is_file()
        ]
    else:
        targets = all_pointers

    all_errors: list[str] = validate_revoked(args.revoked)
    report_lines: list[str] = []

    for ptr_path in targets:
        res, errs = validate_pointer(ptr_path, existing_ids, pr_author=args.pr_author)
        if errs:
            all_errors.extend(f"{ptr_path.name}: {e}" for e in errs)
            report_lines.append(f"### ❌ `{ptr_path.name}`")
            report_lines.extend(f"- {e}" for e in errs)
        elif res:
            for w in res.get("warnings") or []:
                print(f"WARNING: {ptr_path.name}: {w}", file=sys.stderr)
            ptr = res["pointer"]
            man = res["manifest"]
            repo = str(ptr["repo"]).rstrip("/")
            commit = ptr["commit"]
            caps = ", ".join(f"`{c}`" for c in (man.get("capabilities") or [])) or "_none_"
            report_lines.append(f"### ✅ `{ptr['id']}` v{man['version']}")
            report_lines.append(f"- **License:** `{man['license']}` · **API:** `{man['api']}`")
            report_lines.append(f"- **Capabilities:** {caps}")
            report_lines.append(f"- **Pinned commit:** [`{commit[:12]}`]({repo}/tree/{commit})")

    if args.report:
        if all_errors:
            body = "\n".join(report_lines or ["### ❌ Validation failed"] + [f"- {e}" for e in all_errors]) + "\n"
        else:
            body = "\n".join(report_lines or ["### ✅ Registry checks passed."]) + "\n"
        args.report.write_text(body, encoding="utf-8")

    if all_errors:
        for e in all_errors:
            print(f"ERROR: {e}", file=sys.stderr)
        return 1

    print(f"OK: validated {len(targets)} plugin pointer(s)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
