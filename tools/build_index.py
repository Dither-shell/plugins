#!/usr/bin/env python3
"""Build and ed25519-sign index.json for Dither-shell/plugins.

Usage:
  tools/build_index.py [--out DIR] [--key PRIVATE_PEM]
  tools/build_index.py --verify DIR --pub keys/index.pub.pem
"""

from __future__ import annotations

import argparse
import base64
import json
import subprocess
import sys
import tempfile
from pathlib import Path

from validate import fetch_commit, validate_extracted

ROOT = Path(__file__).resolve().parent.parent


def sign(data: bytes, key: Path) -> bytes:
    with tempfile.NamedTemporaryFile() as msg:
        msg.write(data)
        msg.flush()
        raw = subprocess.run(
            ["openssl", "pkeyutl", "-sign", "-rawin", "-inkey", str(key), "-in", msg.name],
            check=True,
            capture_output=True,
        ).stdout
    return base64.b64encode(raw) + b"\n"


def verify(data: bytes, sig_b64: bytes, pub: Path) -> bool:
    with tempfile.NamedTemporaryFile() as msg, tempfile.NamedTemporaryFile() as sig:
        msg.write(data)
        msg.flush()
        sig.write(base64.b64decode(sig_b64.strip(), validate=True))
        sig.flush()
        res = subprocess.run(
            [
                "openssl",
                "pkeyutl",
                "-verify",
                "-rawin",
                "-pubin",
                "-inkey",
                str(pub),
                "-in",
                msg.name,
                "-sigfile",
                sig.name,
            ],
            capture_output=True,
        )
    return res.returncode == 0


def build(plugins_dir: Path, revoked_file: Path) -> dict:
    revoked = json.loads(revoked_file.read_text(encoding="utf-8")) if revoked_file.is_file() else {}
    entries: list[dict] = []

    for ptr_path in sorted(plugins_dir.glob("*.json")):
        ptr = json.loads(ptr_path.read_text(encoding="utf-8"))
        pid = ptr["id"]
        repo = ptr["repo"]
        commit = ptr["commit"]
        with tempfile.TemporaryDirectory(prefix="reg-build-") as tmp:
            stage = Path(tmp) / "src"
            err = fetch_commit(repo, commit, stage)
            if err:
                raise RuntimeError(f"{pid}: {err}")
            manifest, errs = validate_extracted(stage, pid)
            if errs or manifest is None:
                raise RuntimeError(f"{pid}: {'; '.join(errs)}")
            entry = {
                "id": pid,
                "name": manifest["name"],
                "version": manifest["version"],
                "api": manifest["api"],
                "description": manifest["description"],
                "license": manifest["license"],
                "author": manifest.get("author") or pid.split(".")[0],
                "homepage": manifest.get("homepage") or repo,
                "tags": manifest.get("tags") or [],
                "capabilities": manifest.get("capabilities") or [],
                "repo": repo,
                "commit": commit,
            }
            styles = manifest.get("widgetStyles") or []
            if styles:
                entry["widgetStyles"] = [
                    {
                        "id": s["id"],
                        "title": s["title"].strip(),
                        "kinds": list(s["faces"].keys()),
                    }
                    for s in styles
                ]
            entries.append(entry)

    return {"schema": 1, "plugins": entries, "revoked": revoked}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--plugins-dir", type=Path, default=ROOT / "plugins")
    ap.add_argument("--revoked", type=Path, default=ROOT / "revoked.json")
    ap.add_argument("--out", type=Path, default=ROOT / "dist")
    ap.add_argument("--key", type=Path, default=None)
    ap.add_argument("--verify", type=Path, default=None)
    ap.add_argument("--pub", type=Path, default=ROOT / "keys" / "index.pub.pem")
    args = ap.parse_args(argv)

    if args.verify:
        data = (args.verify / "index.json").read_bytes()
        ok = verify(data, (args.verify / "index.json.sig").read_bytes(), args.pub)
        print("signature ok" if ok else "signature INVALID")
        return 0 if ok else 1

    index = build(args.plugins_dir, args.revoked)
    data = (json.dumps(index, indent=2, ensure_ascii=False) + "\n").encode("utf-8")
    args.out.mkdir(parents=True, exist_ok=True)
    (args.out / "index.json").write_bytes(data)
    if args.key:
        (args.out / "index.json.sig").write_bytes(sign(data, args.key))
    print(f"index: {len(index['plugins'])} plugin(s){', signed' if args.key else ''} -> {args.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
