"""Unit tests for Dither-shell/plugins validator and index builder."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))

import build_index  # noqa: E402
import validate  # noqa: E402


def _git(cwd: Path, *args: str) -> str:
    return subprocess.run(
        ["git", "-C", str(cwd), *args],
        check=True,
        capture_output=True,
        text=True,
    ).stdout.strip()


class TestRegistryTools(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory(prefix="reg-tools-test-")
        self.root = Path(self.tmp.name)
        self.old_allow = os.environ.get("ARCTIC_PLUGINS_ALLOW_LOCAL_GIT")
        os.environ["ARCTIC_PLUGINS_ALLOW_LOCAL_GIT"] = "1"

    def tearDown(self) -> None:
        if self.old_allow is None:
            os.environ.pop("ARCTIC_PLUGINS_ALLOW_LOCAL_GIT", None)
        else:
            os.environ["ARCTIC_PLUGINS_ALLOW_LOCAL_GIT"] = self.old_allow
        self.tmp.cleanup()

    def _make_repo(self, pid: str, *, extra_files: dict[str, bytes] | None = None) -> tuple[Path, str]:
        repo = self.root / f"repo-{pid}"
        repo.mkdir(exist_ok=True)
        _git(repo, "init", "-q")
        _git(repo, "config", "user.email", "a@example.com")
        _git(repo, "config", "user.name", "Author")
        (repo / "arctic-plugin.json").write_text(
            json.dumps(
                {
                    "schema": 1,
                    "id": pid,
                    "name": "Fixture",
                    "version": "1.0.0",
                    "api": "1.0",
                    "description": "Test fixture.",
                    "license": "MIT",
                    "capabilities": ["overlay"],
                    "entry": {"main": "Main.qml"},
                }
            ),
            encoding="utf-8",
        )
        (repo / "Main.qml").write_text("import Quickshell\nScope { required property var plugin }\n", encoding="utf-8")
        for rel, content in (extra_files or {}).items():
            fp = repo / rel
            fp.parent.mkdir(parents=True, exist_ok=True)
            fp.write_bytes(content)
        _git(repo, "add", ".")
        _git(repo, "commit", "-q", "-m", "init")
        return repo, _git(repo, "rev-parse", "HEAD")

    def test_validate_and_sign_roundtrip(self) -> None:
        repo, sha = self._make_repo("alice.pet-demo")
        pdir = self.root / "plugins"
        pdir.mkdir()
        (pdir / "alice.pet-demo.json").write_text(
            json.dumps({"schema": 1, "id": "alice.pet-demo", "repo": f"file://{repo}", "commit": sha}),
            encoding="utf-8",
        )
        rev = self.root / "revoked.json"
        rev.write_text("{}\n", encoding="utf-8")

        report = self.root / "report.md"
        rc = validate.main(["--plugins-dir", str(pdir), "--revoked", str(rev), "--report", str(report)])
        self.assertEqual(rc, 0)
        self.assertIn("alice.pet-demo", report.read_text(encoding="utf-8"))

        # Build & ed25519 sign + verify
        priv = self.root / "priv.pem"
        pub = self.root / "pub.pem"
        subprocess.run(["openssl", "genpkey", "-algorithm", "ED25519", "-out", str(priv)], check=True, capture_output=True)
        subprocess.run(["openssl", "pkey", "-in", str(priv), "-pubout", "-out", str(pub)], check=True, capture_output=True)

        dist = self.root / "dist"
        self.assertEqual(
            build_index.main(["--plugins-dir", str(pdir), "--revoked", str(rev), "--out", str(dist), "--key", str(priv)]),
            0,
        )
        self.assertEqual(build_index.main(["--verify", str(dist), "--pub", str(pub)]), 0)
        idx = json.loads((dist / "index.json").read_text(encoding="utf-8"))
        self.assertEqual(idx["plugins"][0]["commit"], sha)

    def test_rejects_qsb_without_source_and_native_binaries(self) -> None:
        repo, sha = self._make_repo("bob.shader-bad", extra_files={"shaders/foo.frag.qsb": b"QSB"})
        pdir = self.root / "plugins2"
        pdir.mkdir()
        (pdir / "bob.shader-bad.json").write_text(
            json.dumps({"schema": 1, "id": "bob.shader-bad", "repo": f"file://{repo}", "commit": sha}),
            encoding="utf-8",
        )
        rev = self.root / "revoked.json"
        rev.write_text("{}\n", encoding="utf-8")
        rc = validate.main(["--plugins-dir", str(pdir), "--revoked", str(rev)])
        self.assertNotEqual(rc, 0)


if __name__ == "__main__":
    unittest.main()
