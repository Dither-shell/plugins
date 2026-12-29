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

    def _make_repo(
        self,
        pid: str,
        *,
        manifest: dict | None = None,
        extra_files: dict[str, bytes] | None = None,
        include_main: bool = True,
    ) -> tuple[Path, str]:
        repo = self.root / f"repo-{pid}"
        repo.mkdir(exist_ok=True)
        _git(repo, "init", "-q")
        _git(repo, "config", "user.email", "a@example.com")
        _git(repo, "config", "user.name", "Author")
        base_manifest = {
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
        if manifest is not None:
            base_manifest = manifest
        (repo / "arctic-plugin.json").write_text(json.dumps(base_manifest), encoding="utf-8")
        if include_main:
            (repo / "Main.qml").write_text("import Quickshell\nScope { required property var plugin }\n", encoding="utf-8")
        for rel, content in (extra_files or {}).items():
            fp = repo / rel
            fp.parent.mkdir(parents=True, exist_ok=True)
            fp.write_bytes(content)
        _git(repo, "add", ".")
        _git(repo, "commit", "-q", "-m", "init")
        return repo, _git(repo, "rev-parse", "HEAD")

    def _make_folder(self, name: str, manifest: dict, files: dict[str, bytes] | None = None) -> Path:
        folder = self.root / name
        folder.mkdir(parents=True, exist_ok=True)
        (folder / "arctic-plugin.json").write_text(json.dumps(manifest), encoding="utf-8")
        for rel, content in (files or {}).items():
            fp = folder / rel
            fp.parent.mkdir(parents=True, exist_ok=True)
            fp.write_bytes(content)
        return folder

    def _style_manifest(self, pid: str = "alice.paper", **overrides) -> dict:
        m = {
            "schema": 1,
            "id": pid,
            "name": "Paper",
            "version": "1.0.0",
            "api": "1.2",
            "description": "Widget styles fixture.",
            "license": "MIT",
            "capabilities": ["shaders"],
            "entry": {},
            "widgetStyles": [
                {
                    "id": "paper",
                    "title": "Paper",
                    "faces": {"dial": "faces/Clock.qml", "cpu": "faces/Meter.qml"},
                    "variants": {"cpu": ["card", "compact"]},
                    "uses": {"cpu": ["meter"]},
                    "options": [
                        {
                            "id": "sheet",
                            "title": "Sheet",
                            "choices": [
                                {"id": "solid", "title": "Solid"},
                                {"id": "glass", "title": "Glass"},
                            ],
                        },
                        {
                            "id": "numbers",
                            "title": "Numbers",
                            "kinds": ["dial"],
                            "choices": [
                                {"id": "quarters", "title": "Quarters"},
                                {"id": "ticks", "title": "Ticks"},
                            ],
                        },
                    ],
                }
            ],
        }
        m.update(overrides)
        return m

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

    def test_widget_styles_roundtrip_and_index_shape(self) -> None:
        plain_repo, plain_sha = self._make_repo("alice.plain-demo")
        style_manifest = self._style_manifest("bob.paper-demo")
        style_repo, style_sha = self._make_repo(
            "bob.paper-demo",
            manifest=style_manifest,
            extra_files={"faces/Clock.qml": b"import QtQuick\nItem {}\n", "faces/Meter.qml": b"import QtQuick\nItem {}\n"},
            include_main=False,
        )
        pdir = self.root / "plugins-styles"
        pdir.mkdir()
        (pdir / "alice.plain-demo.json").write_text(
            json.dumps({"schema": 1, "id": "alice.plain-demo", "repo": f"file://{plain_repo}", "commit": plain_sha}),
            encoding="utf-8",
        )
        (pdir / "bob.paper-demo.json").write_text(
            json.dumps({"schema": 1, "id": "bob.paper-demo", "repo": f"file://{style_repo}", "commit": style_sha}),
            encoding="utf-8",
        )
        rev = self.root / "revoked.json"
        rev.write_text("{}\n", encoding="utf-8")

        self.assertEqual(validate.main(["--plugins-dir", str(pdir), "--revoked", str(rev)]), 0)

        priv = self.root / "priv2.pem"
        pub = self.root / "pub2.pem"
        subprocess.run(["openssl", "genpkey", "-algorithm", "ED25519", "-out", str(priv)], check=True, capture_output=True)
        subprocess.run(["openssl", "pkey", "-in", str(priv), "-pubout", "-out", str(pub)], check=True, capture_output=True)

        dist = self.root / "dist2"
        self.assertEqual(
            build_index.main(["--plugins-dir", str(pdir), "--revoked", str(rev), "--out", str(dist), "--key", str(priv)]),
            0,
        )
        self.assertEqual(build_index.main(["--verify", str(dist), "--pub", str(pub)]), 0)

        idx = json.loads((dist / "index.json").read_text(encoding="utf-8"))
        by_id = {p["id"]: p for p in idx["plugins"]}
        # Plugin without styles must remain identical to before (no widgetStyles key).
        self.assertEqual(
            list(by_id["alice.plain-demo"].keys()),
            ["id", "name", "version", "api", "description", "license", "author", "homepage", "tags", "capabilities", "repo", "commit"],
        )
        self.assertEqual(
            by_id["bob.paper-demo"]["widgetStyles"],
            [{"id": "paper", "title": "Paper", "kinds": ["dial", "cpu"]}],
        )

    def test_widget_styles_entry_and_api_rules(self) -> None:
        faces = {"faces/Clock.qml": b"Item {}\n", "faces/Meter.qml": b"Item {}\n"}

        # Omitted entry is allowed when widgetStyles is present.
        m_no_entry = self._style_manifest()
        del m_no_entry["entry"]
        man, errs = validate.validate_extracted(self._make_folder("no-entry", m_no_entry, faces), "alice.paper")
        self.assertEqual(errs, [])
        self.assertIsNotNone(man)

        # Empty entry without widgetStyles fails.
        m_empty = self._style_manifest(widgetStyles=[])
        _, errs = validate.validate_extracted(self._make_folder("empty-styles", m_empty, faces), "alice.paper")
        self.assertTrue(any("entry.main" in e for e in errs), errs)

        # widgetStyles requires API >= 1.2.
        m_old_api = self._style_manifest(api="1.1")
        _, errs = validate.validate_extracted(self._make_folder("old-api", m_old_api, faces), "alice.paper")
        self.assertTrue(any("1.2" in e for e in errs), errs)

        # Unknown widget kind is a warning, not an error.
        m_unknown = self._style_manifest()
        m_unknown["widgetStyles"][0]["faces"]["futureWidget"] = "faces/Future.qml"
        warnings: list[str] = []
        man, errs = validate.validate_extracted(
            self._make_folder("unknown-kind", m_unknown, {**faces, "faces/Future.qml": b"Item {}\n"}),
            "alice.paper",
            warnings=warnings,
        )
        self.assertEqual(errs, [])
        self.assertIsNotNone(man)
        self.assertTrue(any("futureWidget" in w for w in warnings), warnings)

    def test_widget_styles_validation_errors(self) -> None:
        faces = {"faces/Clock.qml": b"Item {}\n", "faces/Meter.qml": b"Item {}\n"}

        # Missing face file.
        _, errs = validate.validate_extracted(
            self._make_folder("missing-face", self._style_manifest(), {"faces/Clock.qml": b"Item {}\n"}),
            "alice.paper",
        )
        self.assertTrue(any("missing file" in e for e in errs), errs)

        # Bad face path (traversal / non-qml).
        m_bad_path = self._style_manifest()
        m_bad_path["widgetStyles"][0]["faces"]["dial"] = "../Clock.qml"
        _, errs = validate.validate_extracted(self._make_folder("bad-path", m_bad_path, faces), "alice.paper")
        self.assertTrue(any("relative .qml path" in e for e in errs), errs)

        # Too many styles (> 4).
        m_many = self._style_manifest()
        m_many["widgetStyles"] = [
            {"id": f"s{i}", "title": f"Style {i}", "faces": {"dial": "faces/Clock.qml"}} for i in range(5)
        ]
        _, errs = validate.validate_extracted(self._make_folder("too-many-styles", m_many, faces), "alice.paper")
        self.assertTrue(any("at most 4 styles" in e for e in errs), errs)

        # Duplicate style id.
        m_dup = self._style_manifest()
        m_dup["widgetStyles"].append({"id": "paper", "title": "Paper 2", "faces": {"dial": "faces/Clock.qml"}})
        _, errs = validate.validate_extracted(self._make_folder("dup-style", m_dup, faces), "alice.paper")
        self.assertTrue(any("unique id" in e for e in errs), errs)

        # Title over 24 chars.
        m_title = self._style_manifest()
        m_title["widgetStyles"][0]["title"] = "A" * 25
        _, errs = validate.validate_extracted(self._make_folder("long-title", m_title, faces), "alice.paper")
        self.assertTrue(any("1..24" in e for e in errs), errs)

        # variants / uses referencing a kind without a face.
        m_uses = self._style_manifest()
        m_uses["widgetStyles"][0]["uses"]["weather"] = ["sky"]
        _, errs = validate.validate_extracted(self._make_folder("bad-uses", m_uses, faces), "alice.paper")
        self.assertTrue(any("has no face" in e for e in errs), errs)

        # Choice title over 14 chars.
        m_choice = self._style_manifest()
        m_choice["widgetStyles"][0]["options"][0]["choices"][0]["title"] = "X" * 15
        _, errs = validate.validate_extracted(self._make_folder("long-choice", m_choice, faces), "alice.paper")
        self.assertTrue(any("1..14" in e for e in errs), errs)

        # Too few choices (< 2) and too many choices (> 4).
        m_few = self._style_manifest()
        m_few["widgetStyles"][0]["options"][0]["choices"] = [{"id": "only", "title": "Only"}]
        _, errs = validate.validate_extracted(self._make_folder("few-choices", m_few, faces), "alice.paper")
        self.assertTrue(any("2 to 4 choices" in e for e in errs), errs)

        m_many_c = self._style_manifest()
        m_many_c["widgetStyles"][0]["options"][0]["choices"] = [
            {"id": f"c{i}", "title": f"C{i}"} for i in range(5)
        ]
        _, errs = validate.validate_extracted(self._make_folder("many-choices", m_many_c, faces), "alice.paper")
        self.assertTrue(any("2 to 4 choices" in e for e in errs), errs)

        # Option kinds referencing a kind without a face.
        m_opt_kind = self._style_manifest()
        m_opt_kind["widgetStyles"][0]["options"][1]["kinds"] = ["weather"]
        _, errs = validate.validate_extracted(self._make_folder("bad-opt-kind", m_opt_kind, faces), "alice.paper")
        self.assertTrue(any("has a face for" in e for e in errs), errs)

        # A bar style needs both faces and its ink.
        m_bar = self._style_manifest()
        m_bar["widgetStyles"][0]["faces"] |= {"bar": "faces/Clock.qml", "notch": "faces/Clock.qml"}
        m_bar["widgetStyles"][0]["bar"] = {"ink": "#1f1d1c"}
        _, errs = validate.validate_extracted(self._make_folder("bar", m_bar, faces), "alice.paper")
        self.assertFalse([e for e in errs if "bar" in e], errs)
        del m_bar["widgetStyles"][0]["faces"]["notch"]
        _, errs = validate.validate_extracted(self._make_folder("bar-half", m_bar, faces), "alice.paper")
        self.assertTrue(any("'notch' face" in e for e in errs), errs)

        # Too many options (> 6).
        m_many_opts = self._style_manifest()
        m_many_opts["widgetStyles"][0]["options"] = [
            {
                "id": f"opt{i}",
                "title": f"Opt {i}",
                "choices": [{"id": "a", "title": "A"}, {"id": "b", "title": "B"}],
            }
            for i in range(7)
        ]
        _, errs = validate.validate_extracted(self._make_folder("many-opts", m_many_opts, faces), "alice.paper")
        self.assertTrue(any("at most 6 options" in e for e in errs), errs)


if __name__ == "__main__":
    unittest.main()
