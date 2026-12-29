# Dither-shell/plugins

Open-source plugin pointer registry for Arctic Shell.

## Layout
- `plugins/<owner>.<name>.json`: pointer files (`schema`, `id`, `repo`, `commit`). Never put QML or assets here.
- `revoked.json`: map of `<id>@<commit>` or `<id>` to revocation reason string.
- `keys/index.pub.pem`: ed25519 public key matching the `PLUGINS_SIGNING_KEY` secret in the `publish` environment.
- `tools/validate.py`: PR and `main` validator (ownership, OSI license, manifest checks including API 1.2 `widgetStyles`, typosquat check, PR report).
- `tools/build_index.py`: resolves pinned commits, emits `dist/index.json` (with `{id, title, kinds}` summaries for any `widgetStyles`), signs `dist/index.json.sig`.

## Checks
```bash
python3 -m unittest discover -s tools/tests -v
python3 tools/validate.py
```
