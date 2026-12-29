# Arctic Plugins Registry (`Dither-shell/plugins`)

The official open-source plugin pointer registry for **Arctic Shell**.

This repository does **not** host plugin source code. Every plugin lives in its author's own public GitHub repository; this repo stores small JSON pointers pinned to exact 40-character Git commit SHAs and publishes a signed `index.json` on the `index` branch.

## Submit a plugin

1. Make sure your plugin repo is **public** on GitHub, carries an **OSI-approved license**, and passes:
   ```bash
   python3 /path/to/Arctic-shell/scripts/plugins-io.py check /path/to/your-plugin
   ```
2. Add `plugins/<your-github-login>.<plugin-name>.json`:
   ```json
   {
     "schema": 1,
     "id": "yourlogin.my-plugin",
     "repo": "https://github.com/yourlogin/my-plugin",
     "commit": "0123456789abcdef0123456789abcdef01234567"
   }
   ```
3. Open a pull request. CI verifies ownership, license, manifest schema (including API 1.2 `widgetStyles`; `entry` may be empty when a plugin provides styles), size, and pinned commit integrity, and posts a review report.

## Release an update

Open a PR updating only `"commit"` in `plugins/<owner>.<name>.json`. CI comments with the GitHub compare link and any newly declared capabilities. Users always update manually inside **Settings → Plugins**.

## Revoking a compromised commit

Maintainers add `"<id>@<commit>": "Reason"` (or `"<id>": "Reason"`) to `revoked.json` on `main`. The next publish immediately signs the updated revocation list so Arctic blocks installs and warns existing users.

## First-time setup (maintainers)

Generate the ed25519 signing keypair once:
```bash
openssl genpkey -algorithm ED25519 -out plugins-index.priv.pem
openssl pkey -in plugins-index.priv.pem -pubout -out keys/index.pub.pem
```
1. Store `plugins-index.priv.pem` as the `PLUGINS_SIGNING_KEY` secret in the GitHub `publish` environment (restricted to `main`), then delete the local private key file.
2. Copy `keys/index.pub.pem` into `Arctic-shell/keys/plugins-index.pub.pem`.
