# dsh-go-browse-use-skill

A browser bridge for your **phone**, delivered as an **agent skill + CLI**: the bridge lives only while a command runs — connect on demand, release the port when done. The browser extension is untouched.

Works with any agent (Claude Code, Codex, dsh, …). The original DSH plugin form is kept under `plugin/`, the extension under `extensions/`.

[中文](README.md)

## Components

A browser extension (already on Firefox / Chromium stores) plus the bridge core and skill assets in this repo:

| Part | Location | Notes |
|---|---|---|
| Browser extension | `extensions/` (install from Firefox/Edge stores) | Executes commands in the phone's browser and reports results. **Not modified** |
| Bridge core | `skill/bridge.cjs` (byte-identical to the one inside the plugin tgz) | HTTP service on port 8790: pairing tokens, command queue, redacted results |
| Skill delivery | `skill/` | Load on demand by any agent; one CLI invocation per command, bridge created and torn down with it |
| DSH plugin form | `plugin/dsh-go-browse-use-1.13.0.tgz` | The original form: in-engine persistent bridge + `browser` tool + panel |

## How it works

The extension and bridge speak a long-polling protocol:

```
Agent ──stdio──> skill/cli.js ──HTTP──> bridge:8790 <──poll── phone browser extension
```

- Install the extension once and pair it (a 6-digit code exchanged for a token, no auth needed)
- The extension polls the bridge for commands; the bridge hands results back after redaction (cookies return metadata only, >2KB content spilled to disk)
- Tokens expire and reconnect automatically — pairing is only needed once

## Skill usage

For Claude Code:

```bash
mkdir -p ~/.claude/skills/dsh-go-browse-use && cp -r skill/* ~/.claude/skills/dsh-go-browse-use/
```

For Codex and other agents: treat `skill/SKILL.md` as the manual and `skill/cli.js` as the tool. Overridable via `BB_PORT` / `BB_DATA_DIR`.

```bash
node ~/.claude/skills/dsh-go-browse-use/cli.js '{"action":"status"}'
node ~/.claude/skills/dsh-go-browse-use/cli.js '{"action":"goto","url":"https://...","waitUntil":"load"}'
node ~/.claude/skills/dsh-go-browse-use/cli.js '{"action":"off"}'          # close the bridge, release the port
```

The first command auto-starts a persistent keeper holding the bridge (TTL defaults to 12h, `keep --ttl=30m` overrides); every later command hits the hot bridge instantly — the extension's long poll never drops, matching the DSH plugin's stable connection. `off` closes it. Actions, arguments, wake-on-suspend and navigation probe match the DSH plugin form exactly.

## Security

- Cookie values never leave the bridge process (spilled to disk with mode `0600`; only metadata returns)
- Page bodies over 2KB go to disk with a summary path instead of the context (`file=true` forces full spill)
- Non-extension origins (moz/chrome-extension://) are rejected outright — web pages can't reach the bridge
- eval/raw — anything that could bypass redaction — is treated as ask-every-time by design

## License

MIT. See [LICENSE](LICENSE).
