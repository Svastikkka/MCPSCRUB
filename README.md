# mcpscrub

**Other scanners tell you your MCP config is leaking keys. mcpscrub fixes it, in one command, offline.**

Most MCP setups paste API keys straight into `mcp.json`, `.cursor/mcp.json` or `~/.claude.json`.
Those files get committed, synced to dotfile repos and shared in screenshots.
`mcpscrub --fix` rewrites them to `${VAR}` references, moves the secrets to a gitignored
`chmod 600` file, and tells you which keys to rotate.

- **Fixes, not just flags.** Rewrites configs in place, keeping comments and formatting.
- **100% local.** No account, no token, no telemetry. Nothing leaves your machine.
- **Never executes anything.** It reads config files; it never starts the MCP servers it scans.
- **Zero dependencies.** One Python file. Read it before you run it; it reads your secrets.

```
$ mcpscrub
mcpscrub 0.1.0 - scanned 1 file(s), 2 finding(s)

CRITICAL .cursor/mcp.json:1  server=github  mcpServers.github.env.GITHUB_TOKEN
         GitHub token: ghp_…90 (44 chars)  [-> ${env:GITHUB_TOKEN}]
CRITICAL .cursor/mcp.json:2  server=db  mcpServers.db.args[0]
         Database URL with password: post…pp (48 chars)  [-> ${env:DB_DATABASE_URL}]

Risk score: 80/100 (grade F)
```

## Install

```bash
pip install mcpscrub          # or just copy mcpscrub.py, it has zero dependencies
```

## Use

```bash
mcpscrub                      # scan current repo
mcpscrub --home               # + global configs (Claude Desktop/Code, Cursor, VS Code, Windsurf, Gemini, Codex)
mcpscrub --dry-run            # preview the fix as a diff (secrets masked)
mcpscrub --fix                # rewrite to ${VAR} refs, move secrets to .env.mcpscrub (chmod 600, gitignored)
mcpscrub --format sarif -o mcpscrub.sarif
```

Exit code is `1` when a finding is at or above `--fail-on` (default `high`), so it works as a pre-commit hook or CI gate.

## What it checks

| Where | Examples |
|---|---|
| `env` blocks | `"GITHUB_TOKEN": "ghp_..."` |
| `args` | `--api-key sk-...`, `--token=...`, `API_KEY=...`, `postgres://user:pass@host` |
| `headers` | `Authorization: Bearer ...` |
| `url` | `?api_key=...`, `https://user:pass@...` |
| `.env` files | only if **not** gitignored, or real values in `.env.example` |

Detects Anthropic, OpenAI, GitHub, GitLab, AWS, Stripe, Slack, Google, Hugging Face, Notion,
Linear, JWTs, private keys, DB URLs, and high-entropy values under secret-like names.
Ignores placeholders like `${VAR}`, `${env:VAR}`, `<your-key>`, `op://...`.

## How `--fix` decides the reference syntax

| Config | Written as |
|---|---|
| `.mcp.json`, `~/.claude.json` (Claude Code) | `${VAR}` |
| `.cursor/mcp.json`, `.vscode/mcp.json` | `${env:VAR}` |
| Claude Desktop, Windsurf, Codex, others | **report only**: force with `--ref-style dollar` or `env` |

Check that your client version expands variables before you rely on `--fix`.
The file's formatting and comments are kept, and the result is re-parsed before anything is written.

**Always rotate keys that were committed.** Removing them from the file doesn't remove them from git history.

## GitHub Action

```yaml
# .github/workflows/mcpscrub.yml
name: mcpscrub
on: [push, pull_request]
permissions:
  contents: read
  security-events: write
jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: svastikkka/mcpscrub@v0.1.0
        with:
          fail-on: high
```

## pre-commit

```yaml
- repo: local
  hooks:
    - id: mcpscrub
      name: mcpscrub
      entry: mcpscrub
      language: system
      pass_filenames: false
```

## How it compares

mcpscrub does one job: get secrets out of agent configs. For broader MCP security, use it
alongside these. They do different things.

| | mcpscrub | [Snyk Agent Scan](https://github.com/snyk/agent-scan) |
|---|---|---|
| Main focus | Hard-coded secrets | Tool poisoning, prompt injection, supply chain |
| Auto-fix (`--fix`) | ✅ | — |
| `.env` files not gitignored | ✅ | — |
| Works offline, no account | ✅ | Needs a Snyk token; sends tool descriptions to its API |
| Starts the MCP servers it scans | Never | Yes, to collect tool descriptions |

Cisco's open-source mcp-scanner is another good option for tool-level threats.
Corrections welcome. Open an issue if this table is out of date.

## Tests

```bash
python -m unittest -v tests/test_mcpscrub.py
```

MIT © [Svastikkka](https://svastikkka.com)
