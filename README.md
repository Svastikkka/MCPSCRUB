# mcpscrub

**Other scanners tell you your MCP config is leaking keys. mcpscrub also fixes it, offline, wherever your client supports env-var references.**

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
mcpscrub 0.1.2 - scanned 1 file(s), 2 finding(s)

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
mcpscrub --home               # + global configs (Claude Desktop/Code, Cursor, VS Code, Copilot, Windsurf, Gemini, Codex)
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
Ignores placeholders like `${VAR}`, `${env:VAR}`, `<your-key>`, `op://...`, local dev database
URLs (`@localhost`, `@db`), Supabase demo/anon keys, Firebase web keys, AWS documented example keys,
SOPS-encrypted values (`ENC[...]`), and generic dev defaults in `.env.example` files.

## How common is this?

We scanned 297 public GitHub repos that commit an MCP client config, found through GitHub code search.
Only the default branch was scanned, and nothing was executed. **7 of them (2.4%; 95% CI 1.2–4.8%) had a
real-looking API key inside an MCP config.** Every finding was reviewed by hand. On that run mcpscrub's
precision was 93% (67 of 72 findings), and 8 of the 9 repos it flagged had a real leak. 22% of the real
findings were in configs `--fix` can rewrite; the rest were in `.env` files or in clients with no documented
`${VAR}` support. No keys were tested, and no repository names are published.

## How `--fix` decides the reference syntax

| Config | Written as | Source |
|---|---|---|
| `.mcp.json`, `~/.claude.json` (Claude Code; VS Code also reads a root `.mcp.json`) | `${VAR}` | [Claude Code MCP docs](https://code.claude.com/docs/en/mcp) |
| `.cursor/mcp.json`, `~/.cursor/mcp.json` (Cursor) | `${env:VAR}` | [Cursor MCP docs](https://cursor.com/docs/context/mcp) |
| `.vscode/mcp.json`, profile `mcp.json` (VS Code) | `${env:VAR}` | [VS Code MCP reference](https://code.visualstudio.com/docs/copilot/reference/mcp-configuration) |
| `~/.copilot/mcp-config.json` (VS Code / Copilot) | `${VAR}` | [VS Code MCP reference](https://code.visualstudio.com/docs/copilot/reference/mcp-configuration) |
| `~/.gemini/settings.json` (Gemini CLI) | `${VAR}` | [Gemini CLI configuration](https://geminicli.com/docs/reference/configuration) |
| `~/.config/devin/mcp_config.json` (Windsurf Cascade) | `${env:VAR}` | [Windsurf Cascade MCP docs](https://docs.devin.ai/windsurf/plugins/cascade/mcp) |
| Claude Desktop, `~/.codeium/windsurf/mcp_config.json`, Codex, others | **report only**: force with `--ref-style dollar` or `env` | no expansion documented |

Check that your client version expands variables before you rely on `--fix`.
Codex has no `${VAR}` expansion; use its `env_vars`, `bearer_token_env_var` or
`env_http_headers` fields instead ([Codex MCP docs](https://learn.chatgpt.com/docs/extend/mcp?surface=cli)).
Claude Code reads some credential variables (such as `ANTHROPIC_API_KEY`) as empty in a remote
server's `url` and `headers`, so in Claude Code configs `--fix` names those variables `MCPSCRUB_*`.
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
      - uses: svastikkka/mcpscrub@v0.1.2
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
| Main focus | Hard-coded secrets in MCP configs | Prompt injection, tool poisoning, toxic flows, supply chain |
| Auto-fix (`--fix`) | ✅ | — |
| `.env` files not gitignored | ✅ | — |
| Works offline, no account | ✅ | Needs a Snyk API token; shares server configs and tool info with Snyk (secrets redacted) |
| Starts the MCP servers it scans | Never | Yes, stdio servers, after asking (not in CI unless `--dangerously-run-mcp-servers`) |

Sources: [Agent Scan README](https://github.com/snyk/agent-scan),
[scanning docs](https://github.com/snyk/agent-scan/blob/main/docs/scanning.md),
[CLI reference](https://github.com/snyk/agent-scan/blob/main/docs/cli-reference.md).
Cisco's open-source (Apache-2.0) [mcp-scanner](https://github.com/cisco-ai-defense/mcp-scanner)
is another good option for tool-level threats.
Corrections welcome. Open an issue if this table is out of date.

## Tests

```bash
python -m unittest -v tests/test_mcpscrub.py
```

MIT © [Svastikkka](https://svastikkka.com)
