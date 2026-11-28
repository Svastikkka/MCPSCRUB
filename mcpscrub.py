#!/usr/bin/env python3
"""
mcpscrub - find and fix hard-coded secrets in MCP / AI-agent configs.

Scans Claude Code (.mcp.json, ~/.claude.json), Claude Desktop, Cursor, VS Code,
Windsurf, Cline, Gemini CLI and Codex (config.toml) MCP configurations, plus
.env files that are not gitignored, for API keys, tokens and passwords.

  mcpscrub                      # scan current directory
  mcpscrub --home               # also scan your global agent configs
  mcpscrub --dry-run            # preview fixes (secrets masked)
  mcpscrub --fix                # move secrets to .env.mcpscrub, use ${VAR} refs
  mcpscrub --format sarif -o mcpscrub.sarif   # for GitHub code scanning

Zero dependencies. Python 3.9+ (TOML scanning needs 3.11+).
"""
from __future__ import annotations

import argparse
import difflib
import json
import math
import os
import re
import subprocess
import sys
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Iterator
from urllib.parse import parse_qsl, urlsplit

__version__ = "0.1.2"

ENV_FILE_NAME = ".env.mcpscrub"
MAX_FILE_BYTES = 2 * 1024 * 1024
SEVERITY_ORDER = {"low": 1, "medium": 2, "high": 3, "critical": 4}
SCORE_WEIGHTS = {"critical": 40, "high": 20, "medium": 8, "low": 3}

SKIP_DIRS = {
    ".git", "node_modules", ".venv", "venv", "env", "__pycache__", "dist",
    "build", ".tox", ".mypy_cache", ".pytest_cache", ".next", "target", ".idea",
}
MCP_FILE_NAMES = {
    "mcp.json", ".mcp.json", "claude_desktop_config.json", "mcp_config.json",
    "cline_mcp_settings.json", "mcp_settings.json", ".claude.json", "mcp-config.json",
}
SERVER_CONTAINERS = ("mcpServers", "servers", "mcp_servers", "context_servers")
SERVER_HINT_KEYS = {
    "command", "url", "args", "env", "type", "serverUrl", "httpUrl",
    "headers", "transport",
}
ENV_PARENT_KEYS = {"env", "environment", "envs", "env_vars"}
RULE_ENV_SUFFIX = {
    "anthropic_key": "ANTHROPIC_API_KEY", "openai_key": "OPENAI_API_KEY",
    "github_token": "GITHUB_TOKEN", "gitlab_token": "GITLAB_TOKEN",
    "aws_access_key": "AWS_ACCESS_KEY_ID", "stripe_live": "STRIPE_KEY",
    "stripe_test": "STRIPE_TEST_KEY", "db_url": "DATABASE_URL",
    "slack_token": "SLACK_TOKEN", "google_api_key": "GOOGLE_API_KEY",
    "huggingface_token": "HF_TOKEN", "notion_token": "NOTION_TOKEN",
    "linear_key": "LINEAR_API_KEY", "jwt": "JWT", "url_password": "PASSWORD",
    "db_url_local": "DATABASE_URL",
}

# Order matters: more specific patterns first (sk-ant- before sk-).
KNOWN_PATTERNS = [
    ("anthropic_key", "Anthropic API key", r"(?<![A-Za-z0-9])sk-ant-[A-Za-z0-9_\-]{20,}", "critical"),
    ("openai_key", "OpenAI-style API key (sk-)", r"(?<![A-Za-z0-9])sk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_\-]{20,}", "critical"),
    ("github_token", "GitHub token", r"(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{22,}", "critical"),
    ("gitlab_token", "GitLab token", r"glpat-[A-Za-z0-9_\-]{20,}", "critical"),
    ("aws_access_key", "AWS access key ID", r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b", "critical"),
    ("stripe_live", "Stripe live key", r"(?:sk|rk)_live_[A-Za-z0-9]{20,}", "critical"),
    ("private_key", "Private key", r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |ENCRYPTED )?PRIVATE KEY-----(?:\\n|\s)*[A-Za-z0-9+/=]{40,}", "critical"),
    ("db_url", "Database URL with password", r"(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|rediss|amqp)(?:\+[a-z0-9]+)?://[^:\s/@]+:[^@\s/]+@", "critical"),
    ("slack_token", "Slack token", r"xox[abprs]-[A-Za-z0-9\-]{10,}", "high"),
    ("google_api_key", "Google API key", r"AIza[0-9A-Za-z_\-]{35}", "high"),
    ("huggingface_token", "Hugging Face token", r"hf_[A-Za-z0-9]{30,}", "high"),
    ("notion_token", "Notion token", r"(?:secret_|ntn_)[A-Za-z0-9]{40,}", "high"),
    ("linear_key", "Linear API key", r"lin_api_[A-Za-z0-9]{30,}", "high"),
    ("jwt", "JSON Web Token", r"eyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}", "high"),
    ("stripe_test", "Stripe test key", r"(?:sk|rk)_test_[A-Za-z0-9]{20,}", "medium"),
]
COMPILED_PATTERNS = [(rid, name, re.compile(rx), sev) for rid, name, rx, sev in KNOWN_PATTERNS]

SENSITIVE_NAME = re.compile(
    r"(api[_\-]?key|apikey|token|secret|passw(?:or)?d|pwd|credential|private[_\-]?key|"
    r"access[_\-]?key|auth(?:orization)?(?!or)|bearer|session|cookie)",
    re.I,
)
NON_SECRET_NAME = re.compile(
    r"(_url$|_uri$|url$|_endpoint|_host$|_path$|_file$|_dir$|_type$|_mode$|_name$|"
    r"_id$|expir|_ttl$|_timeout$|_len(gth)?$|_scope|_method$|_provider$|max_tokens|_tokens$|token_limit|"
    r"_domain$|_realm$|_issuer$|_audience$|_region$|_limit$|_count$|_size$|_port$|_version$|_enabled$|_email$)",
    re.I,
)
PLACEHOLDER = re.compile(
    r"^\s*$|\$\{|\{\{.*\}\}|^<.*>$|^\$[A-Za-z_][A-Za-z0-9_]*$|^your|your[_\-\s]|xxx|changeme|"
    r"change[_\-]me|example|placeholder|replace|^insert|^enter[_\-\s]|^put[_\-\s]|^set[_\-\s]|"
    r"^generate|^todo|^tbd|^fill|dummy|fake|not[_\-]?real|redacted|\*{3,}|\.\.\.|…|^op://|"
    r"^vault:|^env:|^secret:|^\$\(|^ENC\[|^(none|null|true|false|undefined)$",
    re.I,
)
# Common dev defaults: not leaked secrets (e.g. POSTGRES_PASSWORD=postgres in an example file).
DEFAULT_WORDS = {
    "master", "postgres", "password", "admin", "root", "secret", "test", "default", "guest",
    "user", "changeit", "development", "dev", "local", "mysql", "redis", "minio", "minioadmin",
    "pass", "pw", "pwd", "postgres", "username",
}
# Values that read like words, demos or the variable's own name - real random secrets don't.
LOOKS_FAKE = re.compile(
    r"(secret|passw|token|api[_\-]?key|apikey|private|access[_\-]?key|fake|not[_\-]?real|sandbox|"
    r"sample|anything|abc123|xyz|123456|^test|demo|local[_\-]?dev|(?:^|[_\-])stag(?:e|ing)[_\-]|wJalrXUtnFEMI)",
    re.I,
)
LOCAL_HOSTS = {"localhost", "127.0.0.1", "0.0.0.0", "::1", "host", "db", "database", "postgres",
               "postgresql", "mysql", "redis", "mongo", "mongodb", "rabbitmq", "server", "hostname"}


def decodes_to_words(value: str) -> bool:
    """base64 that decodes to readable text with dev words (e.g. 'authbox-local-dev-key')."""
    import base64
    import binascii
    if len(value) < 16 or not re.fullmatch(r"[A-Za-z0-9+/=_\-]+", value):
        return False
    try:
        raw = base64.b64decode(value + "=" * (-len(value) % 4), altchars=b"-_", validate=False)
        text = raw.decode("ascii")
    except (binascii.Error, UnicodeDecodeError, ValueError):
        return False
    return text.isprintable() and bool(re.search(r"(local|dev|test|example|demo|sample|key)", text, re.I))


PHRASE = re.compile(r"[a-z]+(?:[-_][a-z]+)+")
ENV_NAME_VALUE = re.compile(r"[A-Z][A-Z0-9]{0,15}(?:_[A-Z0-9]{1,15})+")
LEET = str.maketrans("013457@$", "oieastas")
NON_ENV_EXT = re.compile(r"\.(html?|md|txt|js|mjs|cjs|ts|py|json|ya?ml|php|rb|go|java|sh)$", re.I)


def looks_fake(value: str) -> bool:
    return bool(LOOKS_FAKE.search(value)) or bool(PHRASE.fullmatch(value)) or decodes_to_words(value)


def is_default(value: str) -> bool:
    w = value.lower()
    return (w in DEFAULT_WORDS or w.rstrip("0123456789!@#$") in DEFAULT_WORDS
            or w.translate(LEET) in DEFAULT_WORDS)


def is_local_host(host: str) -> bool:
    host = host.lower()
    return host in LOCAL_HOSTS or host.endswith((".local", ".localhost"))


def jwt_claims(token: str) -> dict:
    import base64
    try:
        payload = token.split(".")[1]
        data = json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
    except (IndexError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}
# Short values only count as secrets under strongly secret-like names (not just "auth").
STRONG_SECRET_NAME = re.compile(r"(passw|pwd|secret|token|api[_\-]?key|apikey|private[_\-]?key|access[_\-]?key)", re.I)
PATH_LIKE = re.compile(r"^(/|~|\./|\.\./|[A-Za-z]:\\)|\.(json|pem|key|p12|crt|txt|ya?ml|toml)$", re.I)


# ----------------------------------------------------------------------------
# Data model
# ----------------------------------------------------------------------------
@dataclass
class Finding:
    file: str
    line: int
    server: str
    location: str
    key: str
    rule_id: str
    rule: str
    severity: str
    masked: str
    length: int
    fixable: bool
    env_var: str | None = None
    reference: str | None = None
    note: str = ""
    secret: str = field(default="", repr=False)
    whole_value: bool = field(default=False, repr=False)
    path: Path | None = field(default=None, repr=False)

    def public(self) -> dict[str, Any]:
        data = asdict(self)
        for private in ("secret", "whole_value", "path"):
            data.pop(private, None)
        return data


# ----------------------------------------------------------------------------
# Helpers
# ----------------------------------------------------------------------------
def entropy(value: str) -> float:
    if not value:
        return 0.0
    counts: dict[str, int] = {}
    for ch in value:
        counts[ch] = counts.get(ch, 0) + 1
    n = len(value)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def is_placeholder(value: str) -> bool:
    v = value.strip()
    if PLACEHOLDER.search(v):
        return True
    return len(set(v)) <= 2  # e.g. "xxxxxxxx", "00000000"


def mask(secret: str) -> str:
    if len(secret) <= 8:
        return "*" * len(secret)
    return f"{secret[:4]}…{secret[-2:]}"


def strip_jsonc(text: str) -> str:
    """Remove // and /* */ comments and trailing commas (VS Code / Cursor allow JSONC)."""
    out: list[str] = []
    i, n, in_str = 0, len(text), False
    while i < n:
        c = text[i]
        if in_str:
            out.append(c)
            if c == "\\" and i + 1 < n:
                out.append(text[i + 1])
                i += 2
                continue
            if c == '"':
                in_str = False
            i += 1
            continue
        if c == '"':
            in_str = True
            out.append(c)
            i += 1
            continue
        if c == "/" and i + 1 < n and text[i + 1] == "/":
            j = text.find("\n", i)
            i = n if j == -1 else j
            continue
        if c == "/" and i + 1 < n and text[i + 1] == "*":
            j = text.find("*/", i + 2)
            i = n if j == -1 else j + 2
            continue
        out.append(c)
        i += 1
    return re.sub(r",(\s*[}\]])", r"\1", "".join(out))


def read_text(path: Path) -> str:
    with open(path, "r", encoding="utf-8", errors="replace", newline="") as fh:
        return fh.read()


def atomic_write(path: Path, text: str, mode: int | None = None) -> None:
    tmp = path.with_name(path.name + ".mcpscrub.tmp")
    if mode is None:
        mode = path.stat().st_mode & 0o777 if path.exists() else 0o644
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
    with os.fdopen(fd, "w", encoding="utf-8", newline="") as fh:
        fh.write(text)
    os.chmod(tmp, mode)
    os.replace(tmp, path)


def git(path_dir: Path, *args: str) -> subprocess.CompletedProcess | None:
    try:
        return subprocess.run(
            ["git", "-C", str(path_dir), *args], capture_output=True, text=True, timeout=5
        )
    except (OSError, subprocess.SubprocessError):
        return None


def git_ignored(path: Path) -> bool | None:
    """True = ignored, False = in a repo and NOT ignored, None = not a git repo."""
    r = git(path.parent, "check-ignore", "-q", path.name)
    if r is None or r.returncode not in (0, 1):
        return None
    return r.returncode == 0


def git_tracked(path: Path) -> bool:
    r = git(path.parent, "ls-files", "--error-unmatch", path.name)
    return bool(r and r.returncode == 0)


def display_path(path: Path) -> str:
    try:
        return str(path.resolve().relative_to(Path.cwd().resolve()))
    except ValueError:
        return str(path)


def find_line(text: str, needle: str) -> int:
    if not needle:
        return 1
    idx = text.find(needle)
    return text.count("\n", 0, idx) + 1 if idx >= 0 else 1


def json_escape(value: str) -> str:
    return json.dumps(value, ensure_ascii=False)[1:-1]


# ----------------------------------------------------------------------------
# Classification
# ----------------------------------------------------------------------------
def match_known(value: str) -> tuple[str, str, str, str] | None:
    for rid, name, rx, sev in COMPILED_PATTERNS:
        m = rx.search(value)
        if m:
            return rid, name, sev, m.group(0)
    return None


def classify(name: str | None, value: str) -> tuple[str, str, str, str] | None:
    """Return (rule_id, rule_name, severity, secret_substring) or None."""
    if not isinstance(value, str) or not value.strip():
        return None
    v = value.strip()

    known = match_known(v)
    if known:
        rid, rname, sev, secret = known
        if rid == "db_url":
            parts = urlsplit(v)
            pw = parts.password or ""
            if is_placeholder(pw) or is_default(pw) or looks_fake(pw) or is_local_host(parts.hostname or ""):
                return None
            secret = v  # replace the whole connection string
        if rid == "aws_access_key" and secret.startswith("AKIAIOSFODNN7"):
            return None  # AWS's documented example key and variants of it
        if rid == "google_api_key" and name and "firebase" in name.lower():
            return None  # Firebase web API keys are public identifiers
        if rid == "jwt":
            claims = jwt_claims(secret)
            if claims.get("iss") == "supabase-demo" or claims.get("role") == "anon":
                return None  # Supabase local demo keys / public anon keys
        if is_placeholder(secret) or (rid in ("openai_key", "anthropic_key") and looks_fake(secret[8:])):
            return None
        return rid, rname, sev, secret

    if re.match(r"^[a-z][a-z0-9+.\-]*://", v, re.I):
        parts = urlsplit(v)
        pw = parts.password or ""
        if (pw and not is_placeholder(pw) and not is_default(pw) and not looks_fake(pw)
                and not is_local_host(parts.hostname or "")):
            return "url_password", "Password in URL", "high", pw
        for qk, qv in parse_qsl(parts.query):
            if (SENSITIVE_NAME.search(qk) and len(qv) >= 8 and not is_placeholder(qv)
                    and not is_default(qv) and not is_local_host(parts.hostname or "")):
                return "url_query_secret", f"Secret in URL query ({qk})", "high", qv
        return None

    m = re.match(r"^(bearer|basic|token|apikey)\s+(\S+)$", v, re.I)
    if m:
        secret = m.group(2)
        if is_placeholder(secret) or len(secret) < 8:
            return None
        return "auth_header", "Credential in auth header", "high", secret

    if name and SENSITIVE_NAME.search(name) and not NON_SECRET_NAME.search(name):
        if (is_placeholder(v) or PATH_LIKE.search(v) or is_default(v) or looks_fake(v)
                or ENV_NAME_VALUE.fullmatch(v) or not v.isascii()):
            return None
        if len(v) >= 16 and entropy(v) >= 3.0 and " " not in v:
            return "generic_secret", f"Hard-coded secret ({name})", "high", v
        if len(v) >= 6 and " " not in v and STRONG_SECRET_NAME.search(name):
            return "generic_weak", f"Possible secret ({name})", "medium", v
    return None


def split_arg(item: str, prev: str | None) -> tuple[str | None, str]:
    """Infer a 'name' for CLI args: --api-key=X, --token X, API_KEY=X (docker -e)."""
    if item.startswith("-") and "=" in item:
        flag, val = item.split("=", 1)
        return flag.lstrip("-"), val
    m = re.match(r"^([A-Za-z_][A-Za-z0-9_]*)=(.*)$", item)
    if m:
        return m.group(1), m.group(2)
    if prev and prev.startswith("-") and "=" not in prev:
        return prev.lstrip("-"), item
    return None, item


# ----------------------------------------------------------------------------
# Config walking
# ----------------------------------------------------------------------------
def iter_servers(data: Any, path: tuple = ()) -> Iterator[tuple[tuple, str, dict]]:
    if isinstance(data, dict):
        for k, v in data.items():
            if k in SERVER_CONTAINERS and isinstance(v, dict):
                for name, conf in v.items():
                    if isinstance(conf, dict) and SERVER_HINT_KEYS & set(conf.keys()):
                        yield path + (k, name), str(name), conf
            elif isinstance(v, (dict, list)):
                yield from iter_servers(v, path + (k,))
    elif isinstance(data, list):
        for i, item in enumerate(data):
            yield from iter_servers(item, path + (i,))


def walk_server(obj: Any, jpath: list, server: str, out: list) -> None:
    if isinstance(obj, dict):
        for k, v in obj.items():
            p = jpath + [k]
            if isinstance(v, str):
                hit = classify(str(k), v)
                if hit:
                    out.append((p, server, str(k), v, hit))
            else:
                walk_server(v, p, server, out)
    elif isinstance(obj, list):
        prev: str | None = None
        for i, item in enumerate(obj):
            p = jpath + [i]
            if isinstance(item, str):
                name, val = split_arg(item, prev)
                hit = classify(name, val)
                if hit:
                    out.append((p, server, name or f"arg[{i}]", item, hit))
                prev = item
            else:
                walk_server(item, p, server, out)
                prev = None


def format_location(parts: list) -> str:
    s = ""
    for p in parts:
        s += f"[{p}]" if isinstance(p, int) else (f".{p}" if s else str(p))
    return s


def ref_style_for(path: Path, override: str) -> str | None:
    if override == "dollar":
        return "${{{}}}"
    if override == "env":
        return "${{env:{}}}"
    parts = {p.lower() for p in path.parts}
    name = path.name.lower()
    if ".cursor" in parts or ".vscode" in parts:
        return "${{env:{}}}"
    if name == "mcp.json" and "user" in parts and "code" in parts:
        return "${{env:{}}}"  # VS Code user-level mcp.json
    if name in (".mcp.json", ".claude.json"):
        return "${{{}}}"  # Claude Code (and VS Code portable .mcp.json) expand ${VAR}
    if name == "mcp-config.json" and ".copilot" in parts:
        return "${{{}}}"  # VS Code / Copilot portable user config
    if name == "settings.json" and ".gemini" in parts:
        return "${{{}}}"  # Gemini CLI expands $VAR / ${VAR} in settings.json
    if name == "mcp_config.json" and "devin" in parts:
        return "${{env:{}}}"  # Windsurf Cascade Cortex-managed config
    return None  # client not known to expand variables -> report only


def sanitize_env(name: str) -> str:
    s = re.sub(r"[^A-Za-z0-9]+", "_", name).strip("_").upper()
    if not s or s[0].isdigit():
        s = "MCP_" + s
    return s


# ----------------------------------------------------------------------------
# Scanners
# ----------------------------------------------------------------------------
def scan_config(path: Path, text: str, kind: str, ref_override: str) -> list[Finding]:
    try:
        if kind == "toml":
            try:
                import tomllib  # type: ignore
            except ImportError:
                print(f"warning: {display_path(path)}: TOML needs Python 3.11+, skipped", file=sys.stderr)
                return []
            data = tomllib.loads(text)
        else:
            data = json.loads(strip_jsonc(text))
    except Exception as exc:  # noqa: BLE001
        print(f"warning: {display_path(path)}: could not parse ({exc})", file=sys.stderr)
        return []

    raw: list = []
    for spath, server, conf in iter_servers(data):
        walk_server(conf, list(spath), server, raw)
    if not raw:
        return []

    style = ref_style_for(path, ref_override)
    tracked = git_tracked(path)
    ignored = git_ignored(path)
    note = ""
    if tracked:
        note = "file is committed to git - rotate this key"
    elif ignored is False:
        note = "file is not gitignored"

    # Claude Code reads some credential variables as empty in a remote server's url/headers,
    # so secrets used there get a prefixed name that is never one of those credentials.
    claude_code = path.name.lower() in (".mcp.json", ".claude.json")
    remote_secrets = {
        hit[3] for jpath, _server, key, _value, hit in raw
        if claude_code and (key == "url" or (len(jpath) >= 2 and jpath[-2] == "headers"))
    }

    findings: list[Finding] = []
    names_by_secret: dict[str, str] = {}
    used_names: set[str] = set()
    for jpath, server, key, value, (rid, rname, sev, secret) in raw:
        parent = jpath[-2] if len(jpath) >= 2 else None
        if secret in names_by_secret:
            env_var = names_by_secret[secret]
        else:
            if parent in ENV_PARENT_KEYS:
                base = key
            elif key.startswith("arg["):
                base = f"{server}_{RULE_ENV_SUFFIX.get(rid, 'SECRET')}"
            else:
                base = f"{server}_{key}"
            if secret in remote_secrets:
                base = f"MCPSCRUB_{base}"
            env_var = candidate = sanitize_env(base)
            n = 2
            while env_var in used_names:
                env_var = f"{candidate}_{n}"
                n += 1
            used_names.add(env_var)
            names_by_secret[secret] = env_var
        escaped = secret if kind == "toml" else json_escape(secret)
        findings.append(
            Finding(
                file=display_path(path),
                line=find_line(text, escaped),
                server=server,
                location=format_location(jpath),
                key=key,
                rule_id=rid,
                rule=rname,
                severity=sev,
                masked=mask(secret),
                length=len(secret),
                fixable=style is not None and escaped in text,
                env_var=env_var,
                reference=style.format(env_var) if style else None,
                note=note if style else (note + "; " if note else "") + "client may not expand ${VAR}: use --ref-style to force",
                secret=secret,
                whole_value=(secret == value.strip()),
                path=path,
            )
        )
    return findings


def parse_dotenv_value(raw: str) -> str:
    """Handle quotes and inline comments: KEY="" # note  /  KEY=abc # note."""
    v = raw.strip()
    if v[:1] in ("'", '"'):
        end = v.find(v[0], 1)
        return v[1:end] if end != -1 else v[1:]
    m = re.search(r"\s+#", v)
    return v[: m.start()] if m else v


def scan_dotenv(path: Path, text: str) -> list[Finding]:
    is_template = bool(re.search(r"\.(example|sample|template|dist)(\.|$)", path.name, re.I))
    ignored = git_ignored(path)
    if not is_template and ignored is not False:
        return []  # gitignored or not in a repo: that's where secrets belong
    findings: list[Finding] = []
    for lineno, line in enumerate(text.splitlines(), 1):
        s = line.strip()
        if not s or s.startswith("#") or "=" not in s:
            continue
        if s.startswith("export "):
            s = s[7:]
        k, v = s.split("=", 1)
        k, v = k.strip(), parse_dotenv_value(v)
        hit = classify(k, v)
        if not hit:
            continue
        rid, rname, sev, secret = hit
        if is_template and rid.startswith("generic"):
            continue  # templates ship dev defaults; only provider-format keys count there
        if is_template:
            if sev != "low":
                sev = "critical" if not rid.startswith("generic") else "high"
            note = "real-looking secret in a template file that is meant to be shared"
        else:
            if sev != "low":
                sev = "critical" if git_tracked(path) else max(sev, "high", key=SEVERITY_ORDER.get)
            note = "add to .gitignore" + (" and run: git rm --cached " + path.name if git_tracked(path) else "")
        findings.append(
            Finding(
                file=display_path(path), line=lineno, server="(dotenv)", location=k, key=k,
                rule_id=rid, rule=rname, severity=sev, masked=mask(secret), length=len(secret),
                fixable=False, note=note, secret=secret, path=path,
            )
        )
    return findings


def scan_file(path: Path, ref_override: str) -> list[Finding]:
    try:
        if path.stat().st_size > MAX_FILE_BYTES:
            return []
        text = read_text(path)
    except OSError as exc:
        print(f"warning: {path}: {exc}", file=sys.stderr)
        return []
    low = path.name.lower()
    if low == ".env" or (low.startswith(".env.") and not NON_ENV_EXT.search(low)):
        if low == ENV_FILE_NAME:
            return []  # our own output file
        return scan_dotenv(path, text)
    if low.endswith(".toml"):
        return scan_config(path, text, "toml", ref_override) if "mcp_servers" in text else []
    if low.endswith(".json"):
        if low in MCP_FILE_NAMES or any(f'"{c}"' in text for c in SERVER_CONTAINERS):
            return scan_config(path, text, "json", ref_override)
    return []


def discover(root: Path) -> Iterator[Path]:
    if root.is_file():
        yield root
        return
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for fn in filenames:
            low = fn.lower()
            if low.endswith((".json", ".toml")) or low == ".env" or low.startswith(".env."):
                yield Path(dirpath) / fn


def home_locations() -> list[Path]:
    h = Path.home()
    xdg = Path(os.environ.get("XDG_CONFIG_HOME") or h / ".config")
    copilot = Path(os.environ.get("COPILOT_HOME") or h / ".copilot")
    candidates = [
        h / ".cursor" / "mcp.json",
        h / ".claude.json",
        copilot / "mcp-config.json",
        xdg / "devin" / "mcp_config.json",
        h / ".codeium" / "windsurf" / "mcp_config.json",
        h / ".codeium" / "windsurf-next" / "mcp_config.json",
        h / ".gemini" / "settings.json",
        h / ".codex" / "config.toml",
        h / "Library" / "Application Support" / "Claude" / "claude_desktop_config.json",
        h / ".config" / "Claude" / "claude_desktop_config.json",
        h / "Library" / "Application Support" / "Code" / "User" / "mcp.json",
        h / ".config" / "Code" / "User" / "mcp.json",
    ]
    appdata = os.environ.get("APPDATA")
    if appdata:
        candidates += [
            Path(appdata) / "Claude" / "claude_desktop_config.json",
            Path(appdata) / "Code" / "User" / "mcp.json",
            Path(appdata) / "devin" / "mcp_config.json",
        ]
    return [p for p in candidates if p.is_file()]


# ----------------------------------------------------------------------------
# Fixing
# ----------------------------------------------------------------------------
def quote_env(value: str) -> str:
    return "'" + value.replace("'", "'\"'\"'") + "'"


def write_env_file(directory: Path, secrets: dict[str, str]) -> Path:
    env_path = directory / ENV_FILE_NAME
    existing: dict[str, str] = {}
    if env_path.exists():
        for line in read_text(env_path).splitlines():
            if "=" in line and not line.lstrip().startswith("#"):
                k, v = line.split("=", 1)
                existing[k.strip()] = v
    for k, v in secrets.items():
        existing[k] = quote_env(v)
    body = (
        "# Generated by mcpscrub. DO NOT COMMIT.\n"
        "# Load before starting your agent:  set -a; . ./" + ENV_FILE_NAME + "; set +a\n"
        + "".join(f"{k}={v}\n" for k, v in sorted(existing.items()))
    )
    atomic_write(env_path, body, mode=0o600)
    ensure_gitignored(env_path)
    return env_path


def ensure_gitignored(path: Path) -> None:
    if git_ignored(path) is not False:
        return
    r = git(path.parent, "rev-parse", "--show-toplevel")
    if not r or r.returncode != 0:
        return
    gi = Path(r.stdout.strip()) / ".gitignore"
    current = read_text(gi) if gi.exists() else ""
    if ENV_FILE_NAME not in current.splitlines():
        sep = "" if current.endswith("\n") or not current else "\n"
        atomic_write(gi, current + sep + ENV_FILE_NAME + "\n")
        print(f"  added {ENV_FILE_NAME} to {display_path(gi)}", file=sys.stderr)


def apply_fixes(findings: list[Finding], dry_run: bool, write_env: bool) -> int:
    by_file: dict[Path, list[Finding]] = {}
    for f in findings:
        if f.fixable and f.path is not None:
            by_file.setdefault(f.path, []).append(f)
    if not by_file:
        print("\nNothing auto-fixable. See notes above for manual steps.", file=sys.stderr)
        return 0

    fixed = 0
    env_paths: list[str] = []
    for path, items in by_file.items():
        original = read_text(path)
        is_toml = path.suffix.lower() == ".toml"
        new = original
        env_values: dict[str, str] = {}
        for f in items:
            esc = f.secret if is_toml else json_escape(f.secret)
            ref = f.reference or ""
            if f.whole_value:
                new = new.replace(f'"{esc}"', f'"{ref}"')
            else:
                new = new.replace(esc, ref)
            env_values[f.env_var or ""] = f.secret

        if not is_toml:
            try:
                json.loads(strip_jsonc(new))
            except ValueError as exc:
                print(f"  skip {display_path(path)}: fix would break JSON ({exc})", file=sys.stderr)
                continue

        if dry_run:
            diff = "".join(difflib.unified_diff(
                original.splitlines(True), new.splitlines(True),
                fromfile=f"a/{display_path(path)}", tofile=f"b/{display_path(path)}",
            ))
            for f in items:
                diff = diff.replace(json_escape(f.secret), f.masked).replace(f.secret, f.masked)
            print(f"\n--- dry run: {display_path(path)} ---", file=sys.stderr)
            print(diff or "(no change)", file=sys.stderr)
            continue

        atomic_write(path, new)
        fixed += len(items)
        print(f"\n  fixed {len(items)} secret(s) in {display_path(path)}", file=sys.stderr)
        if write_env:
            env_path = write_env_file(path.parent, env_values)
            print(f"  secrets moved to {display_path(env_path)} (chmod 600)", file=sys.stderr)
            if display_path(env_path) not in env_paths:
                env_paths.append(display_path(env_path))
        else:
            print("  --no-env-file: set these variables yourself: " + ", ".join(env_values), file=sys.stderr)

    if fixed:
        load = "; ".join(f". {p}" for p in env_paths) or f". ./{ENV_FILE_NAME}"
        print(
            "\nNext steps:\n"
            f"  1. Load the variables before starting your agent:  set -a; {load}; set +a\n"
            "     (or move them into your OS keychain / 1Password / Vault)\n"
            "  2. ROTATE every key that was committed to git - removing it from the file is not enough.\n",
            file=sys.stderr,
        )
    return fixed


# ----------------------------------------------------------------------------
# Reporting
# ----------------------------------------------------------------------------
def risk_score(findings: list[Finding]) -> tuple[int, str]:
    score = min(100, sum(SCORE_WEIGHTS[f.severity] for f in findings))
    grade = "A" if score == 0 else "B" if score <= 10 else "C" if score <= 30 else "D" if score <= 60 else "F"
    return score, grade


def render_text(findings: list[Finding], files_scanned: int, color: bool) -> str:
    colors = {"critical": "\033[1;31m", "high": "\033[31m", "medium": "\033[33m", "low": "\033[36m"}
    reset, dim, bold = ("\033[0m", "\033[2m", "\033[1m") if color else ("", "", "")
    lines = [f"{bold}mcpscrub {__version__}{reset} - scanned {files_scanned} file(s), {len(findings)} finding(s)\n"]
    for f in sorted(findings, key=lambda x: (-SEVERITY_ORDER[x.severity], x.file, x.line)):
        c = colors[f.severity] if color else ""
        fix = f"-> {f.reference}" if f.fixable else "manual fix"
        lines.append(f"{c}{f.severity.upper():<9}{reset}{f.file}:{f.line}  server={f.server}  {f.location}")
        lines.append(f"         {f.rule}: {f.masked} ({f.length} chars)  {dim}[{fix}]{reset}")
        if f.note:
            lines.append(f"         {dim}note: {f.note}{reset}")
    score, grade = risk_score(findings)
    lines.append(f"\nRisk score: {score}/100 (grade {grade})")
    if findings and any(f.fixable for f in findings):
        lines.append("Run with --dry-run to preview fixes, --fix to apply them.")
    elif not findings:
        lines.append("No hard-coded secrets found in MCP/agent configs.")
    return "\n".join(lines)


def render_sarif(findings: list[Finding]) -> str:
    level = {"critical": "error", "high": "error", "medium": "warning", "low": "note"}
    sec_sev = {"critical": "9.5", "high": "7.5", "medium": "5.0", "low": "2.0"}
    rules: dict[str, dict] = {}
    results = []
    for f in findings:
        rules.setdefault(f.rule_id, {
            "id": f.rule_id,
            "name": f.rule_id,
            "shortDescription": {"text": f.rule.split(" (")[0]},
            "help": {"text": "Move the secret to an environment variable or secrets manager and rotate it."},
            "properties": {"security-severity": sec_sev[f.severity], "tags": ["security", "secrets", "mcp"]},
        })
        results.append({
            "ruleId": f.rule_id,
            "level": level[f.severity],
            "message": {"text": f"{f.rule} in MCP server '{f.server}' at {f.location} ({f.masked})"},
            "locations": [{"physicalLocation": {
                "artifactLocation": {"uri": f.file.replace(os.sep, "/")},
                "region": {"startLine": max(1, f.line)},
            }}],
        })
    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {
                "name": "mcpscrub", "version": __version__,
                "informationUri": "https://svastikkka.com", "rules": list(rules.values()),
            }},
            "results": results,
        }],
    }
    return json.dumps(sarif, indent=2)


# ----------------------------------------------------------------------------
# CLI
# ----------------------------------------------------------------------------
def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="mcpscrub",
        description="Find and fix hard-coded secrets in MCP / AI-agent configs.",
    )
    p.add_argument("paths", nargs="*", default=["."], help="files or directories to scan (default: .)")
    p.add_argument("--home", action="store_true", help="also scan global configs (Claude, Cursor, VS Code, Copilot, Windsurf, Gemini, Codex)")
    p.add_argument("--format", choices=["text", "json", "sarif"], default="text")
    p.add_argument("-o", "--output", help="write report to this file instead of stdout")
    p.add_argument("--fail-on", choices=["critical", "high", "medium", "low", "none"], default="high",
                   help="exit 1 if any finding is at or above this severity (default: high)")
    p.add_argument("--fix", action="store_true", help="replace secrets with env-var references")
    p.add_argument("--dry-run", action="store_true", help="show the fix as a diff (secrets masked) without writing")
    p.add_argument("--ref-style", choices=["auto", "dollar", "env"], default="auto",
                   help="reference syntax: auto (per client), dollar=${VAR}, env=${env:VAR}")
    p.add_argument("--no-env-file", action="store_true", help=f"with --fix, don't write secrets to {ENV_FILE_NAME}")
    p.add_argument("--no-color", action="store_true")
    p.add_argument("--version", action="version", version=f"mcpscrub {__version__}")
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)

    files: list[Path] = []
    seen: set[Path] = set()
    targets = [Path(p).expanduser() for p in args.paths]
    for t in targets:
        if not t.exists():
            print(f"error: {t} does not exist", file=sys.stderr)
            return 2
    for t in targets:
        for f in discover(t):
            rp = f.resolve()
            if rp not in seen:
                seen.add(rp)
                files.append(f)
    if args.home:
        for f in home_locations():
            rp = f.resolve()
            if rp not in seen:
                seen.add(rp)
                files.append(f)

    findings: list[Finding] = []
    for f in files:
        findings.extend(scan_file(f, args.ref_style))

    if args.format == "json":
        score, grade = risk_score(findings)
        report = json.dumps({
            "version": __version__, "files_scanned": len(files), "risk_score": score,
            "grade": grade, "findings": [f.public() for f in findings],
        }, indent=2)
    elif args.format == "sarif":
        report = render_sarif(findings)
    else:
        use_color = (not args.no_color and not args.output and sys.stdout.isatty()
                     and "NO_COLOR" not in os.environ)
        report = render_text(findings, len(files), use_color)

    if args.output:
        Path(args.output).write_text(report + "\n", encoding="utf-8")
        print(f"report written to {args.output}", file=sys.stderr)
    else:
        print(report)

    if args.fix or args.dry_run:
        apply_fixes(findings, dry_run=args.dry_run, write_env=not args.no_env_file)

    if args.fail_on == "none":
        return 0
    threshold = SEVERITY_ORDER[args.fail_on]
    remaining = findings if not (args.fix and not args.dry_run) else [f for f in findings if not f.fixable]
    return 1 if any(SEVERITY_ORDER[f.severity] >= threshold for f in remaining) else 0


if __name__ == "__main__":
    sys.exit(main())
