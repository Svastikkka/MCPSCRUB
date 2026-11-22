#!/usr/bin/env python3
"""
find_repos.py - build the repo list for scan_study.py from GitHub code search.

Looks for repos that commit an MCP client config (.mcp.json, .cursor/mcp.json,
.vscode/mcp.json, claude_desktop_config.json, ...) and drops repos that look
like MCP *server* projects, so the study measures users' configs.

  STUDY_TOKEN=... python scripts/find_repos.py --limit 200 -o study/repos.txt

--limit is the max number of search results read per query (GitHub caps it at 1000).
Needs a GitHub token in STUDY_TOKEN (code search requires authentication).
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

QUERIES = [
    "filename:.mcp.json",
    "filename:mcp.json path:.cursor",
    "filename:mcp.json path:.vscode",
    "filename:claude_desktop_config.json",
    "filename:mcp_config.json",
    "filename:config.toml path:.codex mcp_servers",
]
SERVER_REPO = re.compile(r"mcp|model[\s\-_]?context[\s\-_]?protocol", re.I)
PAUSE_SECONDS = 7


def search(query: str, token: str, page: int) -> dict:
    url = "https://api.github.com/search/code?" + urllib.parse.urlencode(
        {"q": query, "per_page": 100, "page": page}
    )
    req = urllib.request.Request(url, headers={
        "Authorization": f"Bearer {token}",
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
        "User-Agent": "mcpscrub-study",
    })
    for attempt in range(5):
        try:
            with urllib.request.urlopen(req, timeout=30) as resp:
                return json.load(resp)
        except urllib.error.HTTPError as exc:
            if exc.code in (403, 429):
                wait = int(exc.headers.get("Retry-After") or 60)
                print(f"  rate limited, waiting {wait}s", file=sys.stderr)
                time.sleep(wait)
                continue
            if exc.code == 422:
                return {"items": []}
            raise
    return {"items": []}


def is_server_repo(repo: dict) -> bool:
    text = f"{repo.get('name', '')} {repo.get('description') or ''}"
    return bool(SERVER_REPO.search(text))


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--limit", type=int, default=200, help="max search results per query (<= 1000)")
    ap.add_argument("-o", "--output", default="study/repos.txt")
    args = ap.parse_args()

    token = os.environ.get("STUDY_TOKEN")
    if not token:
        print("error: set STUDY_TOKEN", file=sys.stderr)
        return 2

    limit = min(args.limit, 1000)
    repos: set[str] = set()
    skipped_server = skipped_fork = 0
    for q in QUERIES:
        seen = 0
        page = 1
        while seen < limit:
            data = search(q, token, page)
            items = data.get("items", [])
            if not items:
                break
            for item in items:
                repo = item.get("repository", {})
                if repo.get("fork"):
                    skipped_fork += 1
                elif is_server_repo(repo):
                    skipped_server += 1
                else:
                    repos.add(repo.get("html_url", "").rstrip("/"))
            seen += len(items)
            page += 1
            time.sleep(PAUSE_SECONDS)
        print(f"query done: {seen} results  ({q})", file=sys.stderr)

    repos.discard("")
    out = Path(args.output)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text("".join(f"{r}\n" for r in sorted(repos)), encoding="utf-8")
    print(f"{len(repos)} candidate repos ({skipped_server} MCP-server repos and "
          f"{skipped_fork} forks skipped) -> {out}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
