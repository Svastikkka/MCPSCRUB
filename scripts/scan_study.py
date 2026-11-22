#!/usr/bin/env python3
"""
scan_study.py - run mcpscrub across many public repos and aggregate the results.

Clones each repo shallowly into a temp folder, scans it (read-only, nothing is
executed), deletes the clone, and writes:

  study/results_private.jsonl  per-repo findings, masked, WITH repo names
                               (for responsible disclosure - do NOT publish)
  study/summary.json           anonymous aggregate numbers (safe to publish)
  study/summary.md             the same as a readable table

Usage:
  python scripts/scan_study.py repos.txt --sample 200 --workers 8
  repos.txt = one https://github.com/owner/repo URL per line
"""
from __future__ import annotations

import argparse
import json
import random
import shutil
import subprocess
import sys
import tempfile
from collections import Counter
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
import mcpscrub  # noqa: E402


def scan_repo(url: str, timeout: int) -> dict:
    tmp = Path(tempfile.mkdtemp(prefix="mcpscrub-study-"))
    dest = tmp / "repo"
    try:
        r = subprocess.run(
            ["git", "clone", "-q", "--depth", "1", "--single-branch", url, str(dest)],
            capture_output=True, text=True, timeout=timeout,
            env={"GIT_TERMINAL_PROMPT": "0", "PATH": "/usr/bin:/bin:/usr/local/bin"},
        )
        if r.returncode != 0:
            return {"repo": url, "status": "clone_failed"}
        files = [f for f in mcpscrub.discover(dest)]
        findings = []
        for f in files:
            findings.extend(mcpscrub.scan_file(f, "auto"))
        mcp_files = [f for f in files if f.name.lower() in mcpscrub.MCP_FILE_NAMES]
        return {
            "repo": url,
            "status": "ok",
            "files_checked": len(files),
            "mcp_config_files": len(mcp_files),
            "findings": [
                {**fd.public(), "file": str(Path(fd.file)).split("/repo/", 1)[-1]}
                for fd in findings
            ],
        }
    except subprocess.TimeoutExpired:
        return {"repo": url, "status": "timeout"}
    except Exception as exc:  # noqa: BLE001
        return {"repo": url, "status": f"error: {exc.__class__.__name__}"}
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def summarize(results: list[dict]) -> dict:
    ok = [r for r in results if r["status"] == "ok"]
    with_findings = [r for r in ok if r["findings"]]
    sev = Counter(f["severity"] for r in ok for f in r["findings"])
    rules = Counter(f["rule"].split(" (")[0] for r in ok for f in r["findings"])
    committed = sum(1 for r in ok for f in r["findings"] if "committed" in f.get("note", ""))
    fixable = sum(1 for r in ok for f in r["findings"] if f["fixable"])
    total = sum(len(r["findings"]) for r in ok)
    return {
        "repos_attempted": len(results),
        "repos_scanned": len(ok),
        "repos_with_mcp_config": sum(1 for r in ok if r["mcp_config_files"]),
        "repos_with_findings": len(with_findings),
        "pct_repos_with_findings": round(100 * len(with_findings) / len(ok), 1) if ok else 0,
        "total_findings": total,
        "by_severity": dict(sev.most_common()),
        "by_type": dict(rules.most_common(15)),
        "findings_in_committed_files": committed,
        "auto_fixable_findings": fixable,
        "failed": dict(Counter(r["status"] for r in results if r["status"] != "ok")),
    }


def to_markdown(s: dict) -> str:
    lines = [
        "# mcpscrub study - summary",
        "",
        f"- Repos scanned: **{s['repos_scanned']}** (of {s['repos_attempted']} attempted)",
        f"- Repos with an MCP config file: **{s['repos_with_mcp_config']}**",
        f"- Repos with at least one finding: **{s['repos_with_findings']}** ({s['pct_repos_with_findings']}%)",
        f"- Total findings: **{s['total_findings']}**, of which {s['findings_in_committed_files']} in committed files"
        f" and {s['auto_fixable_findings']} auto-fixable",
        "",
        "| Severity | Count |", "|---|---|",
        *[f"| {k} | {v} |" for k, v in s["by_severity"].items()],
        "",
        "| Finding type | Count |", "|---|---|",
        *[f"| {k} | {v} |" for k, v in s["by_type"].items()],
        "",
        "_Review every finding by hand before publishing: some will be test fixtures or examples._",
    ]
    return "\n".join(lines) + "\n"


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("repo_list", help="file with one GitHub URL per line")
    ap.add_argument("--sample", type=int, default=200, help="random sample size (0 = all)")
    ap.add_argument("--seed", type=int, default=42)
    ap.add_argument("--workers", type=int, default=8)
    ap.add_argument("--timeout", type=int, default=90, help="seconds per clone")
    ap.add_argument("--out", default="study")
    args = ap.parse_args()

    urls = sorted({u.strip().rstrip("/") for u in Path(args.repo_list).read_text().splitlines()
                   if u.strip().startswith("https://github.com/")})
    random.Random(args.seed).shuffle(urls)
    if args.sample:
        urls = urls[: args.sample]

    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    results: list[dict] = []
    with ThreadPoolExecutor(max_workers=args.workers) as pool, \
            open(out / "results_private.jsonl", "w", encoding="utf-8") as fh:
        futures = {pool.submit(scan_repo, u, args.timeout): u for u in urls}
        for i, fut in enumerate(as_completed(futures), 1):
            res = fut.result()
            results.append(res)
            fh.write(json.dumps(res) + "\n")
            n = len(res.get("findings", []))
            print(f"[{i}/{len(urls)}] {res['status']:<13} {n:>3} findings  {res['repo']}", file=sys.stderr)

    summary = summarize(results)
    (out / "summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    (out / "summary.md").write_text(to_markdown(summary), encoding="utf-8")
    print(to_markdown(summary))
    return 0


if __name__ == "__main__":
    sys.exit(main())
