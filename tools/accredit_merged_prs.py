#!/usr/bin/env python3
"""Evidence-first audit of merged PRs in a bounded GitHub number range."""
from __future__ import annotations
import hashlib
import json
import os
import sys
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

REPOSITORY = os.environ.get("GITHUB_REPOSITORY", "alejandrofrigo/IAO")
OWNER, REPO = REPOSITORY.split("/", 1)
TOKEN = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN")
START = int(os.environ.get("PR_RANGE_START", "200"))
END = int(os.environ.get("PR_RANGE_END", "378"))
OUT = Path(os.environ.get("ACCREDITATION_OUT", "artifacts/merged-pr-accreditation"))
OUT.mkdir(parents=True, exist_ok=True)

def api(path):
    url = path if path.startswith("https://") else f"https://api.github.com/repos/{OWNER}/{REPO}/{path.lstrip('/')}"
    headers = {"Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28", "User-Agent": "IAOGPT-merged-pr-accreditation"}
    if TOKEN:
        headers["Authorization"] = f"Bearer {TOKEN}"
    for attempt in range(4):
        try:
            req = urllib.request.Request(url, headers=headers)
            with urllib.request.urlopen(req, timeout=45) as response:
                return json.loads(response.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            if exc.code == 404:
                return None
            if exc.code in (403, 429, 500, 502, 503, 504) and attempt < 3:
                retry = exc.headers.get("Retry-After")
                time.sleep(min(int(retry) if retry and retry.isdigit() else 2 ** attempt, 30))
                continue
            detail = exc.read().decode("utf-8", errors="replace")[:1000]
            raise RuntimeError(f"GitHub API {exc.code}: {detail}") from exc
        except (urllib.error.URLError, TimeoutError) as exc:
            if attempt == 3:
                raise RuntimeError(f"GitHub API transport failure: {exc}") from exc
            time.sleep(2 ** attempt)
    raise RuntimeError("GitHub API retries exhausted")

def paged(path):
    result, page = [], 1
    while True:
        separator = "&" if "?" in path else "?"
        batch = api(f"{path}{separator}per_page=100&page={page}") or []
        if not isinstance(batch, list):
            raise RuntimeError(f"Expected list response for {path}")
        result.extend(batch)
        if len(batch) < 100:
            return result
        page += 1

OPTIONAL_CHECK_NAMES = {
    # External deployment/provider integration; not a prerequisite for the
    # repository's portable core CI or sovereign runtime accreditation.
    "Workers Builds: iao",
    "IAOGPT self-review evidence (read-only)",
    # Deploy/publish jobs may be skipped when this PR does not authorize or
    # configure an external/persistent deployment. Record them, never count
    # them as passing functional tests.
    "Resilient deployment with SSH or standalone/local fallback",
    "Build and publish production OCI images",
    "deploy",
    "publish",
    # Administrative action and platform-specific workflow intentionally
    # excluded by a branch guard on the native libp2p test PR.
    "Request GitHub native auto-merge",
    "android",
}

def classify(check_runs, statuses):
    """Classify core CI; skipped/neutral/cancelled-only checks are not passes.

    A successful run for a check name satisfies that check even when duplicate
    runs were cancelled. External status contexts are preserved separately.
    """
    required = {}
    for check in check_runs:
        name = check.get("name") or "unnamed-check"
        if name in OPTIONAL_CHECK_NAMES:
            continue
        required.setdefault(name, []).append(check)
    if not required:
        return "NO_CHECK_EVIDENCE"
    pending = []
    incomplete = []
    failed = []
    for name, runs in required.items():
        conclusions = [run.get("conclusion") for run in runs]
        if "success" in conclusions:
            continue
        if any(run.get("status") != "completed" for run in runs):
            pending.append(name)
        elif any(value in ("failure", "timed_out", "action_required", "error") for value in conclusions):
            failed.append(name)
        else:
            # Includes skipped-only, neutral-only, cancelled-only and unknown
            # conclusions. None of these establishes a successful test.
            incomplete.append(name)
    if failed:
        return "FAILED"
    if pending:
        return "PENDING"
    if incomplete:
        return "INCOMPLETE_OR_NON_SUCCESS"
    return "PASS"

def main():
    if START < 1 or END < START or END - START > 500:
        raise SystemExit("Invalid PR range")
    records = []
    for number in range(START, END + 1):
        pr = api(f"pulls/{number}")
        if pr is None:
            records.append({"number": number, "state": "NOT_FOUND", "overall": "OUT_OF_SCOPE"})
            continue
        if not pr.get("merged_at"):
            records.append({"number": number, "title": pr.get("title"), "state": pr.get("state", "unknown").upper(), "overall": "NOT_MERGED", "url": pr.get("html_url")})
            continue
        head_sha = (pr.get("head") or {}).get("sha")
        merge_sha = pr.get("merge_commit_sha")
        if not head_sha or not merge_sha:
            raise RuntimeError(f"Merged PR #{number} lacks commit provenance")
        files = paged(f"pulls/{number}/files")
        checks_payload = api(f"commits/{head_sha}/check-runs") or {}
        status_payload = api(f"commits/{head_sha}/status") or {}
        checks = checks_payload.get("check_runs", [])
        statuses = status_payload.get("statuses", [])
        result = classify(checks, statuses)
        records.append({
            "number": number, "title": pr.get("title"), "state": "MERGED",
            "merged_at": pr.get("merged_at"), "url": pr.get("html_url"),
            "base": (pr.get("base") or {}).get("ref"), "head_sha": head_sha,
            "merge_commit_sha": merge_sha, "changed_file_count": len(files),
            "changed_files": [f.get("filename") for f in files],
            "check_evidence": {
                "result": result, "check_run_count": len(checks),
                "status_context_count": len(statuses), "tested_commit": head_sha,
                "checks": [{"name": c.get("name"), "status": c.get("status"), "conclusion": c.get("conclusion"), "url": c.get("html_url")} for c in checks],
                "optional_checks": [{"name": c.get("name"), "status": c.get("status"), "conclusion": c.get("conclusion"), "url": c.get("html_url")} for c in checks if c.get("name") in OPTIONAL_CHECK_NAMES],
                "external_status_contexts": [{"context": s.get("context"), "state": s.get("state"), "url": s.get("target_url")} for s in statuses],
            },
            "code_integration": "MERGED_INTO_RECORDED_BASE",
            "runtime_accreditation": "NOT_ASSESSED_BY_MERGE_OR_CI",
            "overall": "MERGED_AND_CI_PASS" if result == "PASS" else f"MERGED_CI_{result}",
        })
    merged = [r for r in records if r["state"] == "MERGED"]
    counts = {
        "numbers_examined": len(records), "merged": len(merged),
        "not_merged": sum(r["overall"] == "NOT_MERGED" for r in records),
        "not_found": sum(r["state"] == "NOT_FOUND" for r in records),
        "merged_ci_pass": sum(r["overall"] == "MERGED_AND_CI_PASS" for r in merged),
        "merged_ci_failed": sum(r["overall"] == "MERGED_CI_FAILED" for r in merged),
        "merged_ci_pending": sum(r["overall"] == "MERGED_CI_PENDING" for r in merged),
        "merged_ci_missing_or_incomplete": sum(r["overall"] in ("MERGED_CI_NO_CHECK_EVIDENCE", "MERGED_CI_INCOMPLETE_OR_NON_SUCCESS") for r in merged),
        "live_runtime_accredited": 0,
    }
    report = {
        "repository": REPOSITORY, "range": {"start": START, "end": END},
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "counts": counts,
        "scope_warning": "This report proves merge provenance and reported CI evidence only. It does not certify feature semantics, persistent deployment, independent operators, signed consent, live messaging, durable replication, source-loss recovery, or autonomous runtime behavior.",
        "pull_requests": records,
    }
    raw = json.dumps(report, indent=2, sort_keys=True).encode("utf-8")
    digest = hashlib.sha256(raw).hexdigest()
    (OUT / "accreditation.json").write_bytes(raw)
    lines = [
        f"# IAOGPT merged PR accreditation: #{START}–#{END}", "",
        f"- Repository: {REPOSITORY}",
        f"- Generated: {report['generated_at']}",
        f"- JSON SHA-256: {digest}", "",
        "## Summary", "", "| Measure | Count |", "|---|---:|",
    ]
    lines.extend(f"| {key} | {value} |" for key, value in counts.items())
    lines += ["", "## Per-PR evidence", "", "| PR | State | CI evidence | Changed files |", "|---:|---|---|---:|"]
    for r in records:
        if r["state"] == "MERGED":
            lines.append(f"| [#{r['number']}]({r['url']}) | MERGED | {r['check_evidence']['result']} | {r['changed_file_count']} |")
        else:
            lines.append(f"| #{r['number']} | {r['overall']} | — | — |")
    lines += ["", "## Evidence boundary", "", report["scope_warning"], "",
              "A CI PASS applies to the reported PR head SHA. It is not proof that a feature is active in a persistent runtime. Runtime and federation claims require capability-specific tests and independently verifiable live artifacts.", ""]
    (OUT / "accreditation.md").write_text("\n".join(lines), encoding="utf-8")
    print(json.dumps({"counts": counts, "json": str(OUT / "accreditation.json"), "markdown": str(OUT / "accreditation.md"), "sha256": digest}, indent=2))
    if any(r["state"] == "MERGED" and r["check_evidence"]["result"] == "FAILED" for r in merged):
        print("Merged PRs with failed check evidence were found; inspect the report.", file=sys.stderr)

if __name__ == "__main__":
    main()
