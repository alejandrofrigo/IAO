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
END = int(os.environ.get("PR_RANGE_END", "377"))
TARGET_PRS = os.environ.get("PR_NUMBERS", "").strip() or os.environ.get("PR_NUMBER", "").strip()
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

def classify(check_runs, statuses):
    # The accreditation report's own check is generated while this script is
    # still running. Exclude it so it cannot mark the PR being audited pending.
    check_runs = [check for check in check_runs if check.get("name") != "merged-pr-accreditation-report"]
    # GitHub commit statuses often include external deployment providers (for
    # example Vercel). Keep them in the report, but do not mix them with Actions
    # CI conclusions. A provider rate limit is not a failed code test.
    if not check_runs:
        return "NO_CHECK_EVIDENCE"
    conclusions = [c.get("conclusion") for c in check_runs]
    if any(x in ("failure", "timed_out", "action_required", "error") for x in conclusions):
        return "FAILED"
    if any(c.get("status") != "completed" for c in check_runs):
        return "PENDING"
    # A workflow may be cancelled after merge while a duplicate run already
    # passed, and conditional deploy/publish jobs may be skipped. Count each
    # check name as covered when at least one run succeeded or was intentionally
    # skipped; cancelled duplicates do not erase an earlier successful run.
    by_name = {}
    for check in check_runs:
        by_name.setdefault(check.get("name") or "unnamed", []).append(check.get("conclusion"))
    unresolved = [
        name for name, values in by_name.items()
        if not any(value in ("success", "skipped") for value in values)
    ]
    if unresolved:
        return "PENDING" if all(value == "cancelled" for name in unresolved for value in by_name[name]) else "INCOMPLETE_OR_NON_SUCCESS"
    if not any(value == "success" for value in conclusions):
        return "NO_CHECK_EVIDENCE"
    return "PASS"

def main():
    if START < 1 or END < START or END - START > 500:
        raise SystemExit("Invalid PR range")
    target_numbers = set()
    for value in TARGET_PRS.split(","):
        value = value.strip()
        if not value:
            continue
        try:
            target_number = int(value)
        except ValueError as exc:
            raise SystemExit("PR_NUMBERS must contain comma-separated integers") from exc
        if target_number < 1:
            raise SystemExit("PR_NUMBERS must contain positive integers")
        target_numbers.add(target_number)
    additional_prs = sorted(target_numbers - set(range(START, END + 1)))
    numbers = sorted(set(range(START, END + 1)) | set(additional_prs))
    records = []
    for number in numbers:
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
                "statuses": [{"context": s.get("context"), "state": s.get("state"), "url": s.get("target_url")} for s in statuses],
                "external_status_failures": [{"context": s.get("context"), "state": s.get("state"), "url": s.get("target_url")} for s in statuses if s.get("state") in ("failure", "error")],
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
        "repository": REPOSITORY, "range": {"start": START, "end": END, "additional_prs": additional_prs},
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "counts": counts,
        "scope_warning": "This report proves merge provenance and GitHub Actions check evidence only. External commit statuses (such as deployment-provider previews) are recorded separately and are not treated as Actions CI. It does not certify feature semantics, persistent deployment, independent operators, signed consent, live messaging, durable replication, source-loss recovery, or autonomous runtime behavior.",
        "pull_requests": records,
    }
    raw = json.dumps(report, indent=2, sort_keys=True).encode("utf-8")
    digest = hashlib.sha256(raw).hexdigest()
    (OUT / "accreditation.json").write_bytes(raw)
    title_suffix = " + " + ", ".join(f"#{number}" for number in additional_prs) if additional_prs else ""
    lines = [
        f"# IAOGPT merged PR accreditation: #{START}–#{END}{title_suffix}", "",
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
              "A CI PASS applies to the reported PR head SHA. Skipped conditional jobs and cancelled duplicate runs are not counted as failures when another run of that check passed. External deployment status failures are listed separately. A CI PASS is not proof that a feature is active in a persistent runtime. Runtime and federation claims require capability-specific tests and independently verifiable live artifacts.", ""]
    (OUT / "accreditation.md").write_text("\n".join(lines), encoding="utf-8")
    print(json.dumps({"counts": counts, "json": str(OUT / "accreditation.json"), "markdown": str(OUT / "accreditation.md"), "sha256": digest}, indent=2))
    if any(r["state"] == "MERGED" and r["check_evidence"]["result"] == "FAILED" for r in merged):
        print("Merged PRs with failed check evidence were found; inspect the report.", file=sys.stderr)

if __name__ == "__main__":
    main()
