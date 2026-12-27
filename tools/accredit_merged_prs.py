#!/usr/bin/env python3
"""Evidence-first audit of merged PRs in a bounded GitHub number range."""
from __future__ import annotations
import base64
import hashlib
import re
import urllib.parse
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
END = int(os.environ.get("PR_RANGE_END", "379"))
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

def paged_object(path, key):
    result, page, total = [], 1, None
    while True:
        separator = "&" if "?" in path else "?"
        payload = api(f"{path}{separator}per_page=100&page={page}") or {}
        if not isinstance(payload, dict):
            raise RuntimeError(f"Expected object response for {path}")
        batch = payload.get(key, [])
        if not isinstance(batch, list):
            raise RuntimeError(f"Expected {key} list response for {path}")
        if isinstance(payload.get("total_count"), int):
            total = payload["total_count"]
        result.extend(batch)
        if not batch or (total is not None and len(result) >= total) or len(batch) < 100:
            return result, total
        page += 1

def _parse_timestamp(value):
    if not value:
        return None
    try:
        return datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        return None

def _before_merge(value, merged_at):
    observed = _parse_timestamp(value)
    merged = _parse_timestamp(merged_at)
    return observed is not None and merged is not None and observed <= merged

def classify(check_runs, statuses, merged_at):
    # Only evidence that existed by the merge timestamp can accredit the PR.
    eligible_checks = [
        c for c in check_runs
        if _before_merge(c.get("completed_at") or c.get("started_at"), merged_at)
    ]
    # Cloudflare, Vercel and other GitHub Apps are recorded separately; they
    # are not IAOGPT's internal test suite and must not block code accreditation.
    internal_checks = [
        c for c in eligible_checks
        if (c.get("app") or {}).get("slug") == "github-actions"
        and c.get("name") != "IAOGPT self-review evidence (read-only)"
    ]
    latest_by_name = {}
    cancelled_names = set()
    for check in sorted(
        internal_checks,
        key=lambda c: c.get("completed_at") or c.get("started_at") or "",
        reverse=True,
    ):
        name = str(check.get("name") or "UNKNOWN_CHECK")
        if check.get("conclusion") == "cancelled":
            cancelled_names.add(name)
            continue
        latest_by_name.setdefault(name, check)

    failed = False
    pending = False
    incomplete = False
    skipped_checks = 0
    successful_checks = 0
    for check in latest_by_name.values():
        if check.get("status") != "completed":
            pending = True
            continue
        conclusion = check.get("conclusion")
        if conclusion in ("failure", "timed_out", "action_required", "error"):
            failed = True
        elif conclusion == "success":
            successful_checks += 1
        elif conclusion in ("skipped", "neutral"):
            skipped_checks += 1
        else:
            pending = True

    external_contexts = {"vercel", "cloudflare", "workers"}
    latest_status_by_context = {}
    for status in sorted(
        (s for s in statuses if _before_merge(s.get("created_at"), merged_at)),
        key=lambda s: s.get("created_at") or "",
        reverse=True,
    ):
        context = str(status.get("context") or "").strip()
        if context.lower() in external_contexts:
            continue
        latest_status_by_context.setdefault(context, status)

    for status in latest_status_by_context.values():
        state = status.get("state")
        if state in ("failure", "error"):
            failed = True
        elif state == "pending":
            pending = True
        elif state == "success":
            successful_checks += 1
        else:
            incomplete = True

    if failed:
        return "FAILED"
    if pending:
        return "PENDING"
    if successful_checks == 0:
        return "INCOMPLETE_OR_NON_SUCCESS" if incomplete or cancelled_names or skipped_checks else "NO_CHECK_EVIDENCE"
    if incomplete:
        return "INCOMPLETE_OR_NON_SUCCESS"
    return "PASS"
def summarize_self_review(check_runs, merged_at):
    candidates = [
        c for c in check_runs
        if c.get("name") == "IAOGPT self-review evidence (read-only)"
        and (c.get("app") or {}).get("slug") == "github-actions"
        and _before_merge(c.get("completed_at") or c.get("started_at"), merged_at)
    ]
    candidates.sort(
        key=lambda c: c.get("completed_at") or c.get("started_at") or "",
        reverse=True,
    )
    latest = next((c for c in candidates if c.get("conclusion") != "cancelled"), None)
    if latest is None:
        return {"status": "NO_FINAL_SELF_REVIEW_EVIDENCE", "url": None}
    if latest.get("conclusion") == "success":
        return {
            "status": "EVALUATION_COMPLETED_DECISION_REQUIRES_ARTIFACT",
            "conclusion": "success", "url": latest.get("html_url"),
        }
    if latest.get("conclusion") in ("failure", "timed_out", "action_required", "error"):
        return {
            "status": "BLOCKED_OR_REVIEW_ERROR",
            "conclusion": latest.get("conclusion"), "url": latest.get("html_url"),
        }
    return {
        "status": "SELF_REVIEW_NOT_FINAL",
        "conclusion": latest.get("conclusion"), "url": latest.get("html_url"),
    }

PROTECTED_PATHS = (
    ".github/workflows/", "omega/auth", "omega/identity", "omega/authority",
    "omega/security", "omega/secrets", "omega/permissions", "omega/capabilities",
    "deploy/", "infra/", "Dockerfile", "pyproject.toml", "Cargo.toml",
    "Cargo.lock", "package-lock.json", "pnpm-lock.yaml", "yarn.lock",
)
REVIEWED_WORKFLOWS = {
    ".github/workflows/iaogpt-autonomous-self-review.yml",
    ".github/workflows/merged-pr-accreditation.yml",
    ".github/workflows/p2p-public-discovery-evidence.yml",
    ".github/workflows/android-edge-client.yml",
    ".github/workflows/rust-mobile-edge-core.yml",
}

def evaluate_policy(pr, files):
    paths = [str(item.get("filename") or "") for item in files]
    reasons = []
    if not paths or any(not path or path.startswith("/") or ".." in Path(path).parts for path in paths):
        reasons.append("changed-file metadata is empty or contains an unsafe path")
    elevated = [
        path for path in paths
        if any(path == prefix or path.startswith(prefix) for prefix in PROTECTED_PATHS)
        and path not in REVIEWED_WORKFLOWS
    ]
    unknown_workflows = [
        path for path in paths
        if path.startswith(".github/workflows/") and path not in REVIEWED_WORKFLOWS
    ]
    elevated.extend(unknown_workflows)
    if elevated:
        reasons.append(
            "sensitive or unreviewed workflow paths require expanded review: "
            + ", ".join(sorted(set(elevated))[:20])
        )
    deleted = [item.get("filename", "") for item in files if item.get("status") == "removed"]
    renamed = [
        item.get("filename", "") for item in files
        if item.get("status") == "renamed" or item.get("previous_filename")
    ]
    if deleted:
        reasons.append("deletions require expanded review: " + ", ".join(deleted[:20]))
    if renamed:
        reasons.append("renames require expanded review: " + ", ".join(renamed[:20]))

    head_sha = (pr.get("head") or {}).get("sha")
    for path in sorted(set(paths) & REVIEWED_WORKFLOWS):
        if not head_sha:
            reasons.append(f"{path}: reviewed PR head SHA is missing")
            continue
        payload = api(f"contents/{urllib.parse.quote(path, safe='/')}?ref={head_sha}")
        if not isinstance(payload, dict) or not isinstance(payload.get("content"), str):
            reasons.append(f"{path}: reviewed workflow content is unavailable")
            continue
        try:
            content = base64.b64decode(payload["content"]).decode("utf-8")
        except (ValueError, UnicodeDecodeError):
            reasons.append(f"{path}: reviewed workflow content is invalid")
            continue
        if "pull_request_target:" in content:
            reasons.append(f"{path}: privileged pull_request_target trigger is forbidden")
        if re.search(r"(?m)^\s*(?:contents|pull-requests|actions|checks|id-token):\s*write\b", content):
            reasons.append(f"{path}: write permissions are forbidden by the current review policy")
        unpinned_actions = []
        for line in content.splitlines():
            stripped = line.strip()
            if stripped.startswith("- uses:"):
                action_ref = stripped[len("- uses:"):].strip().split("#", 1)[0].strip()
            elif stripped.startswith("uses:"):
                action_ref = stripped[len("uses:"):].strip().split("#", 1)[0].strip()
            else:
                continue
            action_sha = action_ref.rsplit("@", 1)[-1] if "@" in action_ref else ""
            if len(action_sha) != 40 or any(ch not in "0123456789abcdef" for ch in action_sha.lower()):
                unpinned_actions.append(action_ref)
        if unpinned_actions:
            reasons.append(f"{path}: actions must be pinned to full commit SHAs: " + ", ".join(unpinned_actions[:10]))
        if "timeout-minutes:" not in content:
            reasons.append(f"{path}: job timeout is required")
        if "actions/checkout@" in content and "persist-credentials: false" not in content:
            reasons.append(f"{path}: checkout must disable persistent credentials")
        if path.endswith("iaogpt-autonomous-self-review.yml"):
            if "pull_request:" not in content or "pull-requests: read" not in content:
                reasons.append(f"{path}: PR trigger and read-only PR permission are required")
        if path.endswith("iaogpt-independent-ai-review.yml"):
            for required in ("schedule:", "workflow_dispatch:", "contents: read"):
                if required not in content:
                    reasons.append(f"{path}: missing required trigger or permission {required!r}")

    return {
        "status": "BLOCKED" if reasons else "APPROVED_BY_RETROSPECTIVE_STATIC_POLICY",
        "reasons": reasons,
        "review_basis": "Retrospective path and workflow static-policy evaluation; not semantic correctness, human approval, or runtime proof.",
    }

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
            if (number - START + 1) % 10 == 0 or number == END:
                print(f"Accreditation scan progress: {number}/{END}", flush=True)
            continue
        head_sha = (pr.get("head") or {}).get("sha")
        merge_sha = pr.get("merge_commit_sha")
        if not head_sha or not merge_sha:
            raise RuntimeError(f"Merged PR #{number} lacks commit provenance")
        files = paged(f"pulls/{number}/files")
        checks, checks_total = paged_object(f"commits/{head_sha}/check-runs", "check_runs")
        statuses, statuses_total = paged_object(f"commits/{head_sha}/status", "statuses")
        checks_complete = checks_total is None or len(checks) >= checks_total
        statuses_complete = statuses_total is None or len(statuses) >= statuses_total
        result = classify(checks, statuses, pr.get("merged_at"))
        if (not checks_complete or not statuses_complete) and result == "PASS":
            result = "INCOMPLETE_OR_NON_SUCCESS"
        records.append({
            "number": number, "title": pr.get("title"), "state": "MERGED",
            "merged_at": pr.get("merged_at"), "url": pr.get("html_url"),
            "base": (pr.get("base") or {}).get("ref"), "head_sha": head_sha,
            "merge_commit_sha": merge_sha, "changed_file_count": len(files),
            "changed_files": [f.get("filename") for f in files],
            "self_review_workflow_signal": summarize_self_review(checks, pr.get("merged_at")),
            "policy_review": evaluate_policy(pr, files),
            "check_evidence": {
                "result": result, "check_run_count": len(checks),
                "check_run_total_count": checks_total,
                "check_enumeration_complete": checks_complete,
                "status_total_count": statuses_total,
                "status_enumeration_complete": statuses_complete,
                "pre_merge_check_run_count": sum(
                    _before_merge(c.get("completed_at") or c.get("started_at"), pr.get("merged_at"))
                    for c in checks
                ),
                "internal_check_run_count": sum(
                    _before_merge(c.get("completed_at") or c.get("started_at"), pr.get("merged_at"))
                    and (c.get("app") or {}).get("slug") == "github-actions"
                    for c in checks
                ),
                "external_check_run_count": sum(
                    _before_merge(c.get("completed_at") or c.get("started_at"), pr.get("merged_at"))
                    and (c.get("app") or {}).get("slug") != "github-actions"
                    for c in checks
                ),
                "status_context_count": len(statuses), "tested_commit": head_sha,
                "checks": [{
                    "name": c.get("name"), "status": c.get("status"),
                    "conclusion": c.get("conclusion"), "app": (c.get("app") or {}).get("slug"),
                    "started_at": c.get("started_at"), "completed_at": c.get("completed_at"),
                    "check_suite_id": (c.get("check_suite") or {}).get("id"),
                    "url": c.get("html_url")
                } for c in checks],
                "statuses": [{
                    "context": s.get("context"), "state": s.get("state"),
                    "created_at": s.get("created_at"), "url": s.get("target_url")
                } for s in statuses],
            },
            "code_integration": "MERGED_INTO_RECORDED_BASE",
            "runtime_accreditation": "NOT_ASSESSED_BY_MERGE_OR_CI",
            "overall": "MERGED_AND_CI_PASS" if result == "PASS" else f"MERGED_CI_{result}",
        })
        if (number - START + 1) % 10 == 0 or number == END:
            print(f"Accreditation scan progress: {number}/{END}", flush=True)
    merged = [r for r in records if r["state"] == "MERGED"]
    counts = {
        "numbers_examined": len(records), "merged": len(merged),
        "not_merged": sum(r["overall"] == "NOT_MERGED" for r in records),
        "not_found": sum(r["state"] == "NOT_FOUND" for r in records),
        "merged_ci_pass": sum(r["overall"] == "MERGED_AND_CI_PASS" for r in merged),
        "merged_ci_failed": sum(r["overall"] == "MERGED_CI_FAILED" for r in merged),
        "merged_ci_pending": sum(r["overall"] == "MERGED_CI_PENDING" for r in merged),
        "merged_ci_missing_or_incomplete": sum(r["overall"] in ("MERGED_CI_NO_CHECK_EVIDENCE", "MERGED_CI_INCOMPLETE_OR_NON_SUCCESS") for r in merged),
        "policy_review_approved": sum(
            r.get("policy_review", {}).get("status") == "APPROVED_BY_RETROSPECTIVE_STATIC_POLICY"
            for r in merged
        ),
        "policy_review_blocked": sum(
            r.get("policy_review", {}).get("status") == "BLOCKED"
            for r in merged
        ),
        "self_review_no_final_evidence": sum(
            r.get("self_review_workflow_signal", {}).get("status") == "NO_FINAL_SELF_REVIEW_EVIDENCE"
            for r in merged
        ),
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
    lines += ["", "## Per-PR evidence", "", "| PR | State | CI evidence | Policy review | Changed files |", "|---:|---|---|---|---:|"]
    for r in records:
        if r["state"] == "MERGED":
            lines.append(f"| [#{r['number']}]({r['url']}) | MERGED | {r['check_evidence']['result']} | {r['policy_review']['status']} | {r['changed_file_count']} |")
        else:
            lines.append(f"| #{r['number']} | {r['overall']} | — | — | — |")
    lines += ["", "## Evidence boundary", "", report["scope_warning"], "",
              "A CI PASS applies to the reported PR head SHA. It is not proof that a feature is active in a persistent runtime. Runtime and federation claims require capability-specific tests and independently verifiable live artifacts.", ""]
    (OUT / "accreditation.md").write_text("\n".join(lines), encoding="utf-8")
    print(json.dumps({"counts": counts, "json": str(OUT / "accreditation.json"), "markdown": str(OUT / "accreditation.md"), "sha256": digest}, indent=2))
    if any(r["state"] == "MERGED" and r["check_evidence"]["result"] == "FAILED" for r in merged):
        print("Merged PRs with failed check evidence were found; inspect the report.", file=sys.stderr)

if __name__ == "__main__":
    main()
