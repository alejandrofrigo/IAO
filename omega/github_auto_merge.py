"""Fail-closed GitHub Auto-merge adapter for IAOGPT evolution cycles."""
from __future__ import annotations
import json, os, urllib.error, urllib.request
from typing import Any
PROTOCOL="IAOGPT_GITHUB_AUTO_MERGE_V1"
BRANCH_PREFIX="iao-auto-evolution/"
PROTECTED_PREFIXES=(".github/workflows/","omega/auth","omega/identity","omega/authority","omega/security","omega/secrets","omega/permissions","omega/capabilities","deploy/","infra/")
PROTECTED_FILES={"Dockerfile","pyproject.toml","Cargo.toml","Cargo.lock","package-lock.json","pnpm-lock.yaml","yarn.lock","omega/autonomous_change_decision.py"}

def evaluate_candidate(pr:dict[str,Any],files:list[dict[str,Any]],checks:list[dict[str,Any]])->tuple[bool,list[str]]:
    reasons=[]
    if pr.get("state")!="open": reasons.append("PR_NOT_OPEN")
    if pr.get("draft") is True: reasons.append("PR_IS_DRAFT")
    if (pr.get("base") or {}).get("ref")!="main": reasons.append("BASE_BRANCH_NOT_MAIN")
    if not str((pr.get("head") or {}).get("ref","")).startswith(BRANCH_PREFIX): reasons.append("NOT_AN_IAOGPT_AUTO_EVOLUTION_BRANCH")
    if not (pr.get("head") or {}).get("sha"): reasons.append("HEAD_SHA_MISSING")
    if not pr.get("node_id"): reasons.append("PULL_REQUEST_NODE_ID_MISSING")
    if not files: reasons.append("CHANGED_FILE_METADATA_MISSING")
    if not checks: reasons.append("NO_CHECK_RUNS_REPORTED")
    for item in files:
        path=item.get("filename")
        if not isinstance(path,str) or not path or path.startswith("/") or ".." in path.split("/"):
            reasons.append("INVALID_CHANGED_PATH"); continue
        if item.get("status") in {"removed","renamed"}: reasons.append("REMOVAL_OR_RENAME_REQUIRES_FEDERATED_AUTHORIZATION")
        if path in PROTECTED_FILES or any(path.startswith(p) for p in PROTECTED_PREFIXES): reasons.append("PROTECTED_PATH_REQUIRES_FEDERATED_AUTHORIZATION")
    if any(c.get("status")!="completed" or c.get("conclusion")!="success" for c in checks): reasons.append("CHECKS_NOT_ALL_SUCCESSFUL")
    return not reasons,sorted(set(reasons))

class GitHubAutoMerge:
    def __init__(self,token:str,repository:str,timeout:int=15):
        if not token or "/" not in repository: raise ValueError("GITHUB_TOKEN_AND_REPOSITORY_REQUIRED")
        self.token,self.repository,self.timeout=token,repository,timeout
    def _request(self,path:str,method:str="GET",payload:dict[str,Any]|None=None)->Any:
        data=None if payload is None else json.dumps(payload).encode()
        req=urllib.request.Request("https://api.github.com"+path,data=data,method=method,headers={"Accept":"application/vnd.github+json","Authorization":"Bearer "+self.token,"X-GitHub-Api-Version":"2022-11-28","Content-Type":"application/json","User-Agent":"IAOGPT-Autonomous-Kernel"})
        try:
            with urllib.request.urlopen(req,timeout=self.timeout) as response:
                raw=response.read(2_000_000); return json.loads(raw) if raw else {}
        except urllib.error.HTTPError as exc:
            raise RuntimeError(f"GITHUB_API_HTTP_{exc.code}") from exc
    def scan(self,limit:int=20)->dict[str,Any]:
        pulls=self._request(f"/repos/{self.repository}/pulls?state=open&per_page={min(max(limit,1),50)}")
        results=[]
        for pr in pulls if isinstance(pulls,list) else []:
            if not str((pr.get("head") or {}).get("ref","")).startswith(BRANCH_PREFIX): continue
            number,sha=pr.get("number"),(pr.get("head") or {}).get("sha")
            if not isinstance(number,int) or not isinstance(sha,str):
                results.append({"number":number,"status":"BLOCKED","reasons":["PR_ID_OR_HEAD_SHA_INVALID"]}); continue
            files=self._request(f"/repos/{self.repository}/pulls/{number}/files?per_page=100")
            if not isinstance(files,list) or len(files)>=100:
                results.append({"number":number,"status":"BLOCKED","reasons":["FILE_ENUMERATION_INCOMPLETE"]}); continue
            doc=self._request(f"/repos/{self.repository}/commits/{sha}/check-runs?per_page=100")
            checks=doc.get("check_runs",[]) if isinstance(doc,dict) else []
            if not isinstance(doc,dict) or not isinstance(checks,list) or doc.get("total_count",0)>100:
                results.append({"number":number,"status":"BLOCKED","reasons":["CHECK_ENUMERATION_INCOMPLETE"]}); continue
            combined=self._request(f"/repos/{self.repository}/commits/{sha}/status")
            if not isinstance(combined,dict) or combined.get("state")!="success":
                results.append({"number":number,"status":"BLOCKED","reasons":["COMBINED_COMMIT_STATUS_NOT_SUCCESSFUL"],"head_sha":sha}); continue
            eligible,reasons=evaluate_candidate(pr,files,checks)
            if not eligible:
                results.append({"number":number,"status":"BLOCKED","reasons":reasons,"head_sha":sha}); continue
            latest=self._request(f"/repos/{self.repository}/pulls/{number}")
            if (latest.get("head") or {}).get("sha")!=sha or latest.get("state")!="open" or latest.get("draft") is True:
                results.append({"number":number,"status":"BLOCKED","reasons":["PR_CHANGED_DURING_AUTO_MERGE_REVIEW"],"head_sha":sha}); continue
            mutation=self._request("/graphql","POST",{"query":"mutation($id:ID!){enablePullRequestAutoMerge(input:{pullRequestId:$id,mergeMethod:SQUASH}){pullRequest{number autoMergeRequest{enabledAt}}}}","variables":{"id":pr["node_id"]}})
            enabled=((mutation.get("data") or {}).get("enablePullRequestAutoMerge") or {}).get("pullRequest") or {}
            success=enabled.get("number")==number and bool((enabled.get("autoMergeRequest") or {}).get("enabledAt"))
            results.append({"number":number,"status":"AUTO_MERGE_ENABLED" if success else "BLOCKED","reasons":[] if success else ["GITHUB_AUTO_MERGE_MUTATION_REJECTED"],"head_sha":sha})
        return {"protocol":PROTOCOL,"repository":self.repository,"scanned":len(results),"results":results,"merge_mode":"GITHUB_AUTO_MERGE_ONLY","direct_merge":False,"branch_protection_bypass":False}

def run_cycle()->dict[str,Any]:
    token=os.environ.get("IAO_GITHUB_TOKEN") or os.environ.get("GH_TOKEN") or ""
    if not token: return {"protocol":PROTOCOL,"status":"BLOCKED","reason":"IAO_GITHUB_TOKEN_OR_GH_TOKEN_NOT_CONFIGURED"}
    try: return GitHubAutoMerge(token,os.environ.get("GITHUB_REPOSITORY","alejandrofrigo/IAO")).scan()
    except Exception as exc: return {"protocol":PROTOCOL,"status":"BLOCKED","reason":type(exc).__name__}
