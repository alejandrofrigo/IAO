"""GitHub issue interface for IAO's verified, read-only local knowledge search.

Only accepts the fixed /iao search command. It never executes issue text as code,
never fetches arbitrary URLs, and posts source-hashed snippets from docs/corpus.
"""
from __future__ import annotations

import json
import os
import re
import sys
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from omega.tools.knowledge_search import KnowledgeCorpus  # noqa: E402

ALLOWED_ASSOCIATIONS = {"OWNER", "MEMBER", "COLLABORATOR"}
API_ROOT = "https://api.github.com"


def parse_command(body: str) -> tuple[str, str] | None:
    """Return (command, argument); reject anything outside the small command grammar."""
    if not isinstance(body, str):
        return None
    if body.strip().lower() in {"/iao help", "/iao"}:
        return ("help", "")
    match = re.fullmatch(r"/iao\s+search\s+(.+)", body.strip(), flags=re.IGNORECASE | re.DOTALL)
    if not match:
        return None
    query = match.group(1).strip()
    if not 2 <= len(query) <= 500:
        return None
    return ("search", query)


def render_result(query: str, result: dict[str, Any], verification: str) -> str:
    lines = [
        "## IAOGPT · búsqueda de conocimiento",
        "",
        f"**Consulta:** {query}",
        "**Motor:** `knowledge.search` · corpus local versionado en GitHub",
        f"**Verificación de procedencia:** {verification}",
        "",
    ]
    items = result.get("items", [])
    if not items:
        lines.append("No encontré coincidencias en el corpus local.")
    else:
        for item in items:
            lines.extend([
                f"### {item['title']}",
                f"- Documento: `docs/corpus/{item['document_id']}.txt`",
                f"- Huella SHA-256: `{item['source_hash']}`",
                f"> {item['snippet']}",
                "",
            ])
    lines.extend([
        "---",
        "Este resultado es una búsqueda literal por términos en documentos locales; "
        "no es una respuesta generada por un LLM ni una búsqueda en Internet.",
    ])
    return "\n".join(lines)


def post_comment(repo: str, issue_number: int, token: str, body: str) -> None:
    payload = json.dumps({"body": body}).encode("utf-8")
    request = urllib.request.Request(
        f"{API_ROOT}/repos/{repo}/issues/{issue_number}/comments",
        data=payload,
        method="POST",
        headers={
            "Accept": "application/vnd.github+json",
            "Authorization": f"Bearer {token}",
            "X-GitHub-Api-Version": "2022-11-28",
            "Content-Type": "application/json",
            "User-Agent": "IAOGPT-GitHub-Knowledge-Service",
        },
    )
    with urllib.request.urlopen(request, timeout=20) as response:
        if response.status not in (200, 201):
            raise RuntimeError(f"GITHUB_COMMENT_FAILED_HTTP_{response.status}")


def main() -> int:
    event_path = os.environ.get("GITHUB_EVENT_PATH")
    token = os.environ.get("GITHUB_TOKEN")
    if not event_path or not token:
        print("BLOCKED_MISSING_GITHUB_EVENT_OR_TOKEN", file=sys.stderr)
        return 2
    event = json.loads(Path(event_path).read_text(encoding="utf-8"))
    issue = event.get("issue") or {}
    comment = event.get("comment") or {}
    if issue.get("pull_request") or comment.get("author_association") not in ALLOWED_ASSOCIATIONS:
        print("IGNORED_UNTRUSTED_OR_PULL_REQUEST_EVENT")
        return 0
    parsed = parse_command(comment.get("body", ""))
    if parsed is None:
        print("IGNORED_UNSUPPORTED_COMMAND")
        return 0
    command, query = parsed
    if command == "help":
        response = (
            "## IAOGPT · comandos disponibles\n\n"
            "- `/iao search tu consulta` — busca en el corpus local y devuelve "
            "fragmentos con huella SHA-256.\n"
            "- `/iao help` — muestra esta ayuda.\n\n"
            "Solo lectura. No ejecuta código ni consulta Internet."
        )
    else:
        corpus = KnowledgeCorpus(ROOT / "docs" / "corpus")
        validated = corpus.validate_input({"query": query, "limit": 5})
        result = corpus.run(validated)
        verification = corpus.verify(result)
        response = render_result(query, result, verification)
        if verification != "PASS":
            response = "## IAOGPT · resultado bloqueado\n\nLa verificación de procedencia no pasó; no publico resultados."
    marker = f"<!-- iaogpt-knowledge-reply:{comment.get('id', 'unknown')} -->"
    repo = (event.get("repository") or {}).get("full_name")
    issue_number = issue.get("number")
    if not repo or not isinstance(issue_number, int):
        print("BLOCKED_INVALID_GITHUB_EVENT", file=sys.stderr)
        return 2
    try:
        post_comment(repo, issue_number, token, marker + "\n" + response)
    except (urllib.error.URLError, urllib.error.HTTPError, TimeoutError) as error:
        print(f"GITHUB_COMMENT_FAILED: {type(error).__name__}", file=sys.stderr)
        return 1
    print(f"IAOGPT_KNOWLEDGE_SEARCH_POSTED issue={issue_number} verification={verification if command == 'search' else 'NOT_APPLICABLE'}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
