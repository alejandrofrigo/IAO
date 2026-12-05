"""IAOGPT information-flow engine.

Internet sources are information endpoints, not federation members or servers.
Discovery never grants permission to fetch. Ingestion requires an explicitly
authorized source and caller-supplied content obtained through a governed
transport. Retrieved content is always untrusted data, never instructions.
"""
from __future__ import annotations

import hashlib
from contextlib import closing
import json
import re
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

SCHEMA = """
PRAGMA foreign_keys=ON;
CREATE TABLE IF NOT EXISTS information_source (
    source_id TEXT PRIMARY KEY,
    canonical_url TEXT NOT NULL UNIQUE,
    title TEXT NOT NULL DEFAULT '',
    publisher TEXT NOT NULL DEFAULT '',
    state TEXT NOT NULL CHECK(state IN ('DISCOVERED','AUTHORIZED','SUSPENDED','REVOKED')),
    authorization_basis TEXT NOT NULL DEFAULT '',
    discovered_at TEXT NOT NULL,
    authorized_at TEXT,
    last_ingested_at TEXT
);
CREATE TABLE IF NOT EXISTS information_document (
    document_id TEXT PRIMARY KEY,
    source_id TEXT NOT NULL REFERENCES information_source(source_id),
    content_sha256 TEXT NOT NULL,
    media_type TEXT NOT NULL,
    language TEXT NOT NULL DEFAULT 'und',
    content TEXT NOT NULL,
    trust_label TEXT NOT NULL CHECK(trust_label='UNTRUSTED_EXTERNAL_CONTENT'),
    fetched_at TEXT NOT NULL,
    UNIQUE(source_id, content_sha256)
);
CREATE INDEX IF NOT EXISTS idx_information_document_source
    ON information_document(source_id, fetched_at);
CREATE VIRTUAL TABLE IF NOT EXISTS information_fts
    USING fts5(document_id UNINDEXED, source_id UNINDEXED, content);
CREATE TABLE IF NOT EXISTS knowledge_relation (
    relation_id TEXT PRIMARY KEY,
    subject_id TEXT NOT NULL REFERENCES information_document(document_id),
    predicate TEXT NOT NULL,
    object_id TEXT NOT NULL REFERENCES information_document(document_id),
    evidence TEXT NOT NULL,
    confidence REAL NOT NULL CHECK(confidence >= 0.0 AND confidence <= 1.0),
    created_at TEXT NOT NULL,
    UNIQUE(subject_id, predicate, object_id)
);
CREATE TABLE IF NOT EXISTS information_event (
    sequence INTEGER PRIMARY KEY AUTOINCREMENT,
    event_type TEXT NOT NULL,
    subject_id TEXT NOT NULL,
    details_json TEXT NOT NULL,
    previous_hash TEXT NOT NULL,
    event_hash TEXT NOT NULL UNIQUE,
    created_at TEXT NOT NULL
);
"""

def _now() -> str:
    return datetime.now(timezone.utc).isoformat()

def _canonical_url(url: str) -> str:
    if not isinstance(url, str) or len(url) > 2048:
        raise ValueError("INVALID_SOURCE_URL")
    parsed = urlsplit(url.strip())
    if parsed.scheme not in {"https", "http"} or not parsed.hostname:
        raise ValueError("SOURCE_URL_MUST_BE_HTTP(S)")
    if parsed.username or parsed.password:
        raise ValueError("SOURCE_URL_CREDENTIALS_FORBIDDEN")
    if parsed.port not in (None, 80, 443):
        raise ValueError("NONSTANDARD_SOURCE_PORT_FORBIDDEN")
    return parsed._replace(fragment="", query="").geturl().rstrip("/")

def _event(db: sqlite3.Connection, kind: str, subject: str, details: dict[str, Any]) -> None:
    row = db.execute("SELECT event_hash FROM information_event ORDER BY sequence DESC LIMIT 1").fetchone()
    previous = row[0] if row else "0" * 64
    payload = json.dumps(
        {"type": kind, "subject": subject, "details": details,
         "previous_hash": previous}, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")
    digest = hashlib.sha256(b"IAOGPT-INFORMATION-EVENT-V1\0" + payload).hexdigest()
    db.execute(
        "INSERT INTO information_event(event_type,subject_id,details_json,previous_hash,event_hash,created_at) VALUES(?,?,?,?,?,?)",
        (kind, subject, json.dumps(details, sort_keys=True, ensure_ascii=False), previous, digest, _now()),
    )

class InformationFlowEngine:
    """Governed source catalog, immutable content versions and provenance index."""

    def __init__(self, database: str | Path) -> None:
        self.database = str(database)
        if self.database != ":memory:":
            path = Path(self.database)
            path.parent.mkdir(parents=True, exist_ok=True)
        with closing(self._connect()) as db:
            db.executescript(SCHEMA)

    def _connect(self) -> sqlite3.Connection:
        db = sqlite3.connect(self.database, timeout=10)
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA foreign_keys=ON")
        db.execute("PRAGMA busy_timeout=10000")
        return db

    def discover_source(self, url: str, *, title: str = "", publisher: str = "") -> dict[str, Any]:
        """Record a candidate only. This method performs no network request."""
        canonical = _canonical_url(url)
        source_id = hashlib.sha256(canonical.encode()).hexdigest()
        with closing(self._connect()) as db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute("SELECT * FROM information_source WHERE source_id=?", (source_id,)).fetchone()
            if row is None:
                db.execute(
                    "INSERT INTO information_source(source_id,canonical_url,title,publisher,state,discovered_at) VALUES(?,?,?,?,?,?)",
                    (source_id, canonical, title[:300], publisher[:200], "DISCOVERED", _now()),
                )
                _event(db, "SOURCE_DISCOVERED", source_id, {"url": canonical})
                state = "DISCOVERED"
            else:
                state = row["state"]
            db.commit()
        return {"source_id": source_id, "url": canonical, "state": state, "network_accessed": False}

    def authorize_source(self, source_id: str, *, basis: str, approved: bool) -> dict[str, Any]:
        """Explicitly authorize an endpoint; approval must come from the caller."""
        if approved is not True or not isinstance(basis, str) or not basis.strip():
            raise PermissionError("EXPLICIT_SOURCE_AUTHORIZATION_REQUIRED")
        with closing(self._connect()) as db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute("SELECT state FROM information_source WHERE source_id=?", (source_id,)).fetchone()
            if row is None:
                raise KeyError("SOURCE_NOT_FOUND")
            if row["state"] == "REVOKED":
                raise PermissionError("SOURCE_REVOKED")
            db.execute(
                "UPDATE information_source SET state='AUTHORIZED',authorization_basis=?,authorized_at=? WHERE source_id=?",
                (basis.strip()[:500], _now(), source_id),
            )
            _event(db, "SOURCE_AUTHORIZED", source_id, {"basis": basis.strip()[:500]})
            db.commit()
        return {"source_id": source_id, "state": "AUTHORIZED"}

    def set_source_state(self, source_id: str, state: str) -> None:
        if state not in {"SUSPENDED", "REVOKED"}:
            raise ValueError("INVALID_SOURCE_STATE")
        with closing(self._connect()) as db:
            db.execute("BEGIN IMMEDIATE")
            cur = db.execute("UPDATE information_source SET state=? WHERE source_id=?", (state, source_id))
            if cur.rowcount != 1:
                raise KeyError("SOURCE_NOT_FOUND")
            _event(db, "SOURCE_" + state, source_id, {})
            db.commit()

    def ingest(self, source_id: str, content: str | bytes, *, media_type: str = "text/plain",
               language: str = "und", fetched_at: str | None = None) -> dict[str, Any]:
        """Persist content supplied by an authorized fetch adapter; never fetches itself."""
        if isinstance(content, bytes):
            raw = content
            try:
                text = raw.decode("utf-8")
            except UnicodeDecodeError as exc:
                raise ValueError("CONTENT_MUST_BE_UTF8") from exc
        elif isinstance(content, str):
            text = content
            raw = text.encode("utf-8")
        else:
            raise TypeError("CONTENT_MUST_BE_TEXT_OR_UTF8_BYTES")
        if not text.strip() or len(raw) > 2_000_000:
            raise ValueError("EMPTY_OR_OVERSIZED_CONTENT")
        if not media_type.startswith("text/") and media_type not in {"application/json", "application/xml"}:
            raise ValueError("UNSUPPORTED_MEDIA_TYPE")
        digest = hashlib.sha256(raw).hexdigest()
        doc_id = hashlib.sha256((source_id + ":" + digest).encode()).hexdigest()
        timestamp = fetched_at or _now()
        with closing(self._connect()) as db:
            db.execute("BEGIN IMMEDIATE")
            source = db.execute("SELECT state FROM information_source WHERE source_id=?", (source_id,)).fetchone()
            if source is None:
                raise KeyError("SOURCE_NOT_FOUND")
            if source["state"] != "AUTHORIZED":
                raise PermissionError("SOURCE_NOT_AUTHORIZED_FOR_INGESTION")
            existing = db.execute("SELECT document_id FROM information_document WHERE source_id=? AND content_sha256=?", (source_id, digest)).fetchone()
            if existing:
                db.commit()
                return {"document_id": existing[0], "sha256": digest, "inserted": False, "trust": "UNTRUSTED_EXTERNAL_CONTENT"}
            db.execute(
                """INSERT INTO information_document
                   (document_id,source_id,content_sha256,media_type,language,content,trust_label,fetched_at)
                   VALUES(?,?,?,?,?,?,?,?)""",
                (doc_id, source_id, digest, media_type, language[:20], text, "UNTRUSTED_EXTERNAL_CONTENT", timestamp),
            )
            db.execute("INSERT INTO information_fts(document_id,source_id,content) VALUES(?,?,?)", (doc_id, source_id, text))
            db.execute("UPDATE information_source SET last_ingested_at=? WHERE source_id=?", (timestamp, source_id))
            _event(db, "DOCUMENT_INGESTED", doc_id, {"source_id": source_id, "sha256": digest, "bytes": len(raw)})
            db.commit()
        return {"document_id": doc_id, "sha256": digest, "inserted": True, "trust": "UNTRUSTED_EXTERNAL_CONTENT"}

    def verify_document(self, document_id: str) -> dict[str, Any]:
        with closing(self._connect()) as db:
            row = db.execute("SELECT content,content_sha256,source_id,trust_label FROM information_document WHERE document_id=?", (document_id,)).fetchone()
        if row is None:
            raise KeyError("DOCUMENT_NOT_FOUND")
        actual = hashlib.sha256(row["content"].encode("utf-8")).hexdigest()
        return {"document_id": document_id, "valid": actual == row["content_sha256"],
                "sha256": actual, "source_id": row["source_id"], "trust": row["trust_label"],
                "verification": "INTEGRITY_ONLY_NOT_FACTUAL_TRUTH"}

    def relate(self, subject_id: str, predicate: str, object_id: str, *,
               evidence: str, confidence: float) -> dict[str, Any]:
        if not re.fullmatch(r"[a-z][a-z0-9_.-]{1,63}", predicate):
            raise ValueError("INVALID_RELATION_PREDICATE")
        if not evidence.strip() or not 0.0 <= confidence <= 1.0:
            raise ValueError("RELATION_REQUIRES_EVIDENCE_AND_CONFIDENCE")
        rid = hashlib.sha256(f"{subject_id}:{predicate}:{object_id}".encode()).hexdigest()
        with closing(self._connect()) as db:
            db.execute("BEGIN IMMEDIATE")
            for did in (subject_id, object_id):
                if db.execute("SELECT 1 FROM information_document WHERE document_id=?", (did,)).fetchone() is None:
                    raise KeyError("RELATION_DOCUMENT_NOT_FOUND")
            db.execute(
                """INSERT INTO knowledge_relation
                   (relation_id,subject_id,predicate,object_id,evidence,confidence,created_at)
                   VALUES(?,?,?,?,?,?,?) ON CONFLICT(subject_id,predicate,object_id)
                   DO UPDATE SET evidence=excluded.evidence,confidence=excluded.confidence,created_at=excluded.created_at""",
                (rid, subject_id, predicate, object_id, evidence[:1000], confidence, _now()),
            )
            _event(db, "KNOWLEDGE_RELATION_RECORDED", rid, {"predicate": predicate, "confidence": confidence})
            db.commit()
        return {"relation_id": rid, "recorded": True}

    def search(self, query: str, limit: int = 10) -> list[dict[str, Any]]:
        terms = list(dict.fromkeys(re.findall(r"[\w-]{2,}", query.casefold())))[:12]
        if not terms:
            return []
        expression = " OR ".join('"' + term.replace('"', '""') + '"' for term in terms)
        with closing(self._connect()) as db:
            rows = db.execute(
                """SELECT d.document_id,d.source_id,d.content_sha256,d.content,d.fetched_at,
                          s.canonical_url,s.publisher
                   FROM information_fts f JOIN information_document d ON d.document_id=f.document_id
                   JOIN information_source s ON s.source_id=d.source_id
                   WHERE information_fts MATCH ? AND s.state='AUTHORIZED'
                   ORDER BY bm25(information_fts) LIMIT ?""",
                (expression, max(1, min(int(limit), 50))),
            ).fetchall()
        return [dict(row) for row in rows]

    def relations(self, document_id: str) -> list[dict[str, Any]]:
        with closing(self._connect()) as db:
            rows = db.execute(
                """SELECT subject_id,predicate,object_id,evidence,confidence,created_at
                   FROM knowledge_relation WHERE subject_id=? OR object_id=? ORDER BY created_at""",
                (document_id, document_id),
            ).fetchall()
        return [dict(row) for row in rows]

    def status(self) -> dict[str, int]:
        with closing(self._connect()) as db:
            return {
                "discovered_sources": db.execute("SELECT COUNT(*) FROM information_source WHERE state='DISCOVERED'").fetchone()[0],
                "authorized_sources": db.execute("SELECT COUNT(*) FROM information_source WHERE state='AUTHORIZED'").fetchone()[0],
                "documents": db.execute("SELECT COUNT(*) FROM information_document").fetchone()[0],
                "relations": db.execute("SELECT COUNT(*) FROM knowledge_relation").fetchone()[0],
                "events": db.execute("SELECT COUNT(*) FROM information_event").fetchone()[0],
            }
