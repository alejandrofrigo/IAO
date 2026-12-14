from __future__ import annotations

import hashlib

from omega import knowledge_store


def test_ingest_search_is_repeatable_and_reports_source_hash(monkeypatch, tmp_path):
    corpus = tmp_path / "corpus"
    corpus.mkdir()
    document = corpus / "guide.md"
    document.write_text(
        "# Distributed task service\n\n"
        "IAOGPT knowledge tasks retain durable evidence and recover interrupted work.\n",
        encoding="utf-8",
    )
    database = tmp_path / "state" / "knowledge.sqlite3"
    monkeypatch.setenv("IAO_CORPUS_DIR", str(corpus))
    monkeypatch.setenv("IAO_KNOWLEDGE_DB_PATH", str(database))

    first = knowledge_store.ingest()
    second = knowledge_store.ingest()
    hits = knowledge_store.search("durable evidence recover", limit=3)

    assert first["indexed_sources"] == 1
    assert first["total_knowledge_chunks"] == 1
    assert second["files_indexed_or_updated"] == 0
    assert hits
    assert hits[0]["source"] == "guide.md"
    assert hits[0]["sha256"] == hashlib.sha256(document.read_bytes()).hexdigest()
    assert knowledge_store.status()["database_exists"] is True


def test_ingest_removes_deleted_documents(monkeypatch, tmp_path):
    corpus = tmp_path / "corpus"
    corpus.mkdir()
    document = corpus / "temporary.txt"
    document.write_text("temporary federated knowledge", encoding="utf-8")
    monkeypatch.setenv("IAO_CORPUS_DIR", str(corpus))
    monkeypatch.setenv("IAO_KNOWLEDGE_DB_PATH", str(tmp_path / "state" / "knowledge.sqlite3"))

    knowledge_store.ingest()
    document.unlink()
    result = knowledge_store.ingest()

    assert result["indexed_sources"] == 0
    assert knowledge_store.search("temporary federated knowledge") == []


def test_search_handles_empty_and_limits_results(monkeypatch, tmp_path):
    monkeypatch.setenv("IAO_KNOWLEDGE_DB_PATH", str(tmp_path / "knowledge.sqlite3"))
    assert knowledge_store.search("") == []
    assert knowledge_store.search("   ") == []
    assert knowledge_store.search("valid query", limit=100) == []

def test_database_defaults_to_persistent_state_directory(monkeypatch, tmp_path):
    corpus = tmp_path / "corpus"
    corpus.mkdir()
    (corpus / "guide.md").write_text("Persistent node-local knowledge index.", encoding="utf-8")
    state = tmp_path / "persistent-state"
    monkeypatch.setenv("IAO_CORPUS_DIR", str(corpus))
    monkeypatch.setenv("IAO_STATE_DIR", str(state))
    monkeypatch.delenv("IAO_KNOWLEDGE_DB_PATH", raising=False)

    report = knowledge_store.ingest()

    assert report["database"] == str(state / "iao-knowledge.db")
    assert (state / "iao-knowledge.db").is_file()
