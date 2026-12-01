import json
from datetime import datetime, timezone

from omega.cognitive_runtime import CognitiveQueue, CognitiveWorker
from omega.store import Store


class ProposalModel:
    def chat(self, messages):
        packet = json.loads(messages[-1]["content"])
        assert "protocol" in packet["instruction"]
        assert "'iao-cognitive/1'" in packet["instruction"]
        now = datetime.now(timezone.utc).isoformat()
        return json.dumps({
            "protocol": "iao-cognitive/1",
            "proposal_id": "proposal-test-1",
            "task_id": packet["task_id"],
            "correlation_id": packet["correlation_id"],
            "created_at": now,
            "engine": "test-model",
            "summary": "Propuesta de análisis",
            "assumptions": [],
            "steps": ["Analizar el objetivo"],
            "uncertainties": [],
            "expected_evidence": ["Informe verificable"],
            "provenance": {
                "origin": "model_provider",
                "trust": "untrusted",
                "actor_id": "test-model"
            }
        })


def test_cognitive_queue_persists_and_owner_scopes_reads(tmp_path):
    store = Store(tmp_path / "iao.db", audit_key=b"x" * 32)
    queue = CognitiveQueue(store)
    task_id = queue.submit("operator:test", "Analizar continuidad")
    assert queue.get(task_id, "operator:test")["state"] == "QUEUED"
    assert queue.get(task_id, "operator:other") is None
    store.close()

    reopened = Store(tmp_path / "iao.db", audit_key=b"x" * 32)
    queue2 = CognitiveQueue(reopened)
    assert queue2.get(task_id, "operator:test")["state"] == "QUEUED"
    reopened.close()


def test_cognitive_queue_additively_migrates_existing_table(tmp_path):
    store = Store(tmp_path / "iao.db", audit_key=b"x" * 32)
    with store.lock:
        store.db.execute("""
            CREATE TABLE cognitive_task (
                id TEXT PRIMARY KEY,
                owner TEXT NOT NULL,
                objective TEXT NOT NULL,
                context_json TEXT NOT NULL,
                state TEXT NOT NULL,
                proposal_json TEXT,
                error_code TEXT,
                lease_owner TEXT,
                lease_until TEXT,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            )
        """)
    CognitiveQueue(store)
    columns = {
        row["name"] for row in store.db.execute(
            "PRAGMA table_info(cognitive_task)"
        )
    }
    assert {"correlation_id", "idempotency_key", "request_digest", "attempt_count", "max_attempts", "next_attempt_at", "last_error_code", "lease_token"} <= columns
    store.close()


def test_cognitive_queue_idempotency_suppresses_duplicates_and_rejects_key_reuse(tmp_path):
    store = Store(tmp_path / "iao.db", audit_key=b"x" * 32)
    queue = CognitiveQueue(store)
    key = "cognitive-idempotency-key-0001"
    first = queue.submit(
        "operator:test", "Persistir una sola tarea",
        [{"source": "test"}], idempotency_key=key,
    )
    duplicate = queue.submit(
        "operator:test", "Persistir una sola tarea",
        [{"source": "test"}], idempotency_key=key,
    )
    assert duplicate == first
    try:
        queue.submit(
            "operator:test", "Otro objetivo",
            [{"source": "test"}], idempotency_key=key,
        )
    except ValueError as exc:
        assert str(exc) == "IDEMPOTENCY_KEY_CONFLICT"
    else:
        raise AssertionError("reusing an idempotency key with a new body must fail")
    other_owner = queue.submit(
        "operator:other", "Otro objetivo",
        [{"source": "test"}], idempotency_key=key,
    )
    assert other_owner != first
    store.close()


def test_cognitive_queue_rejects_unbounded_or_non_json_context(tmp_path):
    store = Store(tmp_path / "iao.db", audit_key=b"x" * 32)
    queue = CognitiveQueue(store)
    deeply_nested = []
    cursor = deeply_nested
    for _ in range(14):
        child = []
        cursor.append(child)
        cursor = child
    for invalid in (deeply_nested, [float("nan")], [object()]):
        try:
            queue.submit("operator:test", "Validar contexto", invalid)
        except ValueError as exc:
            assert str(exc) == "INVALID_COGNITIVE_CONTEXT"
        else:
            raise AssertionError("invalid context must be rejected")
    store.close()


def test_cognitive_worker_stores_proposal_not_execution(tmp_path):
    store = Store(tmp_path / "iao.db", audit_key=b"x" * 32)
    queue = CognitiveQueue(store)
    task_id = queue.submit("operator:test", "Diseñar una mejora")
    heartbeats = []
    worker = CognitiveWorker(
        queue, ProposalModel(), worker_id="worker-test",
        heartbeat_callback=heartbeats.append,
    )
    assert worker.run_once() is True
    assert heartbeats and isinstance(heartbeats[0], str)
    result = queue.get(task_id, "operator:test")
    assert result["state"] == "PROPOSED"
    assert result["proposal"]["authority"] == "proposal_only"
    assert result["proposal"]["provenance"]["trust"] == "untrusted"
    store.close()


def test_cognitive_worker_rejects_proposal_with_wrong_correlation_id(tmp_path):
    class WrongCorrelationModel(ProposalModel):
        def chat(self, messages):
            result = json.loads(super().chat(messages))
            result["correlation_id"] = "wrong-correlation-id"
            return json.dumps(result)

    store = Store(tmp_path / "iao.db", audit_key=b"x" * 32)
    queue = CognitiveQueue(store)
    task_id = queue.submit("operator:test", "Vincular propuesta a tarea")
    worker = CognitiveWorker(queue, WrongCorrelationModel(), worker_id="worker-test")
    assert worker.run_once() is True
    result = queue.get(task_id, "operator:test")
    assert result["state"] == "FAILED"
    assert result["error_code"] == "INVALID_MODEL_PROPOSAL"
    store.close()


def test_cognitive_queue_reclaims_expired_lease_after_worker_restart(tmp_path):
    store = Store(tmp_path / "iao.db", audit_key=b"x" * 32)
    queue = CognitiveQueue(store)
    task_id = queue.submit("operator:test", "Recuperar tras reinicio")
    first = queue.claim("worker-before-restart", lease_seconds=10)
    assert first["id"] == task_id
    with store.lock:
        store.db.execute(
            "UPDATE cognitive_task SET lease_until=? WHERE id=?",
            ("2000-01-01T00:00:00+00:00", task_id),
        )
    store.close()

    reopened = Store(tmp_path / "iao.db", audit_key=b"x" * 32)
    recovered_queue = CognitiveQueue(reopened)
    recovered = recovered_queue.claim("worker-after-restart", lease_seconds=30)
    assert recovered["id"] == task_id
    assert recovered["lease_owner"] == "worker-after-restart"
    assert recovered_queue.finish(
        task_id, "worker-before-restart", first["lease_token"], error_code="STALE",
    ) is False
    assert recovered_queue.get(task_id, "operator:test")["state"] == "RUNNING"
    assert any(
        event["event_type"] == "COGNITIVE_TASK_LEASE_RECLAIMED"
        for event in reopened._all_events()
    )
    reopened.close()


def test_cognitive_queue_renews_only_current_unexpired_lease(tmp_path):
    store = Store(tmp_path / "iao.db", audit_key=b"x" * 32)
    queue = CognitiveQueue(store)
    task_id = queue.submit("operator:test", "Renovar lease")
    claimed = queue.claim("worker-a", lease_seconds=10)
    assert claimed["id"] == task_id
    assert queue.renew_lease(task_id, "worker-a", claimed["lease_token"], 30) is True
    with store.lock:
        lease = store.db.execute(
            "SELECT lease_until FROM cognitive_task WHERE id=?", (task_id,)
        ).fetchone()["lease_until"]
    assert datetime.fromisoformat(lease) > datetime.now(timezone.utc)
    assert queue.renew_lease(task_id, "worker-b", claimed["lease_token"], 30) is False
    with store.lock:
        store.db.execute(
            "UPDATE cognitive_task SET lease_until=? WHERE id=?",
            ("2000-01-01T00:00:00+00:00", task_id),
        )
    assert queue.renew_lease(task_id, "worker-a", claimed["lease_token"], 30) is False
    assert any(
        event["event_type"] == "COGNITIVE_TASK_LEASE_RENEWED"
        for event in store._all_events()
    )
    store.close()


def test_cognitive_queue_rejects_stale_worker_completion(tmp_path):
    store = Store(tmp_path / "iao.db", audit_key=b"x" * 32)
    queue = CognitiveQueue(store)
    task_id = queue.submit("operator:test", "Objetivo")
    claimed = queue.claim("worker-a", lease_seconds=10)
    assert claimed["id"] == task_id
    assert queue.finish(task_id, "worker-b", claimed["lease_token"], error_code="SHOULD_NOT_WRITE") is False
    assert queue.get(task_id, "operator:test")["state"] == "RUNNING"
    store.close()



def test_cognitive_queue_retries_transient_failures_with_bounded_backoff(tmp_path):
    store = Store(tmp_path / "iao.db", audit_key=b"x" * 32)
    queue = CognitiveQueue(store)
    task_id = queue.submit("operator:test", "Reintentar fallo transitorio")

    first = queue.claim("worker-a", lease_seconds=30)
    assert first["attempt_count"] == 1
    assert queue.finish(task_id, "worker-a", first["lease_token"], error_code="MODEL_PROVIDER_FAILURE") is True
    scheduled = queue.get(task_id, "operator:test")
    assert scheduled["state"] == "QUEUED"
    assert scheduled["attempt_count"] == 1
    assert scheduled["last_error_code"] == "MODEL_PROVIDER_FAILURE"
    assert scheduled["next_attempt_at"] is not None

    assert queue.claim("worker-b", lease_seconds=30) is None
    with store.lock:
        store.db.execute(
            "UPDATE cognitive_task SET next_attempt_at=? WHERE id=?",
            ("2000-01-01T00:00:00+00:00", task_id),
        )
    second = queue.claim("worker-b", lease_seconds=30)
    assert second["attempt_count"] == 2
    assert queue.finish(task_id, "worker-b", second["lease_token"], error_code="MODEL_TIMEOUT") is True

    with store.lock:
        store.db.execute(
            "UPDATE cognitive_task SET next_attempt_at=? WHERE id=?",
            ("2000-01-01T00:00:00+00:00", task_id),
        )
    third = queue.claim("worker-c", lease_seconds=30)
    assert third["attempt_count"] == 3
    assert queue.finish(task_id, "worker-c", third["lease_token"], error_code="MODEL_PROVIDER_FAILURE") is True
    failed = queue.get(task_id, "operator:test")
    assert failed["state"] == "FAILED"
    assert failed["error_code"] == "RETRY_EXHAUSTED"
    assert failed["last_error_code"] == "MODEL_PROVIDER_FAILURE"
    assert failed["next_attempt_at"] is None
    store.close()


def test_cognitive_queue_does_not_retry_invalid_model_proposals(tmp_path):
    store = Store(tmp_path / "iao.db", audit_key=b"x" * 32)
    queue = CognitiveQueue(store)
    task_id = queue.submit("operator:test", "No reintentar propuesta inválida")
    claimed = queue.claim("worker-a", lease_seconds=30)
    assert claimed["id"] == task_id
    assert queue.finish(task_id, "worker-a", claimed["lease_token"], error_code="INVALID_MODEL_PROPOSAL") is True
    result = queue.get(task_id, "operator:test")
    assert result["state"] == "FAILED"
    assert result["error_code"] == "INVALID_MODEL_PROPOSAL"
    assert result["attempt_count"] == 1
    assert result["next_attempt_at"] is None
    store.close()


def test_cognitive_queue_dead_letters_crash_loop_after_attempt_limit(tmp_path):
    store = Store(tmp_path / "iao.db", audit_key=b"x" * 32)
    queue = CognitiveQueue(store)
    task_id = queue.submit("operator:test", "Limitar reinicios sin completar")
    for worker_id in ("worker-a", "worker-b", "worker-c"):
        claimed = queue.claim(worker_id, lease_seconds=30)
        assert claimed["id"] == task_id
        with store.lock:
            store.db.execute(
                "UPDATE cognitive_task SET lease_until=? WHERE id=?",
                ("2000-01-01T00:00:00+00:00", task_id),
            )
    assert queue.claim("worker-d", lease_seconds=30) is None
    result = queue.get(task_id, "operator:test")
    assert result["state"] == "FAILED"
    assert result["error_code"] == "RETRY_EXHAUSTED"
    assert result["attempt_count"] == 3
    assert any(
        event["event_type"] == "COGNITIVE_TASK_RETRY_EXHAUSTED"
        for event in store._all_events()
    )
    store.close()



def test_cognitive_queue_stats_report_states_without_task_payloads(tmp_path):
    store = Store(tmp_path / "iao.db", audit_key=b"x" * 32)
    queue = CognitiveQueue(store)
    queued_id = queue.submit("operator:test", "Métrica de cola")
    running_id = queue.submit("operator:test", "Métrica de tarea activa")
    assert queue.claim("worker-a", lease_seconds=30)["id"] == queued_id
    snapshot = queue.stats()
    assert snapshot["total_tasks"] == 2
    assert snapshot["states"] == {"RUNNING": 1, "QUEUED": 1}
    assert snapshot["running"] == 1
    assert snapshot["queued_ready"] == 1
    assert snapshot["queued_delayed"] == 0
    assert snapshot["expired_leases"] == 0
    assert snapshot["attempts_total"] == 1
    assert "objective" not in snapshot
    assert "owner" not in snapshot
    assert running_id != queued_id
    # Owner-scoped retrieval remains syntactically valid and exposes retry metadata.
    task = queue.get(queued_id, "operator:test")
    assert task["attempt_count"] == 1
    assert task["max_attempts"] == 3
    store.close()


def _claim_cognitive_task_from_process(db_path, worker_id, barrier, result_queue):
    store = Store(db_path, audit_key=b"cognitive-multiprocess-test-key-0001")
    try:
        queue = CognitiveQueue(store)
        barrier.wait(timeout=10)
        claimed = queue.claim(worker_id, lease_seconds=30)
        result_queue.put((worker_id, claimed["id"] if claimed else None))
    finally:
        store.close()


def test_sqlite_cognitive_claim_is_exclusive_across_processes(tmp_path):
    import multiprocessing

    db_path = str(tmp_path / "cognitive-multiprocess.db")
    store = Store(db_path, audit_key=b"cognitive-multiprocess-test-key-0001")
    queue = CognitiveQueue(store)
    task_id = queue.submit("operator:test", "Un solo proceso debe reclamar")
    store.close()

    context = multiprocessing.get_context("spawn")
    barrier = context.Barrier(2)
    result_queue = context.Queue()
    workers = [
        context.Process(
            target=_claim_cognitive_task_from_process,
            args=(db_path, f"worker-{index}", barrier, result_queue),
        )
        for index in range(2)
    ]
    for worker in workers:
        worker.start()
    for worker in workers:
        worker.join(timeout=20)

    assert all(not worker.is_alive() for worker in workers)
    assert all(worker.exitcode == 0 for worker in workers)
    results = [result_queue.get(timeout=2) for _ in workers]
    winners = [(worker_id, claimed_id) for worker_id, claimed_id in results if claimed_id]
    assert len(winners) == 1
    assert winners[0][1] == task_id

    reopened = Store(db_path, audit_key=b"cognitive-multiprocess-test-key-0001")
    current = CognitiveQueue(reopened).get(task_id, "operator:test")
    assert current["state"] == "RUNNING"
    assert current["lease_owner"] == winners[0][0]
    reopened.close()


def test_cognitive_queue_rejects_stale_attempt_from_same_worker_id(tmp_path):
    store = Store(tmp_path / "iao.db", audit_key=b"x" * 32)
    queue = CognitiveQueue(store)
    task_id = queue.submit("operator:test", "Fencing por intento")
    old_claim = queue.claim("reused-worker", lease_seconds=10)
    with store.lock:
        store.db.execute(
            "UPDATE cognitive_task SET lease_until=? WHERE id=?",
            ("2000-01-01T00:00:00+00:00", task_id),
        )
    new_claim = queue.claim("reused-worker", lease_seconds=30)
    assert new_claim["lease_token"] != old_claim["lease_token"]
    assert queue.finish(
        task_id, "reused-worker", old_claim["lease_token"],
        error_code="STALE_OLD_ATTEMPT",
    ) is False
    assert queue.renew_lease(
        task_id, "reused-worker", old_claim["lease_token"], 30,
    ) is False
    assert queue.finish(
        task_id, "reused-worker", new_claim["lease_token"],
        error_code="MODEL_PROVIDER_FAILURE",
    ) is True
    store.close()


def test_cognitive_worker_discards_model_reply_after_lease_reclaimed(tmp_path):
    store = Store(tmp_path / "iao.db", audit_key=b"x" * 32)
    queue = CognitiveQueue(store)
    task_id = queue.submit("operator:test", "Descartar respuesta tardía")

    class LateProposalModel(ProposalModel):
        def chat(self, messages):
            with store.lock:
                store.db.execute(
                    "UPDATE cognitive_task SET lease_until=? WHERE id=?",
                    ("2000-01-01T00:00:00+00:00", task_id),
                )
            replacement = queue.claim("worker-test", lease_seconds=30)
            assert replacement is not None
            assert replacement["id"] == task_id
            assert replacement["lease_token"] != active_token[0]
            return super().chat(messages)

    active_token = []
    original_claim = queue.claim

    def capture_claim(worker_id, lease_seconds=90):
        claimed = original_claim(worker_id, lease_seconds)
        if claimed is not None:
            active_token.append(claimed["lease_token"])
        return claimed

    queue.claim = capture_claim
    worker = CognitiveWorker(queue, LateProposalModel(), worker_id="worker-test")
    assert worker.run_once() is True
    current = queue.get(task_id, "operator:test")
    assert current["state"] == "RUNNING"
    assert current["proposal"] is None
    store.close()
