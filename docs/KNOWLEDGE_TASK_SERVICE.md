# IAOGPT Knowledge & Task Service

## What works locally

The service combines the existing authenticated conversation API, bounded task queue,
lease-fenced worker, audit trail, and document retrieval. The curated corpus is indexed
into SQLite on first API initialization. The index is local to each node and can be
rebuilt from its configured corpus.

The indexer accepts Markdown, reStructuredText, and plain-text files. It records a
SHA-256 digest per source, removes stale entries when a source is deleted, and returns
source paths and hashes with search results. The database location is configurable:

- `IAO_CORPUS_DIR`: directory containing the node's approved knowledge corpus.
- `IAO_KNOWLEDGE_DB_PATH`: explicit SQLite index path; takes precedence.
- `IAO_STATE_DIR`: when the explicit index path is absent, the index is stored at
  `$IAO_STATE_DIR/iao-knowledge.db`.

If `IAO_CORPUS_DIR` is not set, development mode indexes only the repository README
and `docs/` content. In a container, the curated corpus is mounted at
`/app/knowledge`.

## Runtime behavior

- Authenticated public sessions can use `GET /v1/knowledge/search?q=...&limit=5` to search the node-local corpus. Responses include source paths, SHA-256 provenance, and explicit limits; the endpoint does not claim live Internet search or verified answers.

- API startup performs an idempotent corpus index and records success/failure in the
  service audit log.
- Chat retrieves matching passages and supplies them as untrusted reference material
  to the configured model adapter.
- The index itself does not require a paid model or external search service.
- Generative chat still requires an explicitly configured, reachable model adapter.
  Without one, the API returns `503 MODEL_ADAPTER_NOT_CONFIGURED`; it does not
  fabricate a response.
- Durable queued chat still requires the separate worker, production identity,
  persistent state volume, and configured model adapter. API liveness is not a
  production-readiness claim.

## Zero-budget operating boundary

The code path can be built and tested using the repository's existing free CI
allocation and local SQLite. A continuously reachable public service cannot be
promised at zero budget without an already available host, persistent storage,
network endpoint, and any required model capacity. This change does not add a
mandatory paid provider or a centralized cloud dependency.


## Local sovereign inference (optional Compose profile)

IAOGPT can run inference on the same persistent node without an external model API. The production Compose file includes an opt-in `local-model` profile:
- Set `IAOGPT_MODEL_ADAPTER=ollama` in the Compose environment.
- Optionally set `IAOGPT_MODEL_ID`; the default is `qwen2.5:3b`.
- Start the `local-model` profile. Ollama binds only to loopback in the API network namespace; the adapter refuses non-loopback endpoints.
- The model is stored in the persistent `iao-ollama-models` volume and reused after restart.

The profile is not enabled by default. Pulling a model requires an initial network download and enough disk/RAM/CPU on the node. After the model is present, inference requests are local. This Compose configuration is not evidence that any host, Ollama daemon, model, or live inference is currently running.
