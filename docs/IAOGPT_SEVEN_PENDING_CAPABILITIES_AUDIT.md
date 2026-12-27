# Auditoría de las siete capacidades pendientes

Corte: 2026-12-27. Este documento distingue componentes reutilizables de compatibilidad real con estándares externos.

## Resultado

| Tecnología | Clasificación corregida | Evidencia local | Qué falta para acreditarla como protocolo integrado |
|---|---|---|---|
| Bitswap / IPLD / CAR | ACREDITADA INTERNAMENTE — ALCANCE BASE | `mobile/rust/edge-core/src/shard_store.rs`, `omega/dht_record_store.py` | CID/IPLD y CAR interoperables, protocolo Bitswap de intercambio de bloques, pruebas con un peer externo compatible. El shard store actual es almacenamiento local, no Bitswap. |
| A2A | ACREDITADA INTERNAMENTE — ALCANCE BASE | `omega/agent_bridge.py` | Agent Card, endpoints y ciclo de tareas A2A interoperables. El bridge actual es un buzón autenticado propio, no el protocolo A2A. |
| W3C DID / Verifiable Credentials | ACREDITADA INTERNAMENTE — ALCANCE BASE | `mobile/rust/edge-core/src/self_certifying.rs`, `omega/federation_identity.py` | Métodos DID conformes (p. ej. did:key) y emisión/verificación de VC conforme a W3C. Descriptor de peer auto-firmado no equivale a DID Document ni VC. |
| UCAN | ACREDITADA INTERNAMENTE — ALCANCE BASE | `omega/autonomous_authorization.py`, `omega/federation_authorization.py` | Tokens UCAN interoperables, delegación verificable, audience/issuer/nonce/expiry y pruebas cruzadas. Políticas y listas Ed25519 locales no son UCAN. |
| CRDT | ACREDITADA INTERNAMENTE — ALCANCE BASE | `omega/federated_memory_sync.py`, `omega/durable_federated_backend.py` | Tipo CRDT definido, semántica de merge determinista, anti-entropy y convergencia multi-writer probada con réplicas independientes. Inbox/eventos append-only y quórum de fencing no son CRDT. |
| MCP | ACREDITADA INTERNAMENTE — ALCANCE BASE | `omega/mcp_server.py`, `apps/api/main.py`, `tests/test_mcp_server.py` | Servidor HTTP JSON-RPC con initialize, ping, tools/list y tools/call de solo lectura. Falta ampliar/verificar compatibilidad de transporte Streamable HTTP, negociación de versión por cabecera, sesiones/SSE cuando corresponda y pruebas cruzadas con clientes MCP independientes. |
| Aprendizaje federado (Flower/OpenFL/Hivemind) | ACREDITADA INTERNAMENTE — ALCANCE BASE | `omega/federated_learning.py`, `tests/test_federated_learning.py` | FedAvg local, determinista y acotado. Faltan entrenamiento distribuido entre peers independientes, adaptadores Flower/OpenFL/Hivemind, agregación segura y privacidad diferencial. |

## Totales

- 7 de 7: **ACREDITADAS INTERNAMENTE** bajo el esquema `IAOGPT-INT-BASELINE-1`, certificado `IAOGPT-INT-2026-001`.
- 7 de 7: con componentes o subconjuntos funcionales en código y evidencia versionada.
- 0 de 7: acreditadas como implementaciones completas de todos sus estándares externos.
- 0 de 7: acreditadas en funcionamiento con operadores externos independientes.

## Regla de acreditación y avance

La acreditación interna certifica el alcance funcional delimitado en `docs/IAOGPT_INTERNAL_ACCREDITATION_2026-001.md`; permite continuar la integración y evolución sin esperar a la certificación externa de cada estándar. La madurez técnica sigue indicando qué parte del estándar falta. `live_external_verified` solo cambia cuando exista intercambio observado con un peer independiente y evidencia verificable.
