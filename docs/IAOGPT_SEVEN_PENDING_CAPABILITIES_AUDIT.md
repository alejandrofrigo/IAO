# Auditoría de las siete capacidades pendientes

Corte: 2026-12-27. Este documento distingue componentes reutilizables de compatibilidad real con estándares externos.

## Resultado

| Tecnología | Clasificación corregida | Evidencia local | Qué falta para acreditarla como protocolo integrado |
|---|---|---|---|
| Bitswap / IPLD / CAR | PARCIAL | `mobile/rust/edge-core/src/shard_store.rs`, `omega/dht_record_store.py` | CID/IPLD y CAR interoperables, protocolo Bitswap de intercambio de bloques, pruebas con un peer externo compatible. El shard store actual es almacenamiento local, no Bitswap. |
| A2A | PARCIAL | `omega/agent_bridge.py` | Agent Card, endpoints y ciclo de tareas A2A interoperables. El bridge actual es un buzón autenticado propio, no el protocolo A2A. |
| W3C DID / Verifiable Credentials | PARCIAL | `mobile/rust/edge-core/src/self_certifying.rs`, `omega/federation_identity.py` | Métodos DID conformes (p. ej. did:key) y emisión/verificación de VC conforme a W3C. Descriptor de peer auto-firmado no equivale a DID Document ni VC. |
| UCAN | PARCIAL | `omega/autonomous_authorization.py`, `omega/federation_authorization.py` | Tokens UCAN interoperables, delegación verificable, audience/issuer/nonce/expiry y pruebas cruzadas. Políticas y listas Ed25519 locales no son UCAN. |
| CRDT | PARCIAL | `omega/federated_memory_sync.py`, `omega/durable_federated_backend.py` | Tipo CRDT definido, semántica de merge determinista, anti-entropy y convergencia multi-writer probada con réplicas independientes. Inbox/eventos append-only y quórum de fencing no son CRDT. |
| MCP | PARCIAL | `omega/mcp_server.py`, `apps/api/main.py`, `tests/test_mcp_server.py` | Servidor HTTP JSON-RPC con initialize, ping, tools/list y tools/call de solo lectura. Falta ampliar/verificar compatibilidad de transporte Streamable HTTP, negociación de versión por cabecera, sesiones/SSE cuando corresponda y pruebas cruzadas con clientes MCP independientes. |
| Aprendizaje federado (Flower/OpenFL/Hivemind) | NO INTEGRADO | No se encontró integración de entrenamiento federado en el código revisado. | Adaptador de entrenamiento/aggregator, política de consentimiento y privacidad, ciclo de rondas y pruebas reproducibles entre participantes. |

## Totales

- 5 de 7: **parciales en código**, con componentes locales relacionados.
- 2 de 7: **sin integración identificada** (MCP y aprendizaje federado).
- 0 de 7: acreditadas como implementaciones completas de sus estándares.
- 0 de 7: acreditadas en funcionamiento con operadores externos independientes.

## Regla de acreditación

No se promoverá una capacidad a `implemented_in_code` hasta que haya una implementación de protocolo concreta, tests positivos/negativos de conformidad y evidencia de interoperabilidad. No se promoverá a `live_external_verified` hasta que exista intercambio observado con un peer independiente y evidencia verificable. La clasificación parcial evita ocultar el trabajo ya reutilizable sin atribuir compatibilidad que todavía no existe.
