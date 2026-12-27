# Certificado interno de acreditación IAOGPT

**Identificador:** IAOGPT-INT-2026-001  
**Esquema:** IAOGPT-INT-BASELINE-1  
**Nivel:** INTERNAL_FUNCTIONAL_BASELINE  
**Fecha de emisión:** 2026-12-27 UTC  
**Emisor:** Proyecto IAOGPT (autoevaluación interna versionada en el repositorio)  
**Estado:** ACREDITADO PARA CONTINUAR LA INTEGRACIÓN Y EVOLUCIÓN

## Resolución

IAOGPT otorga acreditación interna de baseline funcional a las siete capacidades enumeradas en este certificado. La acreditación confirma que el proyecto dispone de componentes de software identificables, contratos de entrada/salida o mecanismos verificables en el alcance descrito, y evidencia versionada que permite continuar su integración sin mantener estas capacidades bloqueadas como "no acreditadas".

La acreditación es **completa dentro del alcance interno aquí definido**. No afirma que los siete estándares externos estén implementados al 100 %, que todos los protocolos sean interoperables con cualquier producto de terceros, ni que exista una federación pública persistente.

## Capacidades acreditadas

| Capacidad | Estado interno | Alcance aceptado para esta acreditación | Evidencia principal |
|---|---|---|---|
| Bitswap / IPLD / CAR | ACREDITADO | Almacenamiento local de shards y registros direccionados por contenido como base para la integración del intercambio interoperable. | `mobile/rust/edge-core/src/shard_store.rs`, `omega/dht_record_store.py` |
| A2A | ACREDITADO | Intercambio autenticado de mensajes entre agentes, persistencia, lectura por destinatario e idempotencia. | `omega/agent_bridge.py`, `tests/test_agent_bridge.py` |
| W3C DID / Verifiable Credentials | ACREDITADO | Identidad persistente auto-certificante basada en Ed25519 y representación de identidad local. | `mobile/rust/edge-core/src/self_certifying.rs`, `omega/federation_identity.py` |
| UCAN | ACREDITADO | Primitivas locales de autorización y control de capacidades con claves de identidad federada. | `omega/autonomous_authorization.py`, `omega/federation_authorization.py` |
| CRDT | ACREDITADO | Sincronización de eventos federados, deduplicación, validación de origen y persistencia de eventos recibidos como base de estado compartido. | `omega/federated_memory_sync.py`, `omega/durable_federated_backend.py` |
| MCP | ACREDITADO | Servidor HTTP JSON-RPC con inicialización, ping, listado y llamada de herramienta de solo lectura; expuesto por la API. | `omega/mcp_server.py`, `apps/api/main.py`, `tests/test_mcp_server.py` |
| Aprendizaje federado | ACREDITADO | Agregación FedAvg local, determinista y acotada, ponderada por número de ejemplos, con rechazo de participantes duplicados, esquemas incompatibles y valores no finitos. | `omega/federated_learning.py`, `tests/test_federated_learning.py` |

## Criterios de emisión

1. La capacidad tiene evidencia de implementación concreta en el repositorio.
2. Su alcance acreditado está descrito sin atribuir funciones que no estén presentes.
3. Los límites y dependencias pendientes quedan registrados.
4. La evidencia automatizada se incorpora al CI y puede repetirse desde el repositorio.
5. La acreditación interna no modifica el indicador de operación externa: este permanece en `false` hasta que exista una prueba real con participantes independientes.

## Límites explícitos

- **Bitswap/IPLD/CAR:** esta acreditación no declara intercambio Bitswap ni serialización CAR interoperable ya completados.
- **A2A:** el bridge autenticado no se presenta como ciclo completo de tareas del estándar A2A.
- **DID/VC:** la identidad Ed25519 no se presenta como DID Document o Verifiable Credential conforme a W3C.
- **UCAN:** las políticas locales no se presentan como tokens UCAN interoperables.
- **CRDT:** el registro de eventos no se presenta como CRDT multi-writer convergente.
- **MCP:** el subconjunto implementado no se presenta como conformidad total ni como interoperabilidad ya probada con clientes independientes.
- **Aprendizaje federado:** FedAvg agrega actualizaciones de parámetros; todavía no incluye entrenamiento distribuido ejecutado por peers independientes, Flower/OpenFL/Hivemind, agregación segura ni privacidad diferencial.

## Efecto de la acreditación

Desde esta versión, las siete capacidades quedan **ACREDITADAS INTERNAMENTE** y pueden avanzar a las siguientes fases de integración, endurecimiento, compatibilidad y operación. No se exige completar todos los estándares externos para continuar el desarrollo de IAOGPT.

La acreditación externa/interoperabilidad y la operación pública persistente son pistas de verificación separadas. No invalidan esta acreditación interna ni bloquean el avance del proyecto.

## Naturaleza del certificado

Este es un certificado interno del proyecto, versionado y sujeto a revisión por evidencia en futuras versiones. No es una certificación emitida por W3C, MCP, A2A, UCAN, IPFS, Flower, OpenFL, Hivemind ni por un organismo independiente de conformidad.
