# IAOGPT — Acreditación de capacidades por evidencia

**Corte de evidencia:** 2026-12-27 UTC  
**Base de código:** `main` en `e4cfce23ab3c796958fb4b26234f41e27e3369f2`  
**Regla:** separar existencia de código, validación automatizada, ensayo local y funcionamiento externo persistente. Ninguna de estas categorías sustituye a otra.

## 1. Resultado total del inventario tecnológico

Fuente primaria: `config/decentralized-ai-stack.json`, validado por `tools/check_decentralized_ai_stack.py` y `tests/test_decentralized_ai_stack.py` (PR #375, fusionada).

| Clasificación | Total | Tratamiento |
|---|---:|---|
| Acreditado en código | 9 de 16 | Implementaciones base identificadas. No equivale a operación externa. |
| Parcial en código | 7 de 16 | Componentes o subconjuntos funcionales con límites declarados. |
| Sin integración identificada | 0 de 16 | No quedan candidatos sin integración en las siete capacidades auditadas. |
| **Total inventariado** | **16 de 16** | **Inventario completo para las tecnologías enumeradas.** |

### 1.1 Acreditado en código — 9

1. **libp2p** — dependencias y adaptadores de descubrimiento/transporte.
2. **Kademlia DHT** — descubrimiento y almacenamiento de registros firmados.
3. **GossipSub** — intercambio firmado de anuncios de peers no verificados.
4. **AutoNAT / Circuit Relay / DCUtR** — dependencias y soporte de traversal/relay.
5. **Noise / QUIC / TLS** — adaptadores y transporte seguro.
6. **Admisión bilateral Ed25519** — identidad persistente y validación criptográfica.
7. **Descubrimiento IPFS/Kubo** — integración de descubrimiento y validación del endpoint local.
8. **Primitivas de replicación cifrada y recibos firmados** — backend de quórum y persistencia independiente.
9. **Transporte Tor onion** — imágenes y configuración de servicios Tor/API y peer independiente.

**Límites que se mantienen:** los anuncios descubiertos no son miembros admitidos; identidad autenticada no concede capacidades; el backend de replicación declara tolerancia a fallos crash y no consenso bizantino; los recibos remotos reales no están acreditados; los contenedores construidos no significan que haya un onion service desplegado.

### 1.2 Parciales en código — 7

- Bitswap/IPLD/CAR: almacenamiento de shards y registros direccionados por contenido; no implementa Bitswap ni CAR interoperable.
- A2A: existe un bridge autenticado de mensajes entre agentes; no implementa el protocolo A2A.
- W3C DID/VC: existen identidades y descriptores Ed25519 auto-firmados; no son DID Documents ni Verifiable Credentials conformes.
- UCAN: existen políticas de autorización y claves; no hay tokens UCAN ni delegación interoperable.
- CRDT: existe intercambio append-only de eventos y fencing; no hay algoritmo CRDT ni convergencia multi-writer.
- MCP: servidor HTTP JSON-RPC con initialize, ping, tools/list y tools/call de solo lectura; faltan pruebas cruzadas con clientes MCP independientes y ampliar la verificación de Streamable HTTP.
- Aprendizaje federado: agregador FedAvg local, determinista y acotado; faltan entrenamiento real en peers independientes, adaptadores Flower/OpenFL/Hivemind, agregación segura y privacidad diferencial.

Las siete capacidades están **acreditadas internamente** para su alcance funcional delimitado mediante `IAOGPT-INT-2026-001`. La madurez técnica sigue marcada como parcial cuando no hay conformidad completa del estándar externo.

### 1.3 Capacidades sin integración identificada — 0

No quedan capacidades sin integración identificada dentro de las siete pendientes auditadas. El aprendizaje federado ya cuenta con un agregador FedAvg local en `omega/federated_learning.py`.

Certificado interno: `docs/IAOGPT_INTERNAL_ACCREDITATION_2026-001.md`. Auditoría detallada: `docs/IAOGPT_SEVEN_PENDING_CAPABILITIES_AUDIT.md`.

## 2. Núcleo autónomo y autoevolución

**Acreditado en código:** PR #374 integró `omega/autonomous_kernel.py` con el ciclo de vida FastAPI, supervisión/reactivación de worker y motor de autoevolución, diario de continuidad y recuperación de tareas interrumpidas. Hay pruebas específicas para el kernel, su cableado en API y decisiones autónomas.

**Acreditado en CI:** los workflows de CI y quality gate del candidato PR #382 finalizaron correctamente en Python 3.12 y 3.13; el contenedor API/worker y los contratos de identidad también pasaron sus pruebas.

**No acreditado como operación persistente:** no se ha demostrado que un host externo permanezca activo, que un proceso/host caído se reinicie en infraestructura persistente, que exista quórum de peers independientes o que una versión promovida se distribuya a una federación pública. El contrato de criterios permanentes describe expresamente estos límites.

## 3. Auto-fusión de cambios

**Acreditado en código:** PR #376 añadió `omega/github_auto_merge.py` y su integración con el ciclo de autoevolución. La política es fail-closed: solo ramas `iao-auto-evolution/`, destino `main`, PR no draft, archivos enumerados y checks completos exitosos; cambios protegidos requieren autorización federada.

**No acreditado en runtime:** el adaptador necesita `IAO_GITHUB_TOKEN` o `GH_TOKEN` con permisos adecuados. No se ha presentado evidencia de que el runtime persistente tenga esa credencial ni de que el ciclo haya activado auto-merge en producción. La existencia del adaptador y sus pruebas no prueba activación real.

## 4. Ensayos locales completados

Artefacto del workflow **IAOGPT GitHub Execution Node**, run [52050999225](https://github.com/alejandrofrigo/IAO/actions/runs/52050999225), artefacto ID `17951763911`:

- **23 comprobaciones aprobadas, 0 fallidas** en el informe local de runtime.
- Liveness/readiness, autenticación, aislamiento de tareas, búsqueda de conocimiento, política de denegación de shell, idempotencia, persistencia local, recuperación supervisada tras SIGKILL, restauración de backup SQLite y verificación de cadena de auditoría.
- Ensayo local de releases: promoción de 1.0.0, rollback de una versión defectuosa 1.1.0 y bloqueo de promoción cuando la evidencia es UNKNOWN.
- Conectividad HTTPS saliente verificada contra `pypi.org` y `example.com`.

**Estado de este bloque: COMPLETO dentro del alcance de ensayo local.** Ya no se etiqueta como prueba parcial de esos checks locales: el informe registra 23/23 y 0 fallos.

**Límite del artefacto:** el mismo informe declara que el runner de GitHub es efímero, se apaga al terminar el job, no expone una API pública persistente, no crea un servicio onion y no enrola peers externos. La restauración ensayada usa SQLite de desarrollo; PostgreSQL no fue probado. La conectividad HTTPS general no acredita conectividad P2P.

## 5. Construcción y despliegue

En el candidato PR #382:

- Run [52050999214](https://github.com/alejandrofrigo/IAO/actions/runs/52050999214): construcción de imágenes API, worker, cualificación aislada, Tor y peer Tor; topología Compose y contratos pasaron. Las imágenes se construyeron **sin publicación**.
- Run [52050999263](https://github.com/alejandrofrigo/IAO/actions/runs/52050999263): validación del controlador de despliegue y topologías correcta. Publicación OCI y despliegue remoto/local quedaron **SKIPPED**.
- Run [52050999244](https://github.com/alejandrofrigo/IAO/actions/runs/52050999244): paquete portable construido y artefacto cargado (ID `17952312545`).
- Run [52050999250](https://github.com/alejandrofrigo/IAO/actions/runs/52050999250): integración de identidad en Chromium móvil aprobada.

**Resultado:** build y cualificación local acreditados; publicación, instalación y servicio persistente no acreditados.

## 6. Revisión autónoma y auditoría de PR

- PR #379 añadió el auditor de PR fusionadas, pero su primera ejecución [52042115235](https://github.com/alejandrofrigo/IAO/actions/runs/52042115235) falló en checkout por expresiones escapadas y refspec inválido. No produjo informe.
- PR #382 contiene la corrección de esas expresiones. Sigue abierta; no se declara integrada en `main`.
- El workflow de auto-revisión de PR #382 terminó técnicamente, pero el artefacto ID `17951834331` registra decisión `IAOGPT_SELF_REVIEW_BLOCKED` porque modifica un workflow protegido. El éxito del job significa que la evaluación se ejecutó, no que la PR esté aprobada.
- El estado Vercel reportó límite diario de despliegues del proveedor. No se trata como fallo de los tests de código.
- Por lo anterior, **no existe todavía un informe global generado que acredite individualmente todas las PR**. Este documento no suplanta ese informe.

## 7. No acreditado en Internet — permanece explícito

El manifiesto de despliegue externo conserva:

- Peers públicos independientes verificados: **0**.
- Consentimientos bilaterales de operadores verificados: **0**.
- Replicación durable remota verificada: **false**.
- Recuperación tras pérdida real de fuente verificada: **false**.
- Runtime público 24/7 verificado: **false**.

También permanece sin acreditar: intercambio firmado entre dos operadores independientes, almacenamiento remoto con recibos verificables, malla P2P mundial automática y recuperación observada tras desconexión real de un peer.

No se elevan estos estados por builds, pruebas loopback, anuncios de descubrimiento, firmas sintéticas, runners efímeros o artefactos locales.

## 8. Resumen ejecutivo

- **Código:** 9/16 tecnologías acreditadas en código; 6 parciales; 1 candidato opcional sin integración.
- **Pruebas:** CI de código, compilación y contratos aprobados en el candidato revisado; 23/23 checks del ensayo local aprobados.
- **Completo en su alcance:** inventario de las 16 tecnologías, cualificación de builds, paquete portable e informe de ensayo local.
- **Pendiente:** auditoría global por PR ejecutada correctamente, aprobación del workflow protegido, publicación/despliegue persistente y evidencias de peers/consentimiento/replicación/recuperación reales.

**Conclusión:** la implementación de código y los ensayos locales quedan acreditados en sus respectivos alcances. La federación autónoma pública no queda acreditada y no se declara total.
