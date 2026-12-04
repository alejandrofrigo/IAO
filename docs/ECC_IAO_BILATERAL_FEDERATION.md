# Federación bilateral ECC ↔ IAOGPT

Estado: **adaptador de protocolo implementado y pruebas loopback bidireccionales añadidas; nodo ECC externo real todavía bloqueado por falta de un sidecar ECC desplegado, endpoint y consentimiento del operador ECC**.

## Qué es ECC y qué no es

El proyecto upstream [affaan-m/ECC](https://github.com/affaan-m/ECC) es un sistema de harness/configuración para agentes: agentes, skills, hooks, reglas, comandos y configuraciones MCP que se integran en harnesses como Claude Code, Codex, Cursor, OpenCode y otros. No debe suponerse que el repositorio por sí solo sea un daemon federado con identidad, endpoint HTTP y proceso siempre activo. ECC publica su licencia MIT y permite adaptación bajo sus términos.

Por eso IAO no declara que el repositorio upstream ya sea un nodo de red. El puente implementado en `omega/ecc_federation_adapter.py` es un adaptador Python de referencia que debe ejecutarse en un sidecar controlado por el operador de ECC y junto a una instalación ECC real.

## Contrato de interoperabilidad

Ambos lados usan el protocolo federado Ed25519 existente de IAO:

- Identidad persistente de nodo Ed25519 y node ID derivado de la clave pública.
- Publicación firmada con endpoint, capacidades ofrecidas, lease, hora de emisión y consentimiento explícito.
- Challenge de posesión de clave con nonce, destinatario y timestamp.
- Alta local explícita del peer; la publicación remota no da autoridad por sí sola.
- Cada lado configura de forma independiente las capacidades que concede al otro.
- Endpoints fijados, lease, revocación, protección anti-replay, cuotas y auditoría.
- Los resultados remotos se devuelven como datos no confiables, incluso si su firma es válida.

Los nombres de capacidad son neutrales e iguales en ambos lados para que la misma operación pueda llamarse en ambas direcciones:

| Capacidad | Efecto | Contenido |
|---|---|---|
| `agents.catalog` | READ_ONLY | IDs y hashes de agentes Markdown exportados |\n| `agents.read` | READ_ONLY | Contenido Markdown de un agente exportado y su SHA-256 |
| `skills.catalog` | READ_ONLY | IDs y hashes de skills Markdown exportadas |
| `skills.read` | READ_ONLY | Contenido Markdown de una skill exportada y su SHA-256 |

El campo `namespace` de la respuesta identifica si el documento procede de `ecc` o `iao`.

## Adaptador implementado

`register_repository_catalog(registry, repository_root, namespace=...,\n    export_agents=[...], export_skills=[...],)` registra las tres capacidades en una `ToolRegistry`.

`build_repository_node(store, registry, repository_root, namespace=...)` crea un `omega.federation.Node` que expone únicamente esas capacidades READ_ONLY.

Ejemplo de uso en un sidecar ECC operado por su propietario:

```python
from pathlib import Path
from omega.ecc_federation_adapter import build_repository_node
from omega.federation import FedServer
from omega.store import Store
from omega.tools.registry import ToolRegistry

root = Path("/opt/ecc")  # checkout local autorizado del operador ECC
store = Store("/var/lib/ecc-iao/ecc-federation.db", audit_key=load_local_audit_key())
registry = ToolRegistry()
node = build_repository_node(
    store, registry, root, namespace="ecc",
    peer_store_path=Path("/var/lib/ecc-iao/peers.json"),
)
server = FedServer(node, host="127.0.0.1", port=8765).start()
# El operador configura un terminador HTTPS/Tor de confianza delante del listener.
```

El ejemplo es una guía de integración, no una instalación ejecutada. La clave de auditoría debe proceder de un gestor de secretos local y nunca de Git.

En el nodo IAO se usa la misma función con `namespace="iao"` y la raíz del repositorio IAO. Ambos lados deben tener sus propios almacenes de identidad, peers y auditoría. No compartir claves privadas entre nodos.

## Enrolamiento bilateral

El protocolo exige dos autorizaciones independientes:

1. El operador ECC publica su identidad con `consent=True`, lista de capacidades READ_ONLY y endpoint estable.
2. El operador IAO verifica la publicación y el challenge Ed25519; después decide qué capacidades concede a ECC.
3. El operador IAO publica su propia identidad y capacidades.
4. El operador ECC verifica el challenge y decide qué capacidades concede a IAO.
5. Cada nodo fija el endpoint autenticado del otro, configura leases y cuotas y puede revocar al peer.

La función existente `Node.enroll_verified_publication(..., granted_capabilities=...)` ejecuta la validación criptográfica de publicación/challenge y registra el contrato. No se debe invocar automáticamente al descubrir un candidato.

**Advertencia de transporte:** la prueba de posesión Ed25519 no demuestra por sí sola que exista mTLS ni que el operador del endpoint sea la persona/organización esperada. La documentación de federación mantiene bloqueado el auto-enrolamiento externo mientras no se integre una atestación de transporte confiable ligada a la conexión real. No habilitar el peer público solo por recibir una firma válida.

## Límites deliberados

El adaptador no exporta ni ejecuta:
- Hooks o scripts ECC.
- Comandos, shell, MCPs o herramientas con efectos.
- Claves, secretos, tokens, memoria privada ni conversaciones.
- Ejecución de agentes o llamadas a modelos del nodo remoto.
- Cambios de archivos, commits, despliegues o control de motores IAO.

Una skill recibida se trata como contenido no confiable; no se instala ni se ejecuta automáticamente. Para permitir ejecución remota en el futuro hará falta otro protocolo, sandbox, consentimiento específico por acción, límites de recursos y aprobación humana.

## Evidencia reproducible y bloqueo

La prueba `tests/test_ecc_iao_federation_adapter.py` crea dos nodos aislados en loopback, hace enrolamiento mutuo de prueba, intercambia catálogos y lee agentes y skills en ambas direcciones. Las allowlists de exportación están vacías por defecto; ningún archivo se publica hasta que el operador lo incluya explícitamente. También verifica la denegación sin grant y el rechazo de traversal. Esto demuestra el protocolo local, no conectividad con un ECC upstream real.

Estado actual:
- Adaptador Python y contratos READ_ONLY: implementados en la rama.
- Intercambio bidireccional loopback: prueba añadida, pendiente de CI.
- ECC upstream desplegado como sidecar: **BLOCKED_EXTERNAL_ECC_NODE_REQUIRED**.
- Dos operadores independientes y consentimiento remoto: **PENDING_OPERATOR_CONSENT**.
- Conectividad pública/Tor entre los dos hosts: **NO VERIFICADA**.
- Ejecución de skills/hooks entre nodos: **DENEGADA POR DISEÑO**.

No se declara ECC incorporado como nodo externo activo hasta que el sidecar esté instalado por su operador, publique un endpoint real, ambas partes aprueben el intercambio y se verifique el transporte seguro en ambos sentidos.
