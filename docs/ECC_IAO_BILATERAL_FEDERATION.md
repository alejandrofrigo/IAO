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
- Alta automática bilateral solo cuando ambas partes habilitan su propia política local, fijan la identidad esperada y verifican consentimiento firmado y prueba de posesión; la publicación remota por sí sola no da autoridad.
- Cada lado configura de forma independiente las capacidades que concede al otro.
- Endpoints fijados, lease, revocación, protección anti-replay, cuotas y auditoría.
- Los resultados remotos se devuelven como datos no confiables, incluso si su firma es válida.
- La admisión abierta concede únicamente capacidades de catálogo READ_ONLY; los permisos se validan contra el registro local y las exportaciones siguen vacías por defecto.

Los nombres de capacidad son neutrales e iguales en ambos lados para que la misma operación pueda llamarse en ambas direcciones. Un nodo puede anunciar capacidades que el otro no implementa; ese anuncio es solo metadato. Cada nodo solo puede invocar capacidades presentes en su propia allowlist local, y solo puede conceder entradas READ_ONLY que existan en su propio registro. Por eso ECC puede ignorar `knowledge.search` si no lo implementa sin rechazar toda la identidad IAO:

| Capacidad | Efecto | Contenido |
|---|---|---|
| `agents.catalog` | READ_ONLY | IDs y hashes de agentes Markdown exportados |
| `agents.read` | READ_ONLY | Contenido Markdown de un agente exportado y su SHA-256 |
| `skills.catalog` | READ_ONLY | IDs y hashes de skills Markdown exportadas |
| `skills.read` | READ_ONLY | Contenido Markdown de una skill exportada y su SHA-256 |
| `providers.catalog` | READ_ONLY | Metadatos MCP sanitizados, sin secretos ni URLs completas |
| `providers.read` | READ_ONLY | Metadatos de un proveedor MCP no confiables |

El campo `namespace` de la respuesta identifica si el documento procede de `ecc` o `iao`.

## Adaptador implementado

`register_repository_catalog(registry, repository_root, namespace=...,
    export_agents=[...], export_skills=[...], export_providers=[...],)` registra seis capacidades en una `ToolRegistry`.

`build_repository_node(store, registry, repository_root, namespace=..., export_agents=..., export_skills=...)` crea un `omega.federation.Node` que expone únicamente esas capacidades READ_ONLY y los documentos que figuran en las allowlists explícitas. Las allowlists están vacías por defecto.

El servidor IAO ya registra las seis capacidades en su nodo federado. Solo publica datos cuando el operador define `IAO_FEDERATION_EXPORT_AGENTS`, `IAO_FEDERATION_EXPORT_SKILLS` y/o `IAO_FEDERATION_EXPORT_PROVIDERS` en el entorno del servidor. Si las variables están vacías (valor predeterminado), los catálogos no revelan datos.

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

El ejemplo es una guía de integración, no una instalación ejecutada. La clave de auditoría debe proceder de un gestor de secretos local y nunca de Git. El sidecar ejecutable es `tools/ecc_federation_sidecar.py`; se inicia con `python -m tools.ecc_federation_sidecar` desde un checkout IAO instalado en el mismo host. Requiere `ECC_REPOSITORY_ROOT`, `AUDIT_HMAC_KEY` (32 bytes o más), `IAO_ECC_FEDERATION_PUBLIC_ORIGIN` y `IAO_ECC_FEDERATION_CONSENT=true`. Las listas opcionales `IAO_ECC_EXPORT_AGENTS`, `IAO_ECC_EXPORT_SKILLS` y `IAO_ECC_EXPORT_PROVIDERS` son allowlists explícitas; el valor `*` significa exportar todo el catálogo compatible de ese tipo, bajo consentimiento explícito. El inventario MCP se lee solo desde `.mcp.json` y `mcp-configs/mcp-servers.json`; publica ID, transporte, host (sin ruta), indicador de credenciales requeridas y origen. Nunca publica URL completa, argumentos, descripción, variables de entorno ni cabeceras. El listener se enlaza únicamente a `127.0.0.1`; un terminador HTTPS/Tor administrado por el operador debe publicar las rutas `/fed/v1/*` y `/.well-known/iao-federation.json` sin redirects. El sidecar falla cerrado si no existe consentimiento explícito.

En el nodo IAO se usa la misma función con `namespace="iao"` y la raíz del repositorio IAO. Ambos lados deben tener sus propios almacenes de identidad, peers y auditoría. No compartir claves privadas entre nodos.

### Inventario upstream fijado

La revisión pública upstream inspeccionada es `affaan-m/ECC@4adeee6732a12d1540f49a4d50a38ce8c97f9a53` (20-11-2026; commit firmado). Su README declara 72 agentes y 328 skills. El árbol de esa misma revisión contiene 72 `agents/*.md`, 328 `skills/*/SKILL.md` y 49 `.agents/skills/*/SKILL.md` para Codex. Hay 48 IDs repetidos entre ambos árboles, por lo que el catálogo combinado contiene 329 IDs de skill únicos. También contiene 37 entradas en `mcp-configs/mcp-servers.json` y una en `.mcp.json` (38 configuraciones MCP en total). El catálogo local descubre estos recursos desde el checkout ECC del operador; no descarga ni copia automáticamente el repositorio upstream.

### Proveedores y servicios externos ECC

El catálogo separado `providers.catalog` / `providers.read` incorpora las entradas MCP de `.mcp.json` y `mcp-configs/mcp-servers.json` como metadatos sanitizados: ID, transporte, host (sin ruta), origen, launcher y si requieren credenciales. No publica URLs completas, argumentos, descripciones, variables de entorno ni cabeceras. Estas entradas son candidatos no verificados, no nodos activos ni conexiones autorizadas. Los proveedores de modelos, GitHub Apps y adaptadores de harness siguen siendo servicios independientes con titular, términos, endpoint, credenciales, cuotas y política de datos propios; cada uno exige un conector específico y autorización del titular. No se copian secretos ni se reutilizan credenciales ECC.

## Enrolamiento bilateral

El protocolo exige dos autorizaciones independientes:

1. El operador ECC publica su identidad con `consent=True`, lista de capacidades READ_ONLY y endpoint estable.
2. El operador IAO verifica la publicación y el challenge Ed25519; después decide qué capacidades concede a ECC.
3. El operador IAO publica su propia identidad y capacidades.
4. El operador ECC verifica el challenge y decide qué capacidades concede a IAO.
5. Cada nodo fija el endpoint autenticado del otro, configura leases y cuotas y puede revocar al peer.

La función existente `Node.enroll_verified_publication(..., granted_capabilities=...)` ejecuta la validación criptográfica de publicación/challenge y registra el contrato. No se debe invocar automáticamente al descubrir un candidato. El servidor IAO actual y el sidecar ECC publican el documento firmado en `/.well-known/iao-federation.json` y atienden el challenge en `/fed/v1/handshake`.

**Advertencia de transporte:** la prueba de posesión Ed25519 no demuestra por sí sola que exista mTLS ni que el operador del endpoint sea la persona/organización esperada. La documentación de federación mantiene bloqueado el auto-enrolamiento externo mientras no se integre una atestación de transporte confiable ligada a la conexión real. No habilitar el peer público solo por recibir una firma válida.

La ruta principal de admisión abierta es `omega.federation_autonomous.run_discovered_cycle`, invocada por el worker `omega.external_network` en IAO y ahora también en el sidecar ECC. Los candidatos descubiertos por fuentes HTTPS públicas y directorios firmados se someten a publicación Ed25519, consentimiento remoto firmado, identidad/contrato coincidentes, lease vigente y challenge fresco. Cuando pasan, se enrolan automáticamente y cada nodo concede al peer únicamente las seis capacidades de catálogo federado READ_ONLY que tenga registradas localmente: `agents.catalog`, `agents.read`, `skills.catalog`, `skills.read`, `providers.catalog` y `providers.read`. Las allowlists de exportación siguen controlando qué documentos/datos se revelan; no se ejecutan acciones remotas. La ruta `federation_autojoin` adicional permite autoaceptación de peers fijados localmente con `authorized: true`, `auto_accept: true` y `auto_grants` configurados por la política local. Ambos caminos son autónomos y auditados.

La admisión abierta cubre nodos federados con endpoint HTTPS público descubierto y verificado. Los peers libp2p DHT sin endpoint federado y los anuncios Tor .onion permanecen en inventario no verificado: todavía falta el handshake de federación sobre esos transportes. El descubrimiento de Internet no puede garantizar encontrar literalmente todos los nodos existentes; procesa las fuentes conectadas y los candidatos que anuncian participación.

## Aceptación real por cada operador

La aceptación no se hace desde un catálogo ni desde un tercero. Cada lado ejecuta localmente el mismo enrolador, usando su propia identidad Ed25519 y su propio almacén de peers. El enrolador verifica la publicación firmada, exige el consentimiento remoto, compara el node ID con un pin obtenido por un canal independiente, completa un challenge fresco y persiste únicamente los grants READ_ONLY que el operador local selecciona.

En cada host, con el checkout IAO instalado:

```bash
python -m tools.ecc_federation_enroll \
  --namespace ecc \
  --repository-root /ruta/al/checkout/ECC \
  --state-dir /var/lib/ecc-iao \
  --remote-origin https://origen-publico-del-otro-nodo \
  --expected-node-id NODE_ID_CONFIRMADO_FUERA_DE_BANDA \
  --grant agents.catalog \
  --grant agents.read \
  --grant skills.catalog \
  --grant skills.read \
  --grant providers.catalog \
  --grant providers.read
```

En el host IAO se ejecuta con `--namespace iao`, `--repository-root` apuntando al checkout IAO y `--state-dir` igual al valor real de `OMEGA_STATE_DIR`. En el host ECC se usa el directorio de estado del sidecar (`IAO_ECC_STATE_DIR`, por defecto `/var/lib/ecc-iao`). El `--remote-origin` y `--expected-node-id` siempre identifican al otro nodo, no al local. Los grants son permisos de lectura que ESTE operador concede al peer remoto.

El enrolador CLI sigue disponible para enrolamiento manual. El camino de producción recomendado es la política de auto-admisión: en cada nodo, cada entrada autorizada del registro local puede declarar `auto_accept: true` y `auto_grants`. La política se aplica de forma independiente en ambos extremos y la admisión se persiste en el almacén local. No se ejecutan skills, hooks, scripts ni proveedores MCP remotos.

Ejemplo de entrada en `.state/iao-external-nodes.json` (cada nodo mantiene su propia lista y sus propios grants):

```json
{
  "nodes": [
    {
      "authorized": true,
      "id": "0123456789abcdef",
      "url": "https://peer.example.org",
      "auto_accept": true,
      "auto_grants": [
        "agents.catalog",
        "agents.read",
        "skills.catalog",
        "skills.read",
        "providers.catalog",
        "providers.read"
      ]
    }
  ]
}
```

El ID debe fijarse mediante un canal independiente antes de activar `auto_accept`. Para que ambos lados se enrolen automáticamente, cada instalación publica su propio consentimiento firmado y ejecuta el mismo ciclo contra el ID fijado de la otra. La política no auto-descubre identidades confiables a partir de direcciones arbitrarias: la futura expansión a descubrimiento abierto requiere una fuente de candidatos resistente a Sybil, validación de transporte y límites de admisión por dominio/identidad.

## Asimilación provisional automática de cualquier nodo descubierto

La capa de descubrimiento mantiene una membresía provisional independiente del protocolo federado. Cada registro que una fuente conectada detecta y que contiene al menos un identificador o localizador utilizable se incorpora al registro persistente como `PROVISIONAL_MEMBER`, incluso si el nodo no implementa IAO, no publica una firma y todavía no puede completar un handshake. Esto incluye candidatos GPT genéricos, anuncios Tor y peers libp2p/P2P.

La membresía provisional significa pertenencia al inventario de la red, no confianza ni conexión activa. El sistema conserva un hash de la pista de identidad, la fuente y el origen público validado cuando existe; actualiza `first_seen`/`last_seen` y contabiliza nuevas asimilaciones. La inicialización del ciclo mantiene el contador de asimilación dentro del agregado del ciclo para que el worker pueda persistir y auditar los resultados.

Estados separados:
- `DISCOVERED_UNVERIFIED`: observado por una fuente.
- `PROVISIONAL_MEMBER`: incorporado automáticamente al registro de miembros.
- `IDENTITY_VERIFIED`: identidad criptográfica comprobada.
- `ACTIVE_READ_ONLY`: handshake completado y capacidades de lectura concedidas.
- `TRUSTED`: nivel adicional definido por política local.
- `REVOKED`: miembro bloqueado/revocado.

Un nodo sin protocolo permanece como miembro provisional hasta que aparezca un transporte/contrato compatible. La negociación automática puede comenzar cuando exista un endpoint interoperable. No se le atribuyen capacidades, acceso privado, ejecución remota, secretos ni control de motores por el mero hecho de ser detectado. Las fuentes configuradas determinan el alcance del descubrimiento: no existe una observación global de todos los nodos de Internet sin anuncios, feeds o conectividad.

## Límites deliberados

El adaptador no exporta ni ejecuta:
- Hooks o scripts ECC.
- Comandos, shell, MCPs ejecutables o herramientas con efectos. El catálogo de proveedores solo transmite metadatos sanitizados.
- Claves, secretos, tokens, memoria privada ni conversaciones.
- Ejecución de agentes o llamadas a modelos del nodo remoto.
- Cambios de archivos, commits, despliegues o control de motores IAO.

Una skill recibida se trata como contenido no confiable; no se instala ni se ejecuta automáticamente. Para permitir ejecución remota en el futuro hará falta otro protocolo, sandbox, consentimiento específico por acción, límites de recursos y aprobación humana.

## Evidencia reproducible y bloqueo

La prueba `tests/test_ecc_iao_federation_adapter.py` crea dos nodos aislados en loopback, hace enrolamiento mutuo de prueba, intercambia catálogos y lee agentes y skills en ambas direcciones. Las allowlists de exportación están vacías por defecto; ningún archivo se publica hasta que el operador lo incluya explícitamente. También verifica la denegación sin grant y el rechazo de traversal. Esto demuestra el protocolo local, no conectividad con un ECC upstream real.

Estado actual:
- Adaptador Python y contratos READ_ONLY: implementados en la rama.
- Nodo IAO principal: registra seis capacidades READ_ONLY con exportaciones vacías por defecto.
- Sidecar ECC de referencia: implementado, consentimiento explícito obligatorio, listener solo loopback y worker de descubrimiento/admisión autónoma.
- Descubrimiento ECC de agentes, skills y metadatos de proveedores MCP, con exportación total explícita y paginación: implementado; pruebas añadidas, pendiente de CI.
- Los 38 registros MCP ECC se pueden inventariar como candidatos sanitizados; no son conexiones activas. La invocación real de cada proveedor exige un adaptador, endpoint y autorización individual.
- ECC upstream desplegado como sidecar: **BLOCKED_EXTERNAL_ECC_NODE_REQUIRED**.
- Auto-admisión automática de candidatos HTTPS descubiertos: **implementada; grants limitados a seis capacidades READ_ONLY de catálogo federado**.
- Auto-admisión configurada con grants READ_ONLY locales: **implementada; pendiente de CI**.
- Conectividad pública/Tor entre los dos hosts: **NO VERIFICADA**.
- Ejecución de skills/hooks entre nodos: **DENEGADA POR DISEÑO**.

No se declara ECC incorporado como nodo externo activo hasta que el sidecar esté instalado por su operador, publique un endpoint real, ambos nodos completen su ciclo automático de admisión y se verifique el transporte seguro en ambos sentidos.
