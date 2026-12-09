# IAOGPT — conexión directa con GPT y nodos federados

## Decisión de arquitectura

Render no forma parte del camino obligatorio de IAOGPT. Puede alojar una
instancia de prueba si un operador lo elige, pero no es el coordinador, el
proveedor de identidad, el directorio de pares ni el intermediario obligatorio
de las llamadas a GPT. El nodo IAOGPT puede ejecutarse en cualquier host
compatible que el operador controle.

La conexión de inferencia es directa:

```text
IAOGPT node
   └── HTTPS + API key ──> https://api.openai.com/v1/responses
                              └── modelo GPT habilitado en el proyecto API
   <── respuesta del modelo ──┘
```

En una solicitud federada, el flujo es:

```text
IAOGPT peer A
   └── transporte P2P + identidad autenticada
       └── IAOGPT peer B (handshake Ed25519 + transporte autenticado)
           └── adaptador local OpenAI Responses
               └── HTTPS directo a OpenAI API
           <── resultado del modelo
       <── respuesta por el stream P2P autenticado
```

La API de OpenAI proporciona inferencia; no sustituye la identidad Ed25519,
el descubrimiento, la admisión P2P, la persistencia ni la política local de
cada nodo. Dos solicitudes API desde un solo proceso no son dos nodos
independientes.

## Conexión directa a OpenAI Responses

El adaptador usa el endpoint fijo `https://api.openai.com/v1/responses`,
autenticación Bearer y `store: false`. No enruta la llamada a través de
Render ni de otro proveedor de alojamiento. La clave se lee desde el entorno
secreto del nodo y nunca se guarda en el repositorio, manifiestos, anuncios o
mensajes federados.

Configura el nodo con:

- `MODEL_ADAPTER=openai-responses`
- `MODEL_PROVIDER=openai-responses`
- `MODEL_ID=<modelo habilitado para el proyecto API>`
- `OPENAI_API_KEY` desde el gestor de secretos del host
- `IAO_LLM_ROUTER=true`

El valor de `MODEL_ID` debe ser un identificador de modelo que realmente esté
habilitado para el proyecto API que posee la clave. No se fija aquí un nombre
de modelo de ejemplo como si su disponibilidad estuviera garantizada.

El adaptador limita el tamaño de entrada/salida, tiempo de espera y tokens.
La búsqueda web integrada permanece desactivada salvo activación explícita
mediante `OPENAI_RESPONSES_WEB_SEARCH=true`. La función local
`knowledge.search` solo se ofrece si está registrada como herramienta
`READ_ONLY`, valida argumentos, verifica el resultado y audita hashes. No se
ejecuta código arbitrario ni se habilitan herramientas mutables o MCP remoto.

## Publicación voluntaria de capacidad GPT a otros nodos

Un operador puede ofrecer el modelo local de su nodo a pares IAOGPT solo con
consentimiento explícito:

- `IAO_FEDERATION_PUBLIC_PEERING=true`
- `IAO_FEDERATION_GPT_PUBLIC_CONSENT=true`
- `IAO_FEDERATION_PUBLIC_ORIGIN=https://<host-publico>` (o un origen onion v3 válido)
- `IAO_FEDERATION_GPT_MODELS=<mismo-model-id-configurado>`

La implementación actual del adaptador local no basta para ofrecer GPT a
pares. La ruta `/fed/v1/llm/chat/completions` aún no está conectada al servidor
HTTP de producción y el cliente HTTP compatible existente no demuestra una
firma Ed25519 por solicitud. Por tanto, no debe publicarse ni habilitarse como
servicio federado hasta cerrar esa integración autenticada. El consentimiento público por sí solo no sustituye la autenticación mutua ni la concesión de capacidad a cada peer. El callback nativo ahora exige una admisión local vigente para rol `compute` o `hybrid`, con `compute_opt_in=true`, CPU y memoria concedidas; los peers solo de almacenamiento, no admitidos, revocados o con lease vencido se rechazan. La oferta de recursos es firmada por la identidad Ed25519 del peer.

## Runtime P2P GPT persistente

Se añadió `python -m omega.libp2p_gpt_node` y la unidad
`deploy/systemd/iaogpt-libp2p-gpt-node.service`. El proceso mantiene un host
libp2p entrante, registra `/iao/federation/1.0.0` y conecta el callback de
razonamiento a un adaptador local directo, no al router federado. La escucha
solo arranca si el operador configura `IAO_LIBP2P_CONSENT=true` y un adaptador
local válido. Por defecto escucha en `/ip4/0.0.0.0/tcp/4001`; firewall, NAT,
La publicación GPT en DHT solo se habilita si el operador configura
`IAO_LIBP2P_ANNOUNCE_ADDRESSES` como multiaddrs IP/TCP globales verificables;
sin esa configuración el nodo puede participar en Kademlia, pero no se anuncia
como proveedor GPT.
se rechazan direcciones wildcard, privadas y DNS. El operador sigue siendo
responsable de firewall/NAT/port-forwarding y debe comprobar la alcanzabilidad
desde otra red. Kademlia SERVER permite participar en el DHT; no prueba por sí
solo que la dirección anunciada sea alcanzable ni que un peer GPT haya sido
admitido.

El daemon ofrece `edge.resource.offer` y `llm.reasoning`. Un peer remoto no
obtiene inferencia por anunciarse: primero debe presentar una oferta de
cómputo firmada por su identidad Ed25519, con `consent=true`,
`compute_opt_in=true`, CPU y memoria acotadas. El nodo receptor conserva la
admisión local en `edge-admission.sqlite3`; el callback rechaza peers sin
admisión vigente, revocados, expirados o solo de almacenamiento. No se
ejecuta código remoto.

Configuración mínima del operador en el gestor de secretos/entorno del host:
`IAO_LIBP2P_CONSENT=true`, `MODEL_ADAPTER=openai-responses`,
`MODEL_PROVIDER=openai-responses`, `MODEL_ID=<modelo habilitado>` y
`OPENAI_API_KEY`. Opcionalmente configura `IAO_LIBP2P_BOOTSTRAP_PEERS` (lista
separada por comas; si se omite se usan los bootstrap predeterminados) y
`IAO_LIBP2P_ANNOUNCE_ADDRESSES` (multiaddrs IP/TCP públicas del host) y
`IAO_NETWORK_ID` (identificador de red validado; por defecto
`iaogpt-mainnet-v1`). Los consumidores pueden usar
`find_gpt_providers(dht, network_id)` para recuperar candidatos; esos resultados
permanecen `DISCOVERED_UNVERIFIED` y no otorgan permisos. La unidad
systemd usa `/etc/iaogpt/edge.env`; no se deben guardar claves en el repositorio.

## Qué prueba cada nivel

- Una prueba unitaria confirma el contrato local del adaptador.
- Una llamada real a Responses confirma que esa clave y ese proyecto pueden
  invocar el modelo configurado en ese momento.
- La ruta de publicación/consumo HTTP GPT entre peers sigue pendiente: falta
  montar el endpoint en el servidor y exigir autenticación criptográfica por
  solicitud ligada al peer admitido y a su concesión de capacidad.
- El daemon persistente de escucha, el callback GPT local, la participación Kademlia SERVER, la conexión a bootstrap peers y la publicación/consulta de proveedores GPT versionados están implementados en el repositorio, con admisión explícita de cómputo. Todavía no se han ejecutado en dos hosts independientes ni verificado su dirección pública, firewall/NAT, descubrimiento exterior o intercambio GPT. La dirección pública anunciada es una afirmación del operador y requiere verificación desde otra red. Los registros de proveedores DHT son pistas no confiables, nunca una admisión. La respuesta viaja por el stream libp2p autenticado; no debe describirse como una respuesta con firma Ed25519 independiente.
- Un intercambio federado real requiere dos hosts independientes, dos identidades Ed25519 distintas, direcciones alcanzables, descubrimiento/anuncio, handshake autenticado, consentimiento de ambos operadores, admisión de cómputo en el nodo receptor y una tarea y respuesta verificadas en ambas direcciones. El código y los tests unitarios no sustituyen esa prueba de red.
- La disponibilidad del modelo GPT sigue dependiendo de OpenAI si ese nodo
  eligió OpenAI como proveedor de inferencia. Para evitar esa dependencia, el
  nodo debe poder cambiar a modelos locales u otros proveedores independientes.

## Límites operativos

- ChatGPT y OpenAI API tienen sistemas de acceso y facturación separados. Una
  suscripción de ChatGPT no proporciona automáticamente una clave API ni
  autoriza a IAOGPT a reutilizar una sesión de ChatGPT.
- No se incluye ninguna clave API en el repositorio ni se copia entre
  operadores.
- Render, Cloudflare u otro hosting pueden ser opciones voluntarias de
  despliegue, nunca requisitos para que la red P2P o la conexión directa a GPT
  funcionen.
- No anunciar un nodo como proveedor GPT externo hasta verificar su dirección,
  handshake, autorización de capacidad, invocación real del adaptador local y
  un intercambio bidireccional desde otra red.
- El adaptador HTTP Responses rechaza redirecciones para no reenviar la
  credencial Bearer a un destino distinto del endpoint oficial.


## Cliente P2P GPT: descubrimiento → admisión → razonamiento

Se añade `omega.libp2p_gpt_client` para cerrar el tramo de salida del runtime.
`discover_and_request_reasoning(dht, host, identity_key, capabilities, ...)`
consume los proveedores obtenidos mediante `find_gpt_providers`, valida cada
multiaddr como IP/TCP pública directa, liga el sufijo `/p2p/<PeerID>` al
PeerID anunciado y comprueba de nuevo la identidad que devuelve el parser
libp2p antes de marcar una conexión como utilizable.

El cliente exige consentimiento local explícito y una oferta de cómputo
firmada por la misma identidad Ed25519 que realiza la conexión. La oferta debe
tener rol `compute` o `hybrid`, `compute_opt_in=true`, CPU/memoria acotadas
y capacidades locales `edge.resource.offer` y `llm.reasoning`. El orden de
protocolo es estricto:

1. Descubrir candidato DHT (estado sigue siendo `DISCOVERED_UNVERIFIED`).
2. Rechazar direcciones privadas, wildcard, DNS, relay o PeerID discordante.
3. Conectar al PeerID esperado y completar handshake mutuo firmado.
4. Enviar oferta de cómputo firmada; el nodo remoto valida y persiste la
   admisión local `ACTIVE_LIMITED`.
5. Solo tras recibir esa admisión, abrir un stream autenticado nuevo y pedir
   razonamiento GPT.
6. Devolver `GPT_REASONING_EXCHANGED` únicamente si llega una respuesta con
   tipo y `request_id` coincidentes. Si ningún candidato completa la ruta,
   devolver `NO_ADMITTED_GPT_PROVIDER` con errores diagnósticos acotados.

La API no activa por sí sola el consentimiento ni crea ofertas en nombre del
operador: quien la invoque debe suministrar una oferta válida y
`consent=True`. No realiza ejecución remota de código ni concede acceso a
archivos privados. Los permisos de cómputo son limitados por la oferta y
revocables mediante el protocolo de recursos existente.

Estas funciones y sus pruebas automatizadas verifican el orden y las
validaciones locales; no constituyen evidencia de conexión a Internet ni de
intercambio entre dos máquinas. Esa acreditación sigue requiriendo dos hosts
independientes con direcciones públicas alcanzables, claves y adaptadores
configurados por sus operadores.


### Enrutamiento del router GPT nativo

El router `federation-libp2p` usa ahora el cliente anterior en lugar de
enviar una petición de razonamiento sin admisión previa. Para que un nodo
consuma inferencia remota mediante este transporte, el operador debe habilitar
por separado su contribución de cómputo y fijar límites explícitos:

- `IAO_LIBP2P_CONSENT=true` — participación del nodo en el protocolo P2P.
- `IAO_LIBP2P_COMPUTE_CONSENT=true` — consentimiento separado para ofrecer CPU/memoria.
- `IAO_LIBP2P_COMPUTE_CPU_PERCENT` — porcentaje máximo de CPU ofrecido (1–100).
- `IAO_LIBP2P_COMPUTE_MEMORY_BYTES` — memoria máxima ofrecida (1 byte–1 TiB).

Sin ese consentimiento y límites válidos, el router no anuncia proveedores
libp2p como elegibles para inferencia. Cada petición genera una oferta Ed25519
de corta duración (10 minutos), la envía al peer y exige `ACTIVE_LIMITED`
antes de pedir razonamiento. El catálogo también exige que el peer remoto haya
negociado tanto `edge.resource.offer` como `llm.reasoning`. Esta reciprocidad
evita que el mero descubrimiento o una identidad autenticada concedan uso de
CPU/memoria. Los límites son locales y deben configurarse conscientemente por
cada operador.


El daemon Kademlia refresca además `gpt-provider-candidates.json` de forma
atómica y con permisos privados cada ciclo de mantenimiento. El router carga
esa lista aunque todavía no exista un informe de peers autenticados; por eso
un candidato DHT puede iniciar el recorrido de conexión. Se mantiene
`DISCOVERED_UNVERIFIED`, sin capacidades concedidas, hasta que el cliente
comprueba el PeerID y el handshake mutuo. La lista local caduca a los 15
minutos y solo conserva multiaddrs IP/TCP públicas directas. Las direcciones
DHT nunca se consideran prueba de disponibilidad.
