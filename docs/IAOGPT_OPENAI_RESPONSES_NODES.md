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

El adaptador local puede ofrecer GPT por el protocolo nativo libp2p descrito
más abajo, siempre que el operador active el consentimiento de cómputo del
proveedor. La ruta HTTP compatible `/fed/v1/llm/chat/completions` sigue sin
estar conectada al servidor HTTP de producción y debe permanecer deshabilitada
hasta cerrar esa integración. En libp2p, el handshake mutuo autentica ambas
identidades y las respuestas de razonamiento incluyen una firma Ed25519 de
aplicación ligada al PeerID del transporte y al `request_id`. El cliente Python
verifica esa firma; el nuevo intercambio de un solo mensaje Rust/Android también
firma la solicitud y vincula la respuesta al nonce original. La protección
anti-replay del handler Python es actualmente en memoria (máximo 4.096 nonces,
ventana temporal de 180 segundos), no persistente entre reinicios. La publicación
externa y el intercambio entre dos hosts públicos siguen sin acreditarse. El
proveedor nativo exige su propio consentimiento local; el consumidor no necesita
presentar una oferta de CPU/memoria.

## Runtime P2P GPT persistente

Se añadió `python -m omega.libp2p_gpt_node` y la unidad
`deploy/systemd/iaogpt-libp2p-gpt-node.service`. El proceso mantiene un host
libp2p entrante, registra `/iao/federation/1.0.0` y conecta el callback de
razonamiento a un adaptador local directo, no al router federado. La escucha
solo arranca si el operador configura `IAO_LIBP2P_CONSENT=true` y un adaptador
local válido. Por defecto escucha en `/ip4/0.0.0.0/tcp/4001`. La publicación GPT en DHT
solo se habilita si el operador configura `IAO_LIBP2P_ANNOUNCE_ADDRESSES` como
multiaddrs IP/TCP globales verificables; sin esa configuración el nodo puede
participar en Kademlia, pero no se anuncia como proveedor GPT. Se rechazan
multiaddrs wildcard, privadas y DNS. El operador sigue siendo responsable de
firewall/NAT/port-forwarding y debe comprobar la alcanzabilidad desde otra red. Kademlia SERVER permite participar en el DHT; no prueba por sí
solo que la dirección anunciada sea alcanzable ni que un peer GPT haya sido
admitido.

El daemon anuncia `llm.reasoning` y puede mantener `edge.resource.offer`
para operaciones de recursos independientes. Un consumidor GPT necesita
consentimiento local de uso de la red (`IAO_LIBP2P_CONSENT=true`), identidad
Ed25519 y handshake mutuo; **no necesita ofrecer CPU ni memoria**. El nodo
proveedor solo ejecuta su adaptador local si su propio operador habilitó
`IAO_LIBP2P_COMPUTE_CONSENT=true` y configuró límites declarados válidos en
`IAO_LIBP2P_COMPUTE_CPU_PERCENT` y
`IAO_LIBP2P_COMPUTE_MEMORY_BYTES`. Los límites se validan como política
configurada, pero todavía no son cuotas duras impuestas por cgroups u otro
mecanismo del sistema operativo. No se ejecuta código remoto.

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
- El daemon persistente de escucha, el callback GPT local, la participación Kademlia SERVER, la conexión a bootstrap peers y la publicación/consulta de proveedores GPT versionados están implementados en el repositorio, con admisión explícita de cómputo. Todavía no se han ejecutado en dos hosts independientes ni verificado su dirección pública, firewall/NAT, descubrimiento exterior o intercambio GPT. La dirección pública anunciada es una afirmación del operador y requiere verificación desde otra red. Los registros de proveedores DHT son pistas no confiables, nunca una admisión. Las respuestas de razonamiento incluyen firma Ed25519 de aplicación, pero el intercambio público entre redes sigue pendiente.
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


## Cliente P2P GPT: descubrimiento → autenticación → razonamiento

Se añade `omega.libp2p_gpt_client` para cerrar el tramo de salida del runtime.
`discover_and_request_reasoning(dht, host, identity_key, capabilities, ...)`
consume los proveedores obtenidos mediante `find_gpt_providers`, valida cada
multiaddr como IP/TCP pública directa, liga el sufijo `/p2p/<PeerID>` al
PeerID anunciado y comprueba de nuevo la identidad que devuelve el parser
libp2p antes de iniciar el intercambio.

El consumidor necesita consentimiento explícito para usar el transporte P2P
y la capacidad `llm.reasoning`, pero no presenta una oferta de cómputo ni
dona CPU/memoria. El proveedor aplica su propio consentimiento local antes
de invocar el adaptador GPT. El protocolo es:

1. Descubrir candidato DHT (estado `DISCOVERED_UNVERIFIED`).
2. Rechazar direcciones privadas, wildcard, DNS, relay o PeerID discordante.
3. Conectar al PeerID esperado y completar handshake mutuo firmado.
4. Negociar `llm.reasoning` y enviar una petición acotada por stream autenticado.
5. El proveedor verifica su propio `IAO_LIBP2P_COMPUTE_CONSENT=true`; si no
   está habilitado, rechaza la inferencia. Si está habilitado, invoca solo su
   adaptador local directo, nunca el router federado.
6. El consumidor valida la identidad del peer y el tipo, contenido y
   `request_id` de la respuesta antes de aceptar `GPT_REASONING_EXCHANGED`.

El descubrimiento no concede permisos. No se ejecuta código remoto ni se
concede acceso a archivos privados. La respuesta GPT está firmada por la
identidad Ed25519 del proveedor y el consumidor verifica firma, PeerID, tipo,
contenido y `request_id`. La prueba de dos hosts en loopback solo acredita el
protocolo local; la conectividad pública entre redes independientes sigue
pendiente.


### Enrutamiento del router GPT nativo

El router `federation-libp2p` usa el cliente anterior. Para consumir
razonamiento remoto, el operador solo necesita habilitar la participación P2P
local (`IAO_LIBP2P_CONSENT=true`). No se exige
`IAO_LIBP2P_COMPUTE_CONSENT` al consumidor ni se crea una oferta de recursos.

El nodo que ofrece inferencia debe habilitar por separado:

- `IAO_LIBP2P_CONSENT=true` — escucha/participación en el protocolo P2P.
- `IAO_LIBP2P_COMPUTE_CONSENT=true` — autorización local para ejecutar su
  adaptador GPT al atender solicitudes remotas.
- `IAO_LIBP2P_COMPUTE_CPU_PERCENT` — límite declarado de CPU (1–100).
- `IAO_LIBP2P_COMPUTE_MEMORY_BYTES` — límite declarado de memoria (1 byte–1 TiB).

El daemon rechaza el razonamiento si el consentimiento del proveedor no está
autorizado o los límites configurados son inválidos. Los límites se validan,
pero aún no se aplican como cuotas duras del sistema operativo; esa es una
tarea de endurecimiento pendiente antes de producción. El catálogo del
consumidor solo requiere que el peer autenticado anuncie
`llm.reasoning`; los candidatos DHT permanecen
`DISCOVERED_UNVERIFIED` hasta completar handshake y validación de respuesta.

El daemon Kademlia refresca `gpt-provider-candidates.json` de forma atómica y
con permisos privados cada ciclo de mantenimiento. El router carga esa lista
aunque todavía no exista un informe de peers autenticados; por eso un
candidato DHT puede iniciar el recorrido de conexión. La lista local caduca a
los 15 minutos y solo conserva multiaddrs IP/TCP públicas directas. Las
direcciones DHT nunca se consideran prueba de disponibilidad.


## Interoperabilidad Rust/Android → Python GPT

El cliente Rust expone `find_gpt_providers(network_id)` y
`request_gpt_reasoning(peer_id, prompt, model)`; UniFFI los publica al wrapper
Kotlin. Ambos métodos quedan condicionados en el servicio Android a un
consentimiento de red firmado vigente. El descubrimiento usa el mismo
rendezvous key que Python: los 32 bytes del SHA-256 de
`IAOGPT_GPT_PROVIDER_V1:${network_id}`. Python presenta el digest como hex y
py-libp2p lo decodifica a bytes; Rust consulta directamente esos mismos 32
bytes. El namespace predeterminado en ambos runtimes es
`iaogpt-mainnet-v1`. Este namespace DHT es distinto del ID de malla derivado
del manifiesto génesis, que se utiliza para admisión de peers. Tras recibir
resultados, Rust consulta los provider records, filtra multiaddrs IP/TCP
globales y comienza el dial; los resultados DHT siguen siendo candidatos no
confiables hasta verificar la respuesta GPT firmada. La
solicitud usa el mismo protocolo `/iao/federation/1.0.0` y el codec de longitud
de cuatro bytes que el handler Python ya registra.

El mensaje de un solo intercambio incluye protocolo/versión, node ID derivado
de la clave Ed25519, clave pública, PeerID libp2p, nonce aleatorio, timestamp,
capacidad `llm.reasoning`, consentimiento de red, request ID, modelo y prompt;
todo queda cubierto por la firma Ed25519 y ligado al PeerID del stream Noise.
El proveedor Python valida la identidad y el PeerID del transporte, exige su
propio consentimiento de cómputo, comprueba el nonce y ejecuta solo el callback
local autorizado. Devuelve un resultado firmado con un nonce nuevo y el nonce
original de la solicitud. El cliente Rust verifica firma, PeerID, node ID,
timestamp, request ID y nonce original antes de aceptar el resultado y solo
entonces persiste la dirección del peer autenticado.

El proveedor puede tardar hasta 65 segundos en la inferencia; el cliente Rust
configura 75 segundos de timeout libp2p y 80 segundos para recoger la respuesta.
La llamada aún no está conectada a una interfaz de chat Android y no existe
prueba end-to-end Rust/Android → Python completada. El CI debe compilar ambos
extremos y ejecutar una prueba cruzada antes de considerar esta interoperabilidad
acreditada. La protección anti-replay actual se pierde al reiniciar el proveedor;
su persistencia es requisito pendiente.
