# Investigación de conectividad y federación de navegador para IAOGPT

**Fecha de consulta:** 2026-12-27  
**Alcance:** descubrimiento, conectividad entre navegadores y nodos nativos, NAT traversal, identidad/consentimiento, persistencia, replicación y ejecución en segundo plano.  
**Resultado:** se consultaron fuentes técnicas de más de 30 sitios web distintos. Las fuentes describen mecanismos y límites; no demuestran que IAOGPT tenga actualmente infraestructura pública desplegada.

## Decisiones técnicas que se desprenden de la investigación

1. **Separar el peer de navegador del nodo persistente.** Un navegador puede ser un peer WebRTC mientras la página está activa, pero no debe acreditarse como nodo persistente 24/7. Los Service Workers son event-driven y el navegador puede terminarlos; Web Push despierta un worker para entregar notificaciones, no mantiene un socket P2P permanente.
2. **No hacer depender toda la admisión de dos relays WSS.** Dos URLs distintas no prueban independencia de operadores y exigirlas bloquea incluso la conexión directa navegador→nodo. Deben negociarse varias rutas y medir su disponibilidad. La independencia se acredita por identidad, operador/entorno verificable y evidencia de red, no por cantidad de URLs.
3. **Priorizar browser→native mediante WebRTC Direct/libp2p, pero aún no está integrado en el runtime Python actual.** Un nodo nativo públicamente alcanzable puede anunciar una multiaddr WebRTC Direct con el fingerprint del certificado. El navegador no puede abrir sockets TCP/UDP/QUIC arbitrarios; WebRTC es una ruta web adecuada. Para browser→browser, el intercambio SDP/ICE necesita señalización y normalmente un relay/circuito. La implementación actual de IAOGPT construye listeners TCP, QUIC y WebSocket y excluye explícitamente WebRTC/WebTransport experimentales; clasificar una multiaddr como webrtc_direct/webtransport no significa que el runtime pueda escuchar o marcar ese transporte. Hace falta un transporte libp2p Go/Rust compatible o un bridge de aplicación autenticado en cada nodo, con pruebas reales.
4. **Mantener una malla de descubrimiento, no un coordinador.** Los nodos nativos deben usar Kademlia DHT/peer records, Identify y GossipSub/Peer Exchange. Rendezvous puede servir como ayuda federada, pero su propia documentación advierte que no es descentralizado. Los relays deben ser auxiliares reemplazables, no autoridad ni fuente de verdad.
5. **Negociar transportes con detección de capacidades.** WebRTC es la ruta interoperable principal para browser peers; WebTransport ofrece streams/datagrams HTTP/3 y puede ser alternativa cuando cliente y servidor lo soportan. Mantener WebSocket seguro como señalización/fallback, no como única arquitectura. Probar Safari, Chrome, Firefox y Android con feature detection.
6. **Separar transporte, autenticación y admisión.** ICE/STUN/TURN solo establece conectividad. DTLS/TLS no reemplaza la identidad de aplicación. Ejecutar Noise XX/libp2p identity o un handshake equivalente que autentique claves, después verificar el consentimiento BASIC Ed25519, challenges frescos y ACK firmado que ate ambos nonces y el alcance.
7. **No llamar replicación a una recepción en memoria.** Usar bloques direccionados por contenido/CID, registro append-only o CRDT según el tipo de dato, almacenamiento persistente en disco y recibos firmados por nodos independientes. La acreditación de recuperación exige apagar/perder el peer origen y leer/verificar desde otra réplica durable.
8. **No usar Push como canal de federación.** Web Push requiere permiso explícito, suscripción, claves VAPID y un sender/backend. Es un mecanismo de notificación. No sustituye a DHT, libp2p, WebRTC ni a un peer persistente.
9. **El consentimiento del clic tiene alcance local y limitado.** «Nuevo chat» puede autorizar al navegador actual a solicitar BASIC para ese dispositivo/sesión. No autoriza control del dispositivo, lectura privada, relay, almacenamiento de terceros, ejecución remota ni alta automática de otros equipos. Cada peer remoto debe presentar su propio consentimiento verificable.
10. **No existe incorporación mágica de equipos arbitrarios.** Un equipo externo solo puede participar si ejecuta un cliente/adaptador compatible o expone un protocolo interoperable y su operador lo autoriza. La mera visita a una web no permite convertir un dispositivo ajeno en peer.
11. **No escanear redes locales desde el navegador.** Los controles modernos de Local Network Access pueden exigir permiso explícito para conexiones de sitios públicos hacia WebSockets/WebTransport en direcciones locales. La federación debe descubrir peers anunciados voluntariamente, no sondear dispositivos de la LAN.

## Arquitectura objetivo recomendada

### Plano de nodos

- **Browser Edge Peer:** identidad Ed25519 no exportable persistida localmente; consentimiento BASIC firmado; WebRTC durante la sesión; estado de conexión y recibos locales. Se etiqueta SESSION_PEER, no PERSISTENT_NODE.
- **Native Persistent Peer:** libp2p en runtime controlado por el operador; identidad estable; DHT/Identify/GossipSub; AutoNAT/AutoRelay/hole punching; almacenamiento persistente y capacidad de ofrecer WebRTC Direct o circuit relay consentido.
- **Federation Mesh:** simétrica; cualquier peer nativo puede descubrir, originar y recibir conexiones. Sin nodo principal permanente.
- **Discovery bootstrap:** conjunto rotativo y verificable de entradas públicas para encontrar los primeros peers, distribuido entre múltiples operadores. Las entradas solo ayudan a descubrir; nunca acreditan ni autorizan.
- **Replication:** contenido direccionado por CID/hash, política de retención explícita, confirmación de escritura durable y prueba de recuperación desde una réplica independiente.

### Orden de negociación de transporte

1. WebRTC Direct navegador→nodo nativo públicamente alcanzable.
2. WebRTC directo entre peers privados tras señalización y ICE hole punching.
3. Circuit Relay v2/TURN solo si la conexión directa no funciona y el operador del relay lo ha autorizado.
4. WebTransport cuando el navegador y el nodo anuncien soporte compatible.
5. WebSocket WSS para señalización y compatibilidad, sin tratarlo como la malla P2P ni como autoridad de admisión.
6. Intercambio manual de invitación/QR como último recurso de bootstrap; nunca presentarlo como descubrimiento automático.

### Evidencia mínima de admisión externa

- PeerID ligado a clave pública Ed25519 y prueba de posesión.
- Consentimiento BASIC del peer remoto firmado, con capabilities permitidas y denegadas, vencimiento y versión de protocolo.
- Challenge/ACK bilateral firmado y vinculado a ambos nonces.
- Conexión desde dos redes independientes observada por evidencia de ambos extremos.
- Mensaje de aplicación firmado y recibo remoto validado.
- Registro de admisión persistido por cada extremo.
- Para acreditar nodo persistente: proceso nativo controlado por operador, almacenamiento durable, recibo de réplica independiente y recuperación tras pérdida del origen.
- Origen/operador de cada relay o bootstrapper documentado. Dos hostnames no bastan para demostrar dos operadores.

## Hallazgos concretos para la PR #402

- La PR implementa una ruta browser-to-browser basada en WebRTC y relays WSS opt-in, con consentimiento y ACK bilaterales.
- El runtime nativo actual (tools/iao_libp2p_federation_node.py + omega/libp2p_discovery.py) anuncia TCP, QUIC y WebSocket; la función build_multi_transport_listen_multiaddrs documenta que WebRTC/WebTransport no se anuncian en el perfil estable. El NAT traversal nativo actual integra AutoNAT, Circuit Relay v2 y DCUtR, pero eso no conecta por sí solo un RTCPeerConnection del navegador al host Python.
- La ruta browser→native WebRTC Direct es una recomendación objetivo, no una capacidad ya conectada. Antes de prometerla se necesita un bridge Go/Rust compatible o un endpoint de aplicación autenticado del nodo, más pruebas entre navegador y proceso nativo.
- Su E2E de dos navegadores/relays de loopback es una prueba de protocolo local, no una prueba de Internet.
- signaling_urls vacío significa que la ruta de descubrimiento automática actual no puede arrancar.
- La regla required_distinct_relay_origins=2 es un gate operativo, no una prueba de independencia. No debe ser el único camino de conectividad ni bloquear WebRTC Direct hacia un nodo nativo.
- El relay FastAPI actual mantiene salas en memoria. Varias instancias sin afinidad o backend compartido no comparten miembros; por tanto, no puede declararse un relay escalable ni persistente todavía.
- El navegador guarda su registro en IndexedDB; eso no es réplica distribuida durable.
- El próximo cambio arquitectónico debe integrar la ruta browser→native libp2p/WebRTC Direct y el descubrimiento nativo existente, conservando el flujo WSS como fallback opcional. Debe añadirse un estado explícito SESSION_PEER distinto de PERSISTENT_NODE.
- No publicar endpoints inventados, no usar relays ajenos sin permiso, no desplegar infraestructura pagada y no usar runners efímeros como peers de producción.

## Fuentes consultadas (más de 30 sitios web distintos)

| # | Sitio | Fuente | Uso para la decisión |
|---:|---|---|---|
| 1 | libp2p | https://libp2p.io/docs/browser-connectivity | Restricciones de navegador, WebRTC Direct y browser-to-browser |
| 2 | libp2p | https://libp2p.io/docs/webrtc | Señalización SDP, ICE y transportes WebRTC |
| 3 | libp2p | https://libp2p.io/docs/circuit-relay | Circuit Relay v2 y conexiones cifradas a través de relay |
| 4 | libp2p | https://libp2p.io/docs/rendezvous | Rendezvous federado frente a DHT/GossipSub descentralizados |
| 5 | MDN | https://developer.mozilla.org/en-US/docs/Web/API/WebRTC_API/Protocols | ICE, STUN, TURN, NAT y SDP |
| 6 | RFC Editor | https://www.rfc-editor.org/rfc/rfc8835.html | Requisitos de transporte WebRTC e ICE/TURN |
| 7 | IETF Datatracker | https://datatracker.ietf.org/doc/rfc8445/ | Especificación ICE |
| 8 | IETF | https://www.ietf.org/ietf-ftp/rfc/rfc8656.html | Especificación TURN y cuándo usar relay |
| 9 | IPFS Docs | https://docs.ipfs.tech/concepts/dht/ | Kademlia, peer records, AutoNAT y churn |
| 10 | Helia | https://helia.io/ | IPFS JavaScript en navegador y PubSub |
| 11 | WebTorrent | https://github.com/webtorrent/webtorrent | WebRTC DataChannels y límite de compatibilidad del protocolo |
| 12 | W3C | https://www.w3.org/TR/2025/CRD-service-workers-20250306/ | Ciclo de vida limitado de Service Workers |
| 13 | web.dev | https://web.dev/learn/pwa/service-workers | Terminación/reinicio y almacenamiento de estado |
| 14 | Chrome Developers | https://developer.chrome.com/docs/web-platform/page-lifecycle-api | Suspensión y descarte de páginas |
| 15 | MDN | https://developer.mozilla.org/en-US/docs/Web/API/Background_Synchronization_API | Disponibilidad limitada de Background Sync |
| 16 | W3C | https://www.w3.org/TR/webtransport/ | Modelo de sesiones, streams y datagrams |
| 17 | MDN | https://developer.mozilla.org/en-US/docs/Web/API/WebTransport_API | API WebTransport y requisitos del servidor |
| 18 | WebKit | https://webkit.org/blog/17862/webkit-features-for-safari-26-4/ | Soporte WebTransport en Safari 26.4 |
| 19 | Can I use | https://caniuse.com/webtransport | Matriz de compatibilidad de WebTransport |
| 20 | OrbitDB | https://orbitdb.org/ | Base P2P, IPFS PubSub y CRDT |
| 21 | Yjs | https://github.com/yjs/yjs | CRDT colaborativo y sincronización agnóstica a red |
| 22 | Matrix | https://spec.matrix.org/latest/ | Federación abierta de servidores y persistencia de eventos |
| 23 | Nostr | https://nostr.org/ | Mensajes firmados, relays múltiples y ausencia de autoridad central |
| 24 | Automerge | https://automerge.org/automerge-classic/ | CRDT local-first y sincronización agnóstica a transporte |
| 25 | Hypercore | https://hypercore-protocol.github.io/new-website/guides/modules/hyperswarm/ | DHT, discovery y hole punching |
| 26 | Syncthing | https://docs.syncthing.net/users/security | Descubrimiento global, relays y modelo de confianza |
| 27 | GUN | https://gun.eco/docs/ | Replicación entre peers, IndexedDB y límites de disponibilidad |
| 28 | Apple Developer | https://developer.apple.com/documentation/usernotifications/sending-web-push-notifications-in-web-apps-and-browsers | Consentimiento, VAPID y sender de Web Push |
| 29 | W3C Push API | https://www.w3.org/TR/2026/WD-push-api-20261005/ | Entrega de eventos al Service Worker |
| 30 | IETF Datatracker | https://datatracker.ietf.org/doc/html/rfc8030.html | Protocolo HTTP Web Push |
| 31 | RFC Editor | https://www.rfc-editor.org/info/rfc8291/ | Cifrado de payloads Web Push |
| 32 | Web Push Book | https://web-push-book.gauntface.com/subscribing-a-user/ | Flujo de suscripción y almacenamiento de endpoint |
| 33 | Deno Docs | https://docs.deno.com/examples/web_transport/ | Servidor y cliente WebTransport de ejemplo |
| 34 | docs.rs | https://docs.rs/libp2p-webrtc-websys/latest/libp2p_webrtc_websys/ | Transporte libp2p WebRTC para navegador/WASM |
| 35 | docs.rs | https://docs.rs/wtransport/latest/wtransport/ | Implementación Rust de WebTransport |
| 36 | Go Packages | https://pkg.go.dev/github.com/libp2p/go-libp2p | AutoNAT, AutoRelay, Relay v2 y hole punching |
| 37 | Noise Protocol | https://noiseprotocol.org/noise.html | Patrones de handshake y autenticación |
| 38 | Signal | https://signal.org/docs/specifications/x3dh/ | Acuerdo de claves autenticado asíncrono |
| 39 | Signal | https://signal.org/docs/specifications/doubleratchet/ | Rotación de claves por mensaje |
| 40 | IPFS Docs | https://docs.ipfs.tech/concepts/bitswap/ | Intercambio de bloques entre peers |
| 41 | IPFS Docs | https://docs.ipfs.tech/concepts/persistence/ | Pinning, persistencia y límites de disponibilidad |
| 42 | IPFS Docs | https://docs.ipfs.tech/install/server-infrastructure/ | IPFS Cluster, asignación y replicación entre peers |
| 43 | libp2p Specs | https://github.com/libp2p/specs/blob/master/webrtc/webrtc-direct.md | Noise XX sobre DataChannel y autenticación de peer |
| 44 | libp2p Specs | https://github.com/libp2p/specs/blob/master/pubsub/gossipsub/README.md | GossipSub y malla pub/sub |
| 45 | Chromium Source | https://chromium.googlesource.com/chromium/src/%2B/main/docs/security/service-worker-security-faq.md | El worker puede detenerse y reactivarse por eventos |
| 46 | npm | https://www.npmjs.com/package/%40libp2p/identify?activeTab=code | Identify/Identify Push y anuncios de protocolos |
| 47 | Syncthing | https://docs.syncthing.net/specs/localdisco-v4.html | Descubrimiento local IPv4/IPv6 y anuncios de dispositivo |
| 48 | Chromium Blink Developers (Google Groups) | https://groups.google.com/a/chromium.org/g/blink-dev/c/N_iiKpOb4DQ | Estado de implementación y compatibilidad de WebTransport |

**Nota de verificación:** son referencias técnicas públicas, no pruebas de que los servicios o nodos descritos estén disponibles para IAOGPT ni autorización para utilizarlos. La compatibilidad final debe probarse en los navegadores y redes objetivo.

| 49 | Chrome Developers | https://developer.chrome.com/release-notes/147?hl=en | Restricciones Local Network Access para WebSockets/WebTransport y permisos de acceso local |


## Implementación posterior en PR #402

La investigación condujo a un puente HTTPS directo con el API nativo IAOGPT. El navegador obtiene identidad nativa, solicita un challenge firmado de un solo uso, presenta publicación y consentimiento BASIC Ed25519 y responde al challenge. El nodo nativo persiste el peer con oferta `federation.message`, pero no concede ejecución ni acceso a herramientas. Después recibe un probe firmado, lo almacena en SQLite con `synchronous=FULL` y devuelve un recibo firmado. El registro de consentimiento y los challenges también se persisten en SQLite para tolerar varios workers.

La ruta WSS browser-to-browser ya no exige dos orígenes distintos; basta uno disponible para señalización. La configuración pública sigue sin endpoints nativos ni relays autorizados, por lo que la implementación no está conectada a un peer externo todavía. El resultado de admisión del navegador se etiqueta `BROWSER_SESSION_PEER`, no `PERSISTENT_NODE`.
