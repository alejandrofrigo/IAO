# Investigación y aplicación de tecnologías abiertas para los bloqueos de IAOGPT

**Fecha:** 2026-12-27  
**Rama de aplicación:** `feat/automatic-basic-browser-admission`  
**Alcance:** descubrimiento inicial, aislamiento de DHT, conectividad NAT, replicación y persistencia.  
**Regla:** una capacidad se declara implementada solo cuando el código existe y sus checks pasan; una capacidad externa solo se acredita con peers reales desde redes y operadores independientes.

## Resultado de la investigación

No existe una tecnología abierta que garantice por sí sola el 100 % de disponibilidad mundial. La solución es una composición de protocolos abiertos, con evidencia por capa y sin convertir ningún bootstrap, relay o almacenamiento en autoridad de membresía.

### Tecnologías evaluadas

| Tecnología abierta | Qué resuelve | Decisión para IAOGPT |
|---|---|---|
| libp2p Kademlia DHT | Descubrimiento distribuido de peers y proveedores | Núcleo de descubrimiento; separar el DHT público de candidatos del DHT de aplicación IAOGPT |
| libp2p AutoNAT + Circuit Relay v2 + DCUtR | Clasificación NAT, reservas relay y mejora de conexión directa mediante hole punching | Mantener como ruta nativa; medir reservas y reachability por peer. El relay HOP sigue requiriendo consentimiento explícito del operador |
| IPFS / CID / IPLD / CAR | Identidad de contenido verificable y transferencia direccionada por contenido | Mantener como formato interoperable para artefactos y shards; CID no garantiza persistencia |
| IPFS Cluster | Gestión de pinset y replicación entre varios daemons IPFS, con estado distribuido | No añadir ahora: IAOGPT ya tiene shards cifrados, recibos firmados, journal y recuperación libp2p. Revaluar solo si una prueba muestra que el subsistema existente no cumple |
| OrbitDB / Merkle-CRDT | Base de datos P2P eventualmente consistente sobre IPFS y PubSub | No añadir una segunda base de datos: duplicaría el journal y la identidad de IAOGPT sin resolver la falta de operadores |
| Hypercore | Logs append-only replicados y verificables | Alternativa útil para otro ecosistema, pero añade un segundo stack de replicación no necesario para cerrar el fallo actual |
| Automerge | Sincronización CRDT offline-first, independiente del transporte | Candidato futuro para documentos compartidos conflictivos; no es necesario para mensajes cifrados y recibos actuales |
| Tahoe-LAFS | Almacenamiento cifrado y reparación mediante shares distribuidos | Referencia para mejorar tolerancia a pérdida de shards; no sustituye la necesidad de peers persistentes que consientan almacenar |

## Hallazgo que explica un bloqueo real

La implementación Rust de `mobile/rust/edge-core` usaba el DHT de aplicación `/iaogpt/kad/1.0.0` como único DHT de arranque. Sin embargo, los bootstrap peers públicos de libp2p/IPFS hablan `/ipfs/kad/1.0.0`. Con protocolos Kademlia diferentes, el hecho de conectar por TCP/QUIC no hace que el bootstrap peer responda a consultas del DHT IAOGPT. Además, el manejador Identify insertaba direcciones autenticadas en el DHT de aplicación sin comprobar el protocolo Kademlia anunciado por el peer.

La documentación de Rust libp2p indica que cada DHT es un protocolo Kademlia separado y que los nodos deben agregar direcciones de peers al routing table apropiado. Un nodo puede estar conectado a un peer sin que ese peer forme parte del DHT de aplicación.

## Cambio aplicado en esta rama

En `mobile/rust/edge-core/src/host.rs`:

1. Se agregó un DHT público independiente con `/ipfs/kad/1.0.0` y `MemoryStore`, configurado como cliente.
2. Se mantiene el DHT persistente IAOGPT `/iaogpt/kad/1.0.0` sin mezclar sus registros de aplicación con el DHT público.
3. Se añadió un conjunto de cinco bootstrap multiaddrs públicos, idéntico al usado por el runtime Python del repositorio. Son contactos de primera entrada sustituibles, no autoridades ni miembros.
4. Los bootstrap configurados y cacheados se agregan al DHT público; no se agregan al DHT IAOGPT hasta que Identify confirme que el peer anuncia `/iaogpt/kad/1.0.0`.
5. Se añadió una búsqueda aleatoria de peers en el DHT público cada 90 segundos, limitada a ocho intentos de marcado por barrido y dos direcciones por candidato.
6. Los peers encontrados son solo candidatos de transporte. La identidad Noise/Identify y el protocolo de admisión Ed25519 de IAOGPT siguen siendo requisitos separados.
7. Solo las direcciones públicas autenticadas de peers que anuncian el DHT IAOGPT se guardan como hints de reinicio de la malla de aplicación.
8. Se añadieron pruebas para validar que el conjunto de seeds tiene varias entradas válidas y que los dos namespaces DHT permanecen separados.

Este cambio corrige el desacoplamiento entre el protocolo de los bootstrap peers públicos y el DHT privado de IAOGPT. No convierte a los bootstrap peers en autoridad, no admite automáticamente a ningún peer y no acredita todavía conectividad externa desde el teléfono.

## NAT traversal: lo que la evidencia externa dice

La medición de ProbeLab/libp2p publicada el 18-12-2026 informa que DCUtR tuvo un 82,9 % de éxito para el tipo de NAT port-restricted más común en su muestra; también encontró que aproximadamente el 36 % de peers NAT que anunciaban DCUtR nunca obtenían una reserva relay, por lo que ni siquiera llegaban a intentar el hole punching. Un estudio independiente con más de 4,4 millones de intentos y más de 85.000 redes reporta un éxito condicional de (70\% \pm 7.1\%\) cuando ya se cumplen los prerrequisitos de reserva relay y descubrimiento de dirección pública. Son muestras y condiciones distintas, no una garantía universal.

Consecuencia para IAOGPT: no basta con activar DCUtR. El ciclo debe medir por separado:

- descubrimiento de candidatos relay;
- solicitud y renovación de reserva;
- resultado AutoNAT por dirección;
- intento DCUtR y su resultado;
- conexión directa, conexión relay o fallo;
- recuperación cuando el relay desaparece.

El runtime Python del repositorio configura `RelayDiscovery(auto_reserve=True)`; el core Rust móvil permite una reserva a través de una dirección relay explícita, pero no tiene todavía descubrimiento automático de voluntarios relay ni una política automática de reserva/rotación. Ese es un siguiente bloqueo de código, no una razón para habilitar HOP en dispositivos sin consentimiento.


## Android: límite del peer persistente en el teléfono

La documentación oficial de Android distingue entre trabajo persistente programado y un socket P2P continuo:

- WorkManager persiste trabajos y los reprograma después de reinicios, pero ejecuta tareas dentro de ventanas y cuotas del sistema; no es un proceso de red permanente.
- Un foreground service mantiene trabajo largo visible mediante una notificación y sigue sujeto a los tipos y restricciones de Android.
- Para aplicaciones que apuntan a Android 15 o superior, los servicios foreground de tipo `dataSync` tienen un máximo total de seis horas por cada período de 24 horas en segundo plano. Android 12+ también limita iniciar foreground services desde segundo plano salvo excepciones.

Por tanto, la arquitectura correcta del teléfono no debe depender de una conexión libp2p ininterrumpida. El peer móvil debe ser un **peer persistente en identidad y estado, pero intermitente en conectividad**: guardar identidad, ledger, journal y leases en almacenamiento privado; mantener el swarm durante sesiones foreground/foreground-service permitidas; programar con WorkManager la reconciliación y reconexión cuando el sistema lo permita; reanudar desde el último cursor y solicitar recuperación a otros peers cuando vuelva a conectarse. El sistema no puede prometer que Android mantendrá un socket abierto permanentemente.

La implementación de este módulo Android aún no está presente en el árbol del repositorio. El core Rust compartido no es, por sí solo, una app Android ni acredita un servicio en segundo plano. Se necesita un módulo Android real, permisos/notificación visibles, integración UniFFI/JNI, pruebas en dispositivo físico y evidencias de reinicio/Doze/batería. La disponibilidad del teléfono debe medirse como disponibilidad oportunista, no como nodo 24/7 garantizado.

## Replicación y disponibilidad de contenido

IPFS permite verificar contenido por CID, pero la disponibilidad depende de que al menos un peer conserve los bloques. IPFS Cluster automatiza pinning y asignación de copias entre daemons; necesita varios daemons persistentes y operadores. IAOGPT ya dispone de:

- manifiestos de shards firmados;
- almacenamiento de ciphertext con cuota y consentimiento;
- descubrimiento de proveedores;
- journal de replicación cifrada;
- recibos remotos firmados;
- recuperación de shards desde un peer distinto del origen.

No se incorpora IPFS Cluster u OrbitDB en paralelo antes de medir el subsistema actual. La brecha real sigue siendo que no existen dos operadores persistentes independientes con consentimiento y almacenamiento disponible. Ninguna biblioteca puede fabricar esos operadores ni sus recursos.

## Bloqueos que permanecen

1. No hay un endpoint nativo público autorizado en `web/federation-bootstrap.json`; el puente browser→native sigue opt-in.
2. El nuevo DHT móvil depende de que al menos un seed público, peer cacheado o invitación manual permita la primera entrada. Tras conocer peers IAOGPT, la malla puede continuar sin depender de un seed concreto.
3. El core Rust móvil todavía no implementa descubrimiento automático de relay voluntario ni renovación/rotación de reservas.
4. El runtime Android de servicio persistente no está integrado como una aplicación Android completa en este árbol; una biblioteca Rust o un proceso de prueba no acredita ejecución en segundo plano del teléfono.
5. No hay evidencia de dos operadores persistentes independientes, réplicas durables externas y recuperación después de perder el origen.

## Evidencia y fuentes técnicas

- libp2p Kademlia: https://libp2p.io/docs/kad-dht/ y https://libp2p.github.io/rust-libp2p/libp2p/kad/index.html
- Rust libp2p `get_closest_peers`: https://libp2p.github.io/rust-libp2p/libp2p/kad/struct.Behaviour.html
- libp2p AutoNAT: https://libp2p.io/docs/autonat
- libp2p DCUtR: https://libp2p.io/docs/dcutr
- libp2p in production, ProbeLab, 18-12-2026: https://libp2p.io/blog/libp2p-in-production-node-discovery-to-delivery
- Large-Scale Measurement of NAT Traversal for the Decentralized Web, arXiv:2604.12484: https://arxiv.org/abs/2604.12484
- IPFS persistence and resilience: https://docs.ipfs.tech/concepts/ipfs-solves/
- IPFS Cluster: https://docs.ipfs.tech/install/server-infrastructure/
- OrbitDB: https://github.com/orbitdb/orbitdb
- Hypercore: https://github.com/holepunchto/hypercore

## Regla de acreditación

El workflow de Rust, tests de protocolo y E2E locales solo acreditan código y compatibilidad. La admisión externa, disponibilidad del relay, almacenamiento replicado y recuperación externa requieren observaciones desde redes y operadores independientes. Nunca convertir el éxito de un test de CI en una afirmación de peer mundial activo.
