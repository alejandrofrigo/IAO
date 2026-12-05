# IAOGPT — Transporte P2P abierto mediante Tor

## Decisión de transporte

En modo `IAO_FEDERATION_TOR_ONLY=1`, la federación no debe degradarse silenciosamente a HTTPS directo ni a conexiones libp2p TCP públicas. La única fuente de descubrimiento remoto habilitada por el inventario externo es un directorio P2P publicado como servicio onion v3, consultado por SOCKS5 con resolución remota del nombre onion. El inventario local de pares previamente descubiertos puede leerse sin red.

La mensajería federada ya enruta los endpoints `.onion` a `post_onion_federation_json`; la admisión y los retos de identidad deben usar la misma ruta onion. Las identidades Ed25519, contratos de participación, desafíos nonce-bound, permisos READ_ONLY, leases y revocación siguen siendo obligatorios. Tor no sustituye autenticación ni consentimiento.

## Cambio implementado en este PR

- `omega.external_network.build_network` reconoce `IAO_FEDERATION_TOR_ONLY`.
- En ese modo exige al menos un `tor_onion_feeds`, valida que exista una dirección SOCKS5 local y que esté instalada la dependencia PySocks.
- Solo añade `TorOnionDirectories` y `LocalP2PInventory`; excluye feeds HTTPS, directorios clearnet, búsquedas GitHub y el adaptador libp2p Kademlia actual.
- `apps.api.main` no inicia los workers heredados de auto-admisión y descubrimiento que hacen peticiones HTTPS directas. El worker de red externa es el único camino de descubrimiento remoto y procesa el directorio onion configurado.
- Las pruebas verifican que el modo Tor-only excluye las rutas clearnet y falla cerrado cuando no hay directorio onion.

## Configuración operativa requerida

El operador debe proporcionar, en el entorno de ejecución autorizado:

- `IAO_FEDERATION_TOR_ONLY=1`
- `IAO_TOR_SOCKS_HOST=127.0.0.1` (valor predeterminado)
- `IAO_TOR_SOCKS_PORT=9050` (valor predeterminado)
- `tor_onion_feeds` con una o más URL reales `http://<56-caracteres-base32>.onion/peers.json` dentro de `network-discovery.json`
- un servicio Tor en ejecución, con SOCKS5 accesible desde el proceso IAOGPT;
- un servicio onion v3 de directorio disponible, que publique solo anuncios voluntarios de participantes, endpoints onion, claves públicas, capacidades declaradas, versión de protocolo y expiración;
- endpoints onion v3 de los participantes que acepten el protocolo `/fed/v1/identity`, `/fed/v1/handshake` y `/fed/v1/message`.

No se inventan ni se incluyen direcciones onion de terceros. La ausencia de una fuente real hace que el modo no descubra pares remotos; no activa una ruta alternativa.

## Descubrimiento P2P y seguridad

El directorio onion es un punto de descubrimiento sustituible, no el servidor ni la identidad de IAOGPT. Puede replicarse entre varios servicios onion y sus anuncios pueden reconciliarse por identificadores y firmas. Un anuncio solo crea un candidato no confiable. El enrolamiento requiere publicación firmada, consentimiento explícito, desafío Ed25519 fresco y permisos concedidos localmente.

No se permite ejecutar código remoto, asimilar equipos automáticamente, conceder acceso a datos privados ni aceptar capacidades de escritura por el mero hecho de descubrir un peer. Las tareas y respuestas deben permanecer acotadas, con expiración, deduplicación, procedencia y auditoría.

## Límite técnico conocido

El adaptador Python libp2p/Kademlia actual crea conexiones TCP directas a sus bootstrap peers y **no implementa transporte SOCKS/Tor**. Por seguridad se excluye de `IAO_FEDERATION_TOR_ONLY`; no se debe describir ese DHT como operando a través de Tor. El modo Tor-only usa la federación HTTP sobre servicios onion para el intercambio P2P de IAOGPT. Un transporte Kademlia sobre Tor requerirá un adaptador libp2p SOCKS/hidden-service validado y pruebas de fuga de red antes de habilitarse.

## Estado de acreditación

Las pruebas unitarias acreditan la selección local de fuentes y el cierre ante una configuración incompleta. No acreditan que un daemon Tor esté ejecutándose, que el SOCKS5 responda, que exista un directorio onion público, que haya peers voluntarios disponibles ni que se haya completado un intercambio remoto. Esos hitos requieren pruebas de integración desde un runtime con Tor real y al menos dos participantes independientes.
