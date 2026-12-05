# IAOGPT — Tor v3, descubrimiento recíproco y cifrado de mensajes

## Componentes ya presentes en esta rama
- compose.production.yaml, Dockerfile.tor, deploy/tor/torrc y su entrypoint definen una instancia Tor con servicio onion v3, SOCKS5 local y reenvío a la API.
- tools/deploy_persistent_onion.py verifica la identidad existente, inicia API/Tor/worker, lee el hostname v3 y prueba /health/live a través de SOCKS5.
- omega.federation_transport enruta peticiones .onion mediante SOCKS5 con resolución remota, límites y rechazo de redirecciones.
- omega.federation.Node publica identidad y anuncios Ed25519, responde retos nonce-bound y autentica mensajes con firma, nonce, leases y capacidades READ_ONLY.
- omega.external_network.TorOnionDirectories consulta directorios onion; un anuncio descubierto solo crea un candidato no confiable.

## Cifrado de aplicación añadido
omega.federation_crypto añade sobres de mensaje v1 con X25519 efímero, HKDF-SHA256 y ChaCha20-Poly1305. El emisor cifra para la clave X25519 del destinatario y firma el sobre cifrado con su identidad Ed25519. El receptor verifica primero la firma, comprueba emisor/destinatario y autentica el texto cifrado antes de entregar el contenido.

Las claves X25519 son independientes de Ed25519 y se guardan con permisos 0600. El consumidor debe aplicar deduplicación persistente por message_id, expiración y autorización de capacidad.

LÍMITE DE INTEGRACIÓN: el módulo criptográfico es una primitiva nueva con pruebas de intercambio entre dos identidades independientes; todavía no está conectado al camino de compatibilidad Node.send/handle v1 ni a la publicación de identidad. No debe afirmarse que todo el tráfico federado ya está cifrado a nivel de aplicación hasta completar esa integración y migración de claves.

## Publicación y reciprocidad
Cada participante debe ejecutar su propia instancia; cada Tor v3 genera su propia dirección y mantiene su clave onion en su volumen local. Ninguna dirección, clave onion o nodo se define como la identidad de IAOGPT. La publicación pública debe ser un descriptor Ed25519 firmado con endpoint onion, clave de cifrado, capacidades declaradas, consentimiento y vencimiento.

El descubrimiento debe consultar varias fuentes onion sustituibles, verificar firma y vencimiento, y después realizar el handshake firmado y nonce-bound en ambas direcciones. El hallazgo de un anuncio no implica aceptación, enrolamiento ni intercambio. No se crea un directorio único obligatorio: se pueden configurar varios directorios voluntarios y reconciliar sus anuncios firmados.

## Acreditación comprobable y límites
El workflow de PR ejecutó la validación del controlador de despliegue y la validación de Compose. En el run observado, el job Deploy on persistent IAOGPT host quedó SKIPPED porque solo se ejecuta en workflow_dispatch autorizado y requiere un runner persistente preaprovisionado con etiqueta iaogpt-persistent. Por tanto, ese run no acredita hostname onion publicado ni respuesta HTTP remota.

Las pruebas criptográficas locales acreditan el cifrado/descifrado y el rechazo de alteraciones entre dos identidades de prueba. No acreditan dos nodos públicos reales. La acreditación final exige ejecutar el workflow de despliegue en el host persistente autorizado, obtener el hostname desde Tor, comprobarlo desde una segunda red Tor independiente y completar ida y vuelta con dos participantes que hayan enrolado voluntariamente sus claves Ed25519/X25519.
