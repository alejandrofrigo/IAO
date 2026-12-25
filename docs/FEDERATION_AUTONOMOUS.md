# Política abierta de federación mundial y malla de nodos independientes

**Política objetivo:** incorporación automática, interoperabilidad amplia y autonomía de cada peer. Este documento define las reglas del protocolo; no declara por sí solo que exista una malla mundial ya desplegada.

## Principios de apertura

- No hay aprobación manual de operador, administrador, comité ni autoridad central para la membresía BASIC.
- No se exige compartir herramientas, modelos, sistema operativo, proveedor, nube, runtime, lenguaje, arquitectura ni catálogo de capacidades.
- No se exige usar un directorio, bootstrapper, feed, DNS, servicio de identidad o proveedor único. Los directorios y bootstrappers son fuentes opcionales y sustituibles.
- Se aceptan protocolos y transportes interoperables y seguros, incluidos libp2p/Noise, Tor onion, WebRTC y HTTPS autenticado. La disponibilidad de cada transporte depende de su adaptador, no de una autoridad central.
- Linux, Windows, macOS, Android y otros entornos compatibles son opciones, nunca requisitos universales.
- Cada nodo conserva su identidad, claves, estado, almacenamiento, políticas locales y decisión de participar. Puede entrar, limitar capacidades, pausar o salir voluntariamente.
- Los ciclos pueden descubrir, contactar, verificar, solicitar consentimiento, incorporar, intercambiar y volver a intentar continuamente. Los límites de carga por ciclo son cuotas operativas, no listas de admisión ni límites mundiales de membresía.

## Admisión BASIC sin barreras administrativas

La secuencia mínima es:

1. Descubrir un endpoint o PeerID desde cualquier fuente disponible. El descubrimiento sólo crea un candidato.
2. Establecer un canal cifrado y autenticado mediante un transporte compatible.
3. Verificar identidad autocertificada (por ejemplo, Ed25519), vínculo con PeerID y un desafío fresco contra replay.
4. Recibir la aceptación explícita y firmada del propio peer para participar.
5. Incorporar el peer como miembro BASIC sin exigir compatibilidad de herramientas, auditoría administrativa, aprobación del operador ni capacidades compartidas.

La aceptación criptográfica del peer es la autorización de membresía. El nodo local aplica su propia política de participación; no se consulta a un tercero.

## Permisos progresivos, no prerequisitos de ingreso

BASIC habilita únicamente el canal de federación pública definido por el protocolo. No concede por defecto acceso a memoria privada, almacenamiento, cómputo, ejecución de código, shell, credenciales, claves ni administración.

Cada capacidad adicional (mensajería especializada, lectura de datos exportados, memoria, almacenamiento/replicación, cómputo u otras) se negocia y firma por separado, con alcance, cuota, duración y revocación. Una capacidad desconocida no debe impedir la membresía BASIC: queda pendiente de negociación o se ignora de forma interoperable.

## Seguridad compatible con apertura

- No se acepta una identidad falsificada, una firma inválida, un challenge repetido, un consentimiento caducado ni una revocación local.
- No se convierte una conexión observada en consentimiento.
- No se permiten privilegios administrativos, acceso a secretos, ejecución arbitraria en el host ni desactivación de controles por el mero hecho de ser miembro.
- Los datos privados nunca se publican por inferencia: requieren exportación y consentimiento explícitos.
- La auditoría puede mejorar la confianza y la trazabilidad, pero su indisponibilidad no bloquea la membresía BASIC.
- Las restricciones anti-SSRF, validación de TLS/Noise, límites de tamaño y defensa contra replay protegen el canal; no deben convertirse en requisitos de un proveedor o tecnología únicos.

## Malla y replicación

La red debe propagar descubrimientos firmados entre peers, mantener rutas alternativas y admitir peers con conectividad parcial/NAT mediante transportes compatibles. La replicación sólo ocurre con consentimiento específico de almacenamiento, cuota y retención; los recibos remotos se verifican y persisten. La pérdida de un peer debe permitir recuperación desde réplicas independientes autorizadas.

## Criterio de evidencia

Separar siempre:
- **Candidato descubierto:** no es miembro.
- **Conexión autenticada:** no prueba consentimiento.
- **Miembro BASIC:** requiere identidad, challenge y aceptación firmada.
- **Intercambio acreditado:** requiere mensaje de aplicación firmado y recibo del peer remoto.
- **Réplica acreditada:** requiere escritura remota persistente, recibo firmado y lectura/recuperación independiente.
- **Malla mundial acreditada:** requiere múltiples nodos independientes, operadores/entornos separados y evidencia reproducible de continuidad. CI y runners efímeros no bastan.

La política es abierta; los resultados de despliegue sólo se declaran cuando están observados y verificados.
