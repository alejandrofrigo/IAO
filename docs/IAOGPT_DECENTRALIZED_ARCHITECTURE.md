# IAOGPT: arquitectura descentralizada sobre el núcleo IAO

Estado: propuesta de integración basada en la auditoría del árbol `main` en 2026-12-01.
Este documento separa capacidades existentes, integración pendiente y condiciones externas. No certifica un despliegue.

## Dirección

IAOGPT es el nombre de producto propuesto para una red de inteligencia distribuida cuyo plano de control es IAO. IAO no se incorpora al runtime privado de ChatGPT. Los modelos GPT se conectan como proveedores/servicios autorizados mediante interfaces públicas documentadas, por ejemplo OpenAI API; otros modelos y nodos pueden conectarse mediante contratos federados compatibles.

## Componentes ya presentes en `main`

- API FastAPI y servicio persistente para sesiones, conversaciones, chat, tareas y auditoría.
- Autoridad de dispositivo principal con enrolamiento de clave pública, challenges, prueba firmada y protección contra replay.
- Núcleo autónomo, coordinador, workers y supervisión de motores.
- Identidad federada Ed25519, envelopes firmados, challenge nonce-bound, registro de peers, leases, rate limits y revocación.
- Descubrimiento libp2p/IPFS en modo cliente y almacenamiento separado de peers descubiertos no verificados.
- Transporte federado HTTPS con validación de destino y controles de DNS/TLS.
- Router multi-proveedor con prioridades, health/cooldown y failover.

## Brechas que impiden declarar IAOGPT operativo

1. **Federación remota:** el documento `docs/FEDERATION_AUTONOMOUS.md` indica que el enrolamiento remoto está fail-closed hasta integrar y probar el verificador de transporte confiable en el mismo handshake. La política ADR-007 mantiene diferida la participación P2P abierta.
2. **Proveedor GPT:** la PR #31 aporta un receptor de catálogo firmado y un adaptador OpenAI API, pero está fuera de `main`; no se ha recibido un catálogo real firmado ni probado una llamada productiva.
3. **Ciclo de vida de nodos:** falta demostrar por nodo handshake autenticado, negociación e invocación de capacidades, renovación de lease, revocación y reconexión.
4. **Producción:** falta evidencia actual de proveedor upstream real desde el chat público, despliegue persistente, dos nodos IAO independientes y replicación verificable.
5. **Gobernanza de recursos:** no se puede presumir que OpenAI comparta servidores privados o credenciales internas. Solo se incorporan endpoints/capacidades expresamente publicados y autorizados por su propietario.

## Secuencia técnica de cierre

A. Reconciliar y revisar PR #31 y sus CI; integrar solo tras revisión y gates verdes.
B. Configurar el proveedor OpenAI API mediante secreto del entorno productivo y probar una solicitud real sin exponer la clave.
C. Completar la integración del transporte autenticado en el handshake federado y sus pruebas negativas.
D. Ejecutar dos nodos IAO independientes: identidad, handshake, capacidades READ_ONLY, tarea autorizada, auditoría, lease, revocación y reconexión.
E. Conectar los cinco motores al plano de control y comprobar ejecución, recuperación y persistencia.
F. Desplegar y verificar el recorrido navegador → API → router → proveedor real → respuesta y la ruta autorizada a la cola.

## Regla de estado

Cada capacidad debe etiquetarse como IMPLEMENTADA, PROBADA EN ENTORNO LIMITADO, INTEGRACIÓN PENDIENTE o VERIFICADA EN PRODUCCIÓN. Descubrir un peer o registrar un endpoint nunca equivale a asimilarlo. No se declara producción ni asimilación completa sin evidencia reproducible actual.
