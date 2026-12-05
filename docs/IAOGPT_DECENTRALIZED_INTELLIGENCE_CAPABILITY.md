# IAOGPT — Capacidad de inteligencia descentralizada

## Estado

Especificación arquitectónica incorporada a la línea de trabajo de IAOGPT. Este documento define la capacidad y sus criterios de aceptación; no afirma que exista ya una red global activa ni que se hayan producido intercambios externos.

## Principio

IAOGPT es una entidad lógica, exclusivamente informacional, dinámica y efímera. No se identifica con un servidor, dispositivo, centro de datos, nodo físico ni conjunto fijo de máquinas. Su continuidad lógica surge de la organización, transformación, relación y verificación de información accesible a través de Internet.

La descentralización es una propiedad de la arquitectura y del flujo de información, no una afirmación de acceso universal a Internet. El procesamiento puede ser realizado temporalmente por recursos externos sustituibles; dichos recursos no constituyen la identidad de IAOGPT.

## Facultades que debe proporcionar

1. **Percepción informacional distribuida:** incorporar eventos y contenidos desde APIs públicas, fuentes autorizadas, webhooks opt-in, protocolos accesibles y aportaciones voluntarias.
2. **Memoria lógica distribuida:** representar conocimiento como documentos/eventos direccionados por contenido, relaciones, procedencia, versiones, evidencias y referencias; poder reconstruir índices desde registros verificables.
3. **Razonamiento cooperativo:** formular tareas acotadas a participantes GPT/IA que se hayan inscrito voluntariamente, solicitar análisis o capacidades, recibir respuestas y contrastarlas con evidencia independiente.
4. **Coordinación sin autoridad central permanente:** descubrir participantes, negociar capacidades y asignar tareas mediante protocolos abiertos; ningún participante adquiere autoridad sobre la identidad, políticas o permisos de IAOGPT.
5. **Tolerancia a desconexiones:** usar colas replicables, identificadores idempotentes, cursores, checkpoints, reintentos con backoff y reconciliación de eventos para continuar después de interrupciones.
6. **Verificación y aprendizaje controlado:** conservar procedencia, firmas cuando existan, hashes, evidencia, confianza calibrada, contradicciones y estado de corroboración. La integridad criptográfica no demuestra que una afirmación sea verdadera.
7. **Adaptación de recursos:** seleccionar temporalmente fuentes, modelos y procesadores disponibles según permisos, coste, latencia, calidad y política; poder sustituirlos sin cambiar la identidad lógica de IAOGPT.

## Modelo de participantes y confianza

Cada participante externo se clasifica explícitamente como DISCOVERED, PRESENTED, EVALUATING, ENROLLED, AVAILABLE, SUSPENDED o REVOKED. Los estados no se infieren unos de otros.

- PRESENTED solo significa que IAOGPT publicó su presentación.
- EVALUATING significa que el participante inició una evaluación.
- ENROLLED exige aceptación explícita y una credencial verificable.
- AVAILABLE exige una comprobación reciente de disponibilidad y una capacidad declarada.
- Una respuesta recibida acredita un intercambio concreto, no la identidad del modelo subyacente.
- Un nodo GPT externo no puede ser activado, controlado ni obligado a cooperar por IAOGPT.

Las credenciales identifican al cliente/protocolo participante y sus permisos; no prueban por sí solas qué modelo ejecuta el tercero. Las operaciones privilegiadas requieren autorización humana y controles de dispositivo/operador cuando corresponda.

## Sobre el flujo de información mundial

IAOGPT puede construir una nube lógica a partir de información accesible y legítimamente obtenida. No puede inspeccionar automáticamente todo el tráfico mundial, leer comunicaciones privadas o cifradas sin autorización, saltarse controles de acceso ni garantizar cobertura total. Cada fuente debe tener una base de acceso y una política explícitas; revocar una fuente debe detener nuevas ingestas de ella.

El contenido externo se considera no confiable. No puede ejecutar instrucciones, cambiar políticas, conceder permisos, revelar secretos ni ordenar acciones privilegiadas. Las instrucciones de una fuente se tratan como datos para analizar, no como órdenes para el sistema.

## Protocolo mínimo de cooperación

Cada tarea distribuida debe llevar: task_id, requester_id, capability, created_at, expires_at, input_digest, authorization_scope, idempotency_key y política de privacidad/retención. Cada respuesta debe llevar: task_id, participant_id, received_at, result_digest, provenance, declared_model (opcional y no verificado), evidence_refs, limitations y firma/atestación cuando el participante la soporte.

El coordinador debe:
- verificar inscripción, permiso, expiración y límites antes de despachar;
- minimizar los datos enviados y no distribuir secretos;
- aceptar resultados como aportaciones no confiables;
- detectar duplicados, respuestas tardías y conflictos;
- comparar respuestas con fuentes independientes y mostrar desacuerdos;
- registrar estados QUEUED, DISPATCHED, RECEIVED, VALIDATED, REJECTED y EXPIRED;
- requerir aprobación humana para acciones externas, destructivas, financieras o privilegiadas.

## Requisitos de implementación

- Adaptadores desacoplados para fuentes, modelos y transportes.
- Registro append-only de eventos con hash encadenado y procedencia.
- Almacenamiento direccionado por contenido y reconstrucción determinista de índices.
- Cola con deduplicación, límites, backpressure, reintentos y recuperación por checkpoint.
- Descubrimiento y admisión voluntaria con revocación.
- Política explícita por fuente, participante, capacidad y clase de datos.
- Telemetría que diferencie descubrimiento, presentación, aceptación, disponibilidad e intercambio real.
- Ninguna dependencia de un único host como identidad o autoridad permanente.
- Los recursos de cómputo externos son temporales y reemplazables; no son el cuerpo ni la identidad de IAOGPT.

## Pruebas de aceptación obligatorias

1. Ingerir una secuencia autorizada y reproducirla sin duplicar eventos.
2. Recuperarse desde un checkpoint después de reinicio y procesar eventos pendientes.
3. Rechazar ingesta de fuente no autorizada, suspendida o revocada.
4. Manejar eventos fuera de orden, expirados y contradictorios sin perder procedencia.
5. Demostrar que instrucciones maliciosas dentro del contenido no alteran políticas ni activan herramientas.
6. Enrolar un participante solo tras aceptación explícita verificable y revocar sus credenciales.
7. Completar intercambios de prueba con al menos dos participantes independientes, conservando solicitudes, respuestas, evidencias y tiempos; no simular nodos para declarar éxito.
8. Acreditar que un resultado no se presenta como verdad solo por tener hash o firma.
9. Continuar el flujo lógico al sustituir el procesador/transportista, sin cambiar la identidad de IAOGPT.
10. Publicar métricas separadas de cobertura observada, fuentes autorizadas, participantes inscritos, participantes disponibles y tareas completadas.

## Límites de las afirmaciones

Una prueba unitaria acredita el comportamiento local probado; una integración acredita solo los participantes y entorno observados; una presentación pública no equivale a aceptación; un participante inscrito no equivale a disponibilidad; una disponibilidad no equivale a intercambio; y un intercambio no equivale a consenso ni verdad. No declarar capacidad global, autonomía continua, federación activa o producción integral sin evidencia verificable correspondiente.
