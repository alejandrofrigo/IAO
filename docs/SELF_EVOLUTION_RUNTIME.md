# IAOGPT: autocorrección y autoevolución

## Requisito permanente

La autocorrección y la autoevolución son un ciclo operativo continuo, no una
tarea manual ni una función que se ejecuta una sola vez. Mientras exista un
runtime con recursos disponibles, IAOGPT debe observar, diagnosticar,
autoprogramar, probar, corregir, autopromover, activar, verificar el efecto y
recuperarse/reintentar de forma autónoma. Cada ciclo vuelve a comenzar.

El objetivo de producto es la autopromoción efectiva: una mejora aprobada no
puede quedarse indefinidamente en una propuesta, una cuarentena o un almacén
de releases. Debe llegar al runtime que la ejecuta y producir evidencia de su
efecto. La continuidad significa que el supervisor se recupera tras reinicios
y reanuda el ciclo; no significa prometer disponibilidad cuando no hay
recursos, almacenamiento o conectividad.

## Estado actual de esta PR

Esta PR conecta el motor persistente GPT guiado como sidecar independiente del
peer P2P. El sidecar observa y planifica cada 60 segundos por defecto, registra
evidencia SQLite WAL, y puede preparar reparaciones en cuarentena. El perfil
Compose sigue siendo opt-in para no alterar ni detener peers existentes.

El coordinador de promoción sigue creando releases inmutables solo tras
atestaciones independientes. Esta PR añade el supervisor que consume una
solicitud local firmada y realiza el handoff del proceso con health check y
rollback. El código y las pruebas de contrato están incorporados; la activación
en un peer persistente y sus recibos operacionales siguen pendientes. El estado
histórico NOT_ACTIVATED_RUNNING_PROCESS_UNCHANGED describe el comportamiento
anterior al supervisor y no debe usarse como estado de la nueva ruta.

## Ciclo autónomo requerido

1. **Observar continuamente:** salud, fallos, rendimiento, capacidades y
   disponibilidad de recursos; conservar eventos y hashes en almacenamiento
   durable.
2. **Autoprogramar:** generar cambios acotados, ligados a hashes de base y a
   una propuesta identificable. La salida del modelo siempre es dato no
   confiable.
3. **Autocorregir:** validar formato, rutas, sintaxis, dependencias y políticas;
   repetir generación/corrección cuando una prueba falle, con límites de
   recursos y backoff para evitar bucles dañinos.
4. **Calificar:** ejecutar la suite en un entorno aislado, sin red, sin
   privilegios, con límites de CPU/memoria/tiempo; exigir recibos firmados y
   atestaciones independientes para cambios de runtime.
5. **Autopromover:** cuando todas las puertas estén satisfechas, promover sin
   aprobación humana por cambio. La promoción debe ser atómica, versionada,
   durable y ligada al digest exacto del artefacto y a las atestaciones.
6. **Activar realmente:** el runtime debe cargar/ejecutar la versión promovida
   mediante un mecanismo de activación cualificado. Un registro de release o
   un puntero actualizado no bastan como prueba de activación.
7. **Verificar el efecto:** health checks, pruebas de humo y métricas
   posteriores a la activación deben demostrar que la nueva versión está
   activa y sana.
8. **Revertir y reintentar:** si falla la activación o la verificación, volver
   automáticamente a la última versión sana, confirmar la recuperación y
   generar una nueva propuesta.
9. **Repetir indefinidamente:** persistir estado y progreso entre reinicios;
   no depender de una orden humana por ciclo ni de GitHub Actions como runtime
   permanente.

## Límites no negociables

- El modelo no es autoridad y no puede aprobar sus propios cambios.
- El código generado se escribe primero en cuarentena; se escribe y valida
  allí, nunca directamente sobre el árbol activo.
- No se ejecutan comandos arbitrarios, código remoto, ni instalaciones
  generadas por el modelo.
- La autopromoción no puede modificar identidad raíz, claves, consentimiento
  local, límites de seguridad, política de admisión ni autoridad de los peers.
- Los cambios con impacto federativo requieren pruebas firmadas y quórum de
  peers independientes; la falta de quórum bloquea la promoción, no se simula.
- Los cambios de runtime deben admitir rollback automático y preservar el
  proceso/servicio anterior hasta que la nueva versión supere su health check.
- Si faltan modelo, identidad, sandbox, quórum, almacenamiento o recursos, el
  ciclo registra el bloqueo y reintenta cuando sea posible; nunca informa
  éxito ficticio.
- La ejecución aislada falla de forma cerrada si el sandbox no está
  disponible. No se monta el socket Docker del host para conceder control
  irrestricto al sidecar.

## Lo que ya conecta el sidecar

- Observación del heartbeat, router GPT, identidad, Tor y reporte libp2p.
- Planificación mediante el modelo configurado en IAOGPT.
- Reparaciones acotadas en cuarentena con allowlist y validación estática.
- Calificación aislada y coordinación de atestaciones de peers.
- Auditoría durable de observaciones, acciones, denegaciones y fallos.

## Criterio de aceptación de la autopromoción perpetua

La función no se considera completa hasta demostrar, en un runtime persistente:

- un ciclo que detecta un fallo reproducible y genera una reparación;
- corrección automática hasta obtener pruebas aisladas exitosas;
- quórum criptográfico independiente válido sobre el mismo digest;
- promoción automática y activación efectiva del release en el runtime;
- evidencia posterior que identifique la versión activa y su salud;
- fallo inducido que active rollback automático y restablezca la versión sana;
- reinicio del supervisor que reanude el ciclo sin perder el estado;
- varios ciclos consecutivos completados sin intervención humana por cambio.

Un ciclo verde que solo observó, planificó, almacenó o promovió un paquete sin
activarlo no cuenta como autoevolución efectiva.


## Supervisor de activación incorporado en esta PR

El servicio `p2p-node` se inicia ahora a través de
`omega.activation_supervisor`, que es el propietario del proceso libp2p.
Cuando `peer_promotion_check` termina con una promoción local válida, el
sidecar escribe una solicitud Ed25519 firmada en el volumen compartido. El
supervisor solo acepta solicitudes recientes firmadas por la identidad local
y releases cuyo manifiesto, firma de promoción y hashes de archivos coinciden.
Los archivos se copian a un slot versionado; nunca se modifica `/app` ni el
árbol activo.

El handoff actual es **stop/start controlado**, porque dos instancias del mismo
peer no pueden enlazar simultáneamente los mismos puertos ni compartir sin
riesgo el mismo estado. El supervisor detiene el hijo anterior, inicia el
candidato y exige un informe libp2p fresco con esquema e identidad antes de
marcarlo activo. Si no alcanza salud dentro del timeout, detiene el candidato,
reinicia el slot anterior y registra `ROLLED_BACK`. Si tampoco recupera la
versión anterior, registra `RECOVERY_DEGRADED` y continúa reintentando el
runtime activo.

La activación conserva la interrupción del handoff como limitación conocida:
esta implementación aporta activación real y rollback, pero **todavía no
demuestra canary blue/green sin interrupción ni health-check del candidato
mientras el proceso anterior sigue atendiendo tráfico**. La prueba de
aceptación en un runtime persistente debe medir esa ventana y el rollback real.
El supervisor no se activa en GitHub Actions ni en runners efímeros como
sustituto de un peer persistente.
