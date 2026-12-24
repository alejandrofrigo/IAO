# IAOGPT: autocorrección y autoevolución

## Estado de la implementación

IAOGPT incorpora un motor persistente de autoevolución GPT guiada en
`omega.self_evolution_runtime`. Este perfil lo ejecuta como proceso separado
del peer P2P, compartiendo su volumen persistente. El proceso de federación
continúa siendo independiente: el sidecar no reemplaza ni reinicia el nodo.

El motor realiza un ciclo configurable (60 segundos por defecto, limitado a
15–3600 por el runtime) de observación, planificación, autorización,
ejecución de capacidades registradas y auditoría SQLite WAL.

## Capacidades

- Autodiagnóstico de heartbeat del worker, router de modelos, identidad
  criptográfica, estado Tor y reporte libp2p.
- Planificación de mejoras mediante el modelo configurado en el router de
  IAOGPT; puede utilizar inferencia local y no requiere un proveedor central
  como principio arquitectónico.
- Propuestas de reparación de código en cuarentena, con rutas permitidas,
  límites de tamaño, comparación SHA-256 contra la versión base, validación
  sintáctica, copias de seguridad y reversión.
- Calificación aislada de las reparaciones y promoción condicionada a recibos
  de pruebas y quórum de peers de confianza independientes.
- Registro durable de cada observación, acción, denegación, éxito o fallo.

## Límites de seguridad que no se pueden saltar

1. El modelo propone; el motor determinista valida rutas, capacidades y
   autorización. La respuesta del modelo y los datos de peers son datos no
   confiables.
2. El código generado solo se escribe en el workspace de reparación, nunca
   directamente sobre el árbol activo.
3. No se ejecutan comandos arbitrarios, código remoto, instalaciones,
   cambios de identidad, secretos, permisos, políticas ni despliegues.
4. La promoción no equivale a activación en producción. La activación en vivo
   sigue denegada hasta que exista un supervisor de activación cualificado.
5. La ejecución aislada de pruebas falla de forma cerrada si no hay un motor
   de contenedores disponible. Este perfil no monta el socket Docker del host,
   deliberadamente; por tanto no concede a IAOGPT control sobre el daemon.
6. La ausencia de modelo, identidad, configuración o almacenamiento durable
   se registra como limitación; nunca se inventa una reparación exitosa.

## Activación opcional en un peer independiente

El servicio se encuentra en el perfil Compose `self-evolution` para no
alterar el arranque existente de los peers. Se activa junto al servicio
`p2p-node` usando `--profile self-evolution`. Requiere que el operador del
peer configure localmente `OMEGA_TOKEN_KEY` y `AUDIT_HMAC_KEY`, y que la
identidad criptográfica de producción ya esté provisionada en el volumen
persistente. El archivo de entorno de runtime puede seleccionarse mediante
`IAOGPT_RUNTIME_ENV_FILE`; no se suben secretos al repositorio.

La activación del perfil no demuestra por sí sola disponibilidad pública,
conectividad onion, nuevas admisiones ni operación 24/7. Esas capacidades
requieren evidencia de ejecución del peer independiente.

## Criterio de aceptación

Una reparación solo puede considerarse corregida cuando hay:
- propuesta identificada y ligada a hashes de los archivos base;
- validación estática;
- recibo firmado de pruebas aisladas exitosas;
- atestaciones de peers independientes que alcancen el quórum configurado;
- reversión disponible y evidencia persistente.

Un ciclo verde que solo observó o planificó no se contabiliza como reparación.
