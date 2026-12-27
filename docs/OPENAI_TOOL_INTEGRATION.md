# Integración opcional de OpenAI en IAOGPT

IAOGPT puede usar OpenAI como proveedor de inferencia sin convertirlo en coordinador,
bootstrap, almacén ni dependencia obligatoria de la federación.

## Configuración

Configurar los secretos únicamente en el gestor de secretos del runtime:

- `MODEL_ADAPTER=openai-responses`
- `MODEL_ID=gpt-4.1-mini` (o un modelo habilitado en la cuenta)
- `OPENAI_API_KEY` (credencial privada de la cuenta)

La búsqueda web alojada de OpenAI permanece desactivada por defecto. Para habilitarla
explícitamente, configurar `OPENAI_ENABLE_WEB_SEARCH=true`. Las llamadas consumen
cuota y facturación de la cuenta OpenAI correspondiente; no se habilita automáticamente
ni se presupone que exista crédito gratuito.

## Límites y soberanía

- La API Responses se usa mediante HTTPS y el endpoint fijo de OpenAI.
- `store=false` solicita que la respuesta no se almacene como estado de conversación
  en la API; esto no sustituye la revisión de las políticas de retención aplicables.
- Las respuestas del modelo y de las herramientas son datos no autoritativos.
- La búsqueda web es una herramienta alojada de OpenAI, no un peer de la federación.
- No se registra automáticamente ningún servidor MCP remoto. Cada servidor MCP es
  externo y puede recibir los datos que IAOGPT le envíe; debe revisarse, limitarse
  por herramientas permitidas y habilitarse con autorización explícita antes de
  incorporarlo.
- Los peers siguen siendo participantes independientes: deben descubrirse, validar
  identidad, demostrar consentimiento criptográfico y superar las verificaciones
  de intercambio y réplica. OpenAI no suministra ni acredita esos peers.

## Modo de operación

El adaptador es opcional. Los adaptadores existentes (OpenAI Chat Completions,
Anthropic, Gemini, Groq, DeepSeek y Ollama) permanecen disponibles. Sin clave y
selección explícita, el proveedor sigue desactivado. La federación no debe depender
de este adaptador para descubrir, admitir, replicar o recuperarse de peers.
