# IAO Provider Router

Select only configured HTTPS model providers from the approved provider registry. Respect explicit model-call budgets, timeouts, privacy constraints, and provider health/cooldown. Do not expose credentials or persist request bodies in routing telemetry. Record provider/model identity only when reported by the upstream response; never invent it. Fail closed when no approved provider is available.
