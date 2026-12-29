# IAOGPT model routing contract

The sovereign runtime routes inference only to:

1. A model running locally on the same device, through the fixed loopback Ollama adapter.
2. A bilaterally admitted IAOGPT peer reached through its authenticated federation transport.

Hosted vendor model APIs and arbitrary HTTPS model gateways are not providers
in the sovereign runtime. There is no cloud/vendor fallback. If no local model
or admitted peer is available, the request fails closed and preserves local
state; it does not switch to a centralized provider.

Peer responses may be combined by the requesting client. That client-side
aggregation does not grant it federation authority, validator status, or
control over other peers.
