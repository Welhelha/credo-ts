---
'@credo-ts/tenants': patch
---

A DIDComm v1 encrypted message with more recipients than `maxV1EnvelopeRecipients` in the DIDComm module config is rejected before the agent looks for the tenant of the message. Before, every recipient cost a storage lookup with no limit, so an unauthenticated sender could keep an agent with tenants busy with one large message.
