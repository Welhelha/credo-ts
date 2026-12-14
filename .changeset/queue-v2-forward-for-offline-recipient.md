---
'@credo-ts/didcomm': patch
---

A mediator with the `DirectDelivery` forwarding strategy queues a DIDComm v2 forward for a recipient that is offline. Before this, the forward's `next` DID (a `did:peer`, say) was read as a base58 verkey, which threw `Could not decode data from base58 string`, and the message was dropped.
