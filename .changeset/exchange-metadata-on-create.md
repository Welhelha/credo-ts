---
"@credo-ts/didcomm": patch
---

`proposeCredential`, `offerCredential`, `createOffer`, `proposeProof`, `requestProof` and `createRequest` accept a `metadata` option that is set on the new exchange record before it is first saved, so the first state changed event already carries it.
