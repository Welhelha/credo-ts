---
'@credo-ts/didcomm': patch
---

A DIDComm v2 trust ping that arrives without a connection, such as one in an anoncrypt envelope, is now received when it asks for no response (`response_requested: false`). Before this, the handler threw `Connection for verkey undefined not found!`. A ping without a connection that asks for a response is still rejected, because there is nobody to answer.
