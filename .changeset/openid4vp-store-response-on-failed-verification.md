---
"@credo-ts/openid4vc": patch
---

The OpenID4VP verifier now keeps the authorization response of a verification session that ends in the `Error` state, in the new `rawInvalidAuthorizationResponsePayload` property of the session. It holds the decrypted payload when the response could be parsed, and the response as received otherwise. It is not verified, only use it for debugging. `authorizationResponsePayload` is now only set once the response is verified.
