---
"@credo-ts/openid4vc": patch
---

`createAuthorizationRequest` on the OpenID4VP verifier takes a `baseUri` for the authorization request uri, a custom scheme such as `haip-vp://` or an https url. `openid4vp://` is still used when it is not provided. It can't be used with the `dc_api` and `dc_api.jwt` response modes.
