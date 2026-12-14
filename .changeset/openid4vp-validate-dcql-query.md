---
'@credo-ts/openid4vc': patch
---

The OpenID4VP verifier now validates the DCQL query when creating an authorization request, and rejects an invalid one, such as a query with duplicate credential query ids or with `credential_sets` or `claim_sets` that reference unknown ids. Such a request was created before and only failed when the response was verified.
