<!-- tag: top -->

**Auth.** These endpoints take `Authorization: Bearer <token>`, the same token the Mgmt API sends as `ApiToken`. The `ApiToken` scheme returns HTTP 500 "Header must start with Bearer". `s1_api_get` and `S1Client.request` pick the scheme from the path.
