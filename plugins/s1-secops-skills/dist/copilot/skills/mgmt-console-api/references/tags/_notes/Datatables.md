<!-- tag: top -->

**Auth.** These endpoints take `Authorization: Bearer <token>`, the same token the Mgmt API sends as `ApiToken`. The `ApiToken` scheme returns HTTP 500 "Header must start with Bearer". `s1_api_get` and `S1Client.request` pick the scheme from the path.

**Content format.** `GET .../datatables/{id}/content` takes `Accept: application/octet-stream` or `*/*`; `Accept: application/json` (the `S1Client` session default) returns 406. A table created from columns and rows returns the JSON document `{columnNames, rows}`; a table whose id ends in `.csv` is a CSV config file and returns CSV text, header row first. Readers must accept both. Create and put-content accept only the JSON document: CSV text gets 400 "request is not valid JSON".
