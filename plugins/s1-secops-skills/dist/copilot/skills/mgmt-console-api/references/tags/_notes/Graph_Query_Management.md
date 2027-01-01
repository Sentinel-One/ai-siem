<!-- tag: top -->

**Scope.** Every call here needs `accountIds`. Without it the console answers 403 code 4030010 "No permissions for requested scope found", which reads like a permission problem. On an account-level token, `siteIds` (alone or with `accountIds`) also returned 403 4030010; use `accountIds`.

**Saving a Graph Explorer query.** The console saves, lists, renames and deletes Graph Explorer queries through the console GraphQL endpoint, `POST /web/api/v2.1/graphql`, and an API token can do the same:

| Step | Operation |
|---|---|
| Create | `createEntityDbSavedQuery(type: SAVED, input: {name, query}, scope: {scopeId, scopeType: SITE or ACCOUNT})` |
| List | `entityDbSavedQueries(type: SAVED, search, scope, first)`, nodes under `edges[].node` |
| Rename or edit | `updateEntityDbSavedQuery(type: SAVED, queryId, input: {name, query})` |
| Delete | `deleteEntityDbSavedQuery(queryId)` |
| Counts | `entityDbTypeCounts(scope)` returns `recent`, `saved`, `shared` |

`input.query` is a JSON string in the Graph Explorer format, for example `{"nodeType":"finding","where":{"property":"resource_type","operator":"equals","value":"Vulnerability"}}`. Errors come back as `EntityDbGraphqlErrorResponse` (`message`, `errorCode`) with HTTP 200, so check `__typename`. Saved queries belong to the user that saved them: a service user's token lists its own queries, not those a console user saved. Introspection is disabled on this endpoint. `mgmt-console-api/tests/test_xdr_graph_query_lifecycle.py` runs the round trip.

The REST `POST` below stores queries in a separate format: its `query` string must be a legacy query with a root value, which the spec does not describe, and queries saved through GraphQL do not appear in its `GET` listing. Prefer the GraphQL operations for new work.
