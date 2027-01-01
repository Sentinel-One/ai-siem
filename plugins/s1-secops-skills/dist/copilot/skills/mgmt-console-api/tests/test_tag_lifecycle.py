"""
Tag Manager lifecycle round-trip test, REVERSIBLE.

Exercises the Tag Manager v2.1 endpoint surface at one site or account:

    CREATE  POST   /web/api/v2.1/tag-manager
            (body: {data: {type: agents, key, value, description}, filter: {siteIds|accountIds}})
    LIST    GET    /web/api/v2.1/agents/tags?ids=<id>&siteIds|accountIds=<scope>
    LIST    GET    /web/api/v2.1/agents/tags?key=<run key>&siteIds|accountIds=<scope>
    UPDATE  PUT    /web/api/v2.1/tag-manager/{tag_id}   (body: {data: {key, value, description}})
    DELETE  DELETE /web/api/v2.1/tag-manager            (body: {filter: {tagIds: [<id>], siteIds|accountIds}})
    VERIFY  GET    by ids and by key, at the same scope (expect 0 hits)

The tag is an endpoint tag whose key carries the run tag. It is attached to
no endpoint. The create takes `type: agents`; "endpoints" is refused with
HTTP 400 "is not a valid choice".

The DELETE is filter-based: it removes every tag that matches the filter. The
test sends only this run's tag id together with the scope, and refuses to
send the DELETE unless the id was listed with the run-tag key first.

The tag list trails a write by a second or two, so every read-back polls for
up to 30 seconds before it counts as a failure.

Dynamic asset tag rules run as the console runs them. An asset inventory tag
is created through the unified tags GraphQL (`createTag` on
/web/api/v2.1/unifiedtags/graphql), a disabled rule carrying it through the
console GraphQL (`createTagRule` on /web/api/v2.1/graphql), read back with
GET /web/api/v2.1/xdr/assets/tags/rules, previewed with POST .../rules/test
(the run-tag condition must match 0 assets), then deleted with
`deleteTagRules` and `deleteTags` and checked gone. Endpoint tags from Tag
Manager and asset inventory tags are separate: a rule takes only the latter.

Scope
-----
The create, every list and the delete name the site or account. Without it
the console treats the call as global scope, and a site- or account-level
token gets a misleading HTTP 403. Any 403 fails the test: it is never a skip.

The DELETE runs in a `finally` block, so a failed LIST or UPDATE still
cleans up.

Usage
-----
    python tests/test_tag_lifecycle.py --site-id <site id>
    python tests/test_tag_lifecycle.py --account-id <account id>
    python tests/test_tag_lifecycle.py --site-id <id> --keep    # leave the tag

With neither flag, the token must reach exactly one account, which is used.

Exit codes: 0 full round trip, 1 create failed, 2 list failed, 3 update
failed, 4 delete failed, 5 tag still present after delete, 6 asset tag rule
check failed.
"""
from __future__ import annotations

import argparse
import sys
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

SCRIPTS_DIR = Path(__file__).resolve().parent.parent / "scripts"
sys.path.insert(0, str(SCRIPTS_DIR))

from s1_client import S1Client, S1APIError  # noqa: E402

RUN_TAG = f"smoke-{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')}-{uuid.uuid4().hex[:8]}"
TAG_KEY = f"{RUN_TAG}-key"
TAG_KEY_UPDATED = f"{TAG_KEY}-updated"

TAG_MANAGER = "/web/api/v2.1/tag-manager"
TAG_LIST = "/web/api/v2.1/agents/tags"
TAG_RULES = "/web/api/v2.1/xdr/assets/tags/rules"


def _log(msg: str) -> None:
    print(f"[{time.strftime('%H:%M:%S')}] {msg}", flush=True)


def _poll(read, done, timeout: float = 30.0):
    """Re-read until done(result) or timeout; returns the last result.

    The tag list trails a write by a second or two: an update or delete is
    not visible in GET /agents/tags at once.
    """
    deadline = time.time() + timeout
    while True:
        result = read()
        if done(result) or time.time() >= deadline:
            return result
        time.sleep(1)


def resolve_scope(client: S1Client, account_id: Optional[str], site_id: Optional[str]) -> Dict[str, list]:
    if site_id:
        return {"siteIds": [site_id]}
    if account_id:
        return {"accountIds": [account_id]}
    resp = client.get("/web/api/v2.1/accounts", params={"limit": 2})
    accts = resp.get("data") or []
    total = (resp.get("pagination") or {}).get("totalItems") or len(accts)
    if total != 1:
        raise SystemExit(f"token reaches {total} accounts: pass --site-id or --account-id")
    return {"accountIds": [accts[0]["id"]]}


def _scope_params(scope: Dict[str, list]) -> Dict[str, str]:
    return {k: ",".join(v) for k, v in scope.items()}


def list_by_id(client: S1Client, tag_id: str, scope: Dict[str, list]) -> List[Dict[str, Any]]:
    params = {"ids": tag_id, "limit": 50, **_scope_params(scope)}
    return [t for t in client.iter_items(TAG_LIST, params=params) if t.get("id") == tag_id]


def list_by_key(client: S1Client, key: str, scope: Dict[str, list]) -> List[Dict[str, Any]]:
    params = {"key": key, "limit": 50, **_scope_params(scope)}
    return [t for t in client.iter_items(TAG_LIST, params=params) if t.get("key") == key]


def asset_rule_scopes(client: S1Client, scope: Dict[str, list]) -> Dict[str, Any]:
    if "siteIds" in scope:
        site = client.get(f"/web/api/v2.1/sites/{scope['siteIds'][0]}").get("data") or {}
        return {"scopeType": "site",
                "scopeIds": {"accounts": [site.get("accountId")], "sites": scope["siteIds"]}}
    return {"scopeType": "account", "scopeIds": {"accounts": scope["accountIds"], "sites": []}}


UNIFIED_TAGS_GQL = "/web/api/v2.1/unifiedtags/graphql"
CONSOLE_GQL = "/web/api/v2.1/graphql"
RULE_TAG_KEY = "zz_" + RUN_TAG.replace("-", "_")


def _gql(client: S1Client, path: str, op: str, query: str, variables: Dict[str, Any]) -> Dict[str, Any]:
    """POST a GraphQL operation; a 200 that carries `errors` raises like an HTTP error."""
    params = {"opname": op} if path == CONSOLE_GQL else None
    resp = client.post(path, json_body={"operationName": op, "query": query, "variables": variables},
                       params=params)
    if resp.get("errors"):
        raise S1APIError(200, f"{op}: {resp['errors'][0].get('message')}", resp)
    return resp.get("data") or {}


def _gql_scope(scope: Dict[str, list]) -> Dict[str, Any]:
    if "siteIds" in scope:
        return {"scopeType": "SITE", "scopeIds": scope["siteIds"]}
    return {"scopeType": "ACCOUNT", "scopeIds": scope["accountIds"]}


def _rules_with_id(client: S1Client, rule_id: str, scope: Dict[str, list]) -> List[Dict[str, Any]]:
    params = {**_scope_params(scope), "limit": 100}
    return [r for r in client.iter_items(TAG_RULES, params=params) if r.get("id") == rule_id]


def asset_tag_rule_lifecycle(client: S1Client, scope: Dict[str, list], keep: bool) -> int:
    """Dynamic tag rule round trip through the GraphQL operations the console uses.

    Asset inventory tag CREATE (unified tags GraphQL) -> rule CREATE, disabled
    (console GraphQL) -> LIST (REST) -> rule preview matches 0 assets -> rule
    DELETE -> tag DELETE -> VERIFY both gone. The rule condition is the run tag,
    so it matches no asset even if it were enabled.
    """
    tag_id = rule_id = None
    rc = 0
    try:
        tag = _gql(client, UNIFIED_TAGS_GQL, "CreateTag",
                   "mutation CreateTag($input: TagInput, $scope: ScopeInput) "
                   "{ createTag(input: $input, scope: $scope) { id key value } }",
                   {"input": {"key": RULE_TAG_KEY, "value": "v1",
                              "description": f"Smoke test. run_tag={RUN_TAG}. Safe to delete."},
                    "scope": _gql_scope(scope)})["createTag"]
        tag_id = tag["id"]
        _log(f"ASSET TAG CREATE ok: tag_id={tag_id}")
        scopes = asset_rule_scopes(client, scope)
        rule = _gql(client, CONSOLE_GQL, "CreateTagRule",
                    "mutation CreateTagRule($input: TagRuleCreateInput!, $scope: AssetInventoryScopeSelectorInput) "
                    "{ createTagRule(input: $input, scope: $scope) { id name status } }",
                    {"input": {"name": f"{RUN_TAG}-rule", "description": "", "status": "DISABLED",
                               "surface": "ENDPOINT", "tags": [tag_id],
                               "scopes": {"scopeType": scopes["scopeType"].upper(),
                                          "scopeIds": {**scopes["scopeIds"], "groups": []}},
                               "conditions": {"operand": "AND", "properties": [
                                   {"type": "STRING", "string": {"name": "ACTIVE_COVERAGE",
                                                                 "operand": "EQUALS", "values": [RUN_TAG]}}]}},
                     "scope": _gql_scope(scope)})["createTagRule"]
        rule_id = rule["id"]
        _log(f"TAG RULE CREATE ok: rule_id={rule_id} status={rule.get('status')}")

        listed = _poll(lambda: _rules_with_id(client, rule_id, scope), lambda r: len(r) == 1)
        tags = [t.get("id") for t in (listed[0].get("tags") or [])] if listed else []
        if len(listed) != 1 or tag_id not in tags or listed[0].get("status") != "disabled":
            _log(f"TAG RULE LIST FAILED: {len(listed)} hit(s), tag attached={tag_id in tags}")
            return 6
        _log("TAG RULE LIST ok: 1 hit, disabled, carries the run tag")

        body = {"name": f"{RUN_TAG}-rule", "scopes": scopes,
                "conditions": {"operand": "and", "properties": [
                    {"name": "activeCoverage", "operand": "equals", "type": "string", "values": [RUN_TAG]}]}}
        preview = client.post(f"{TAG_RULES}/test", json_body=body,
                              params={**_scope_params(scope), "limit": 5}, allow_retry=True)
        if (preview.get("pagination") or {}).get("totalItems") != 0:
            _log("TAG RULE PREVIEW FAILED: the run-tag condition matched assets")
            return 6
        _log("TAG RULE PREVIEW ok: matches 0 assets")
    except S1APIError as e:
        _log(f"ASSET TAG RULE FAILED: HTTP {e.status} {e}")
        rc = 6
    finally:
        if keep:
            _log(f"KEEP flag set. Leaving tag rule {rule_id} and asset tag {tag_id}")
        else:
            rc = cleanup_asset_tag_rule(client, scope, rule_id, tag_id) or rc
    return rc


def cleanup_asset_tag_rule(client: S1Client, scope: Dict[str, list],
                           rule_id: Optional[str], tag_id: Optional[str]) -> int:
    rc = 0
    if rule_id:
        try:
            n = _gql(client, CONSOLE_GQL, "DeleteTagRules",
                     "mutation DeleteTagRules($ids: [ID!]!, $scope: AssetInventoryScopeSelectorInput) "
                     "{ deleteTagRules(ids: $ids, scope: $scope) { affected } }",
                     {"ids": [rule_id], "scope": _gql_scope(scope)})["deleteTagRules"]["affected"]
            left = _poll(lambda: _rules_with_id(client, rule_id, scope), lambda r: not r)
            if n != 1 or left:
                _log(f"TAG RULE DELETE FAILED: affected={n}, still listed={len(left)}")
                rc = 7
            else:
                _log("TAG RULE DELETE ok: affected=1, gone from the list")
        except S1APIError as e:
            _log(f"TAG RULE DELETE FAILED: HTTP {e.status} {e}")
            rc = 7
    if tag_id:
        try:
            n = _gql(client, UNIFIED_TAGS_GQL, "DeleteTags",
                     "mutation DeleteTags($ids: [ID!]!, $scope: ScopeInput) { deleteTags(ids: $ids, scope: $scope) }",
                     {"ids": [tag_id], "scope": _gql_scope(scope)})["deleteTags"]
        except S1APIError as e:
            _log(f"ASSET TAG DELETE FAILED: HTTP {e.status} {e}")
            return 7
        try:
            _gql(client, UNIFIED_TAGS_GQL, "Tag", "query Tag($id: ID!) { tag(id: $id) { id } }", {"id": tag_id})
            _log("ASSET TAG VERIFY FAILED: the tag still reads back")
            rc = 7
        except S1APIError as e:
            if "not found" not in str(e):
                _log(f"ASSET TAG VERIFY FAILED: HTTP {e.status} {e}")
                return 7
            if n != 1:
                _log(f"ASSET TAG DELETE FAILED: deleted {n}")
                return 7
            _log("ASSET TAG DELETE ok: deleted 1, reads back as not found")
    return rc


def cleanup(client: S1Client, tag_id: str, scope: Dict[str, list]) -> int:
    """Delete this run's tag only, and prove it is gone. Returns 0 or an exit code."""
    mine = _poll(lambda: [t for t in list_by_id(client, tag_id, scope)
                          if RUN_TAG in (t.get("key") or "")], bool)
    if not tag_id or not mine:
        _log(f"DELETE REFUSED: tag {tag_id} is not listed with the run-tag key at this scope")
        _log(f"Manual cleanup: tag_id={tag_id}")
        return 4
    _log(f"DELETE: {TAG_MANAGER} filter tagIds=[{tag_id}] + scope")
    try:
        del_resp = client.delete(TAG_MANAGER, json_body={"filter": {"tagIds": [tag_id], **scope}})
    except S1APIError as e:
        _log(f"DELETE FAILED: HTTP {e.status} {e}")
        _log(f"Manual cleanup: tag_id={tag_id}")
        return 4
    affected = (del_resp.get("data") or {}).get("affected")
    _log(f"DELETE ok: affected={affected}")

    remaining = _poll(lambda: (list_by_id(client, tag_id, scope)
                               + list_by_key(client, TAG_KEY, scope)
                               + list_by_key(client, TAG_KEY_UPDATED, scope)),
                      lambda r: not r)
    if remaining:
        _log(f"VERIFY FAILED: tag {tag_id} still present after delete ({len(remaining)} hit(s))")
        return 5
    _log("VERIFY ok: tag removed (0 hits by id, 0 by key)")
    if affected != 1:
        _log(f"DELETE FAILED: expected affected=1, got {affected}")
        return 4
    return 0


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--account-id", help="create the tag at this account")
    ap.add_argument("--site-id", help="create the tag at this site")
    ap.add_argument("--keep", action="store_true", help="skip delete after run")
    args = ap.parse_args()

    client = S1Client(timeout=30)
    scope = resolve_scope(client, args.account_id, args.site_id)
    _log(f"run_tag={RUN_TAG}  scope={sorted(scope)[0]}")

    # --- 1. CREATE ---
    body = {"data": {"type": "agents", "key": TAG_KEY, "value": "v1",
                     "description": f"Smoke test. run_tag={RUN_TAG}. Safe to delete."},
            "filter": scope}
    _log(f"CREATE: POST {TAG_MANAGER} type=agents key={TAG_KEY!r}")
    try:
        created = client.post(TAG_MANAGER, json_body=body).get("data") or {}
    except S1APIError as e:
        _log(f"CREATE FAILED: HTTP {e.status} {e}")
        return 1
    tag_id = created.get("id")
    if not tag_id:
        _log("CREATE FAILED: response carried no tag id")
        return 1
    _log(f"CREATE ok: tag_id={tag_id} scopeLevel={created.get('scopeLevel')}")

    rc = 0
    try:
        # --- 2. LIST by id and by key ---
        by_id = _poll(lambda: list_by_id(client, tag_id, scope), lambda r: len(r) == 1)
        by_key = [t for t in list_by_key(client, TAG_KEY, scope) if t.get("id") == tag_id]
        if len(by_id) != 1 or len(by_key) != 1 or by_id[0].get("value") != "v1":
            _log(f"LIST FAILED: by id {len(by_id)} hit(s), by key {len(by_key)} hit(s)")
            rc = 2
        else:
            _log(f"LIST ok: 1 hit by id, 1 by key; type={by_id[0].get('type')} "
                 f"endpoints={by_id[0].get('totalEndpoints')}")

        # --- 3. UPDATE (rename key, change value and description) ---
        if not rc:
            _log(f"UPDATE: PUT {TAG_MANAGER}/{tag_id} key -> {TAG_KEY_UPDATED!r}, value -> 'v2'")
            try:
                client.put(f"{TAG_MANAGER}/{tag_id}", json_body={"data": {
                    "key": TAG_KEY_UPDATED, "value": "v2",
                    "description": f"Smoke test updated. run_tag={RUN_TAG}."}})
                after = _poll(lambda: list_by_id(client, tag_id, scope),
                              lambda r: len(r) == 1 and r[0].get("key") == TAG_KEY_UPDATED
                              and r[0].get("value") == "v2")
                if len(after) != 1 or after[0].get("key") != TAG_KEY_UPDATED or after[0].get("value") != "v2":
                    _log(f"UPDATE FAILED: read-back does not match ({len(after)} hit(s))")
                    rc = 3
                else:
                    _log("UPDATE ok: read-back key and value match")
            except S1APIError as e:
                _log(f"UPDATE FAILED: HTTP {e.status} {e}")
                rc = 3

        # --- 4. Dynamic asset tag rule round trip ---
        rc = rc or asset_tag_rule_lifecycle(client, scope, args.keep)
    finally:
        # --- 5/6. DELETE + VERIFY ---
        if args.keep:
            _log(f"KEEP flag set. Leaving tag {tag_id}")
        else:
            rc = cleanup(client, tag_id, scope) or rc

    if rc:
        return rc
    _log("Tag lifecycle: CREATE -> LIST -> UPDATE -> TAG RULE ROUND TRIP -> DELETE -> VERIFY, ALL OK")
    return 0


if __name__ == "__main__":
    sys.exit(main())
