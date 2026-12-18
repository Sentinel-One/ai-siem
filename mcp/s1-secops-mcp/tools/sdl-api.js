/**
 * SDL API tools: sdl-api, sdl-dashboard, sdl-log-parser skills
 *
 * Config-file tools (raw SDL config layer):
 *   sdl_list_files            List every config file visible at a scope
 *   sdl_get_file              Get file content and version, by path or udoId
 *   sdl_put_file              Deploy or update a config file (optimistic locking)
 *   sdl_delete_file           Delete a config file
 *
 * Dashboard lifecycle tools (dashboardsV2, the console's own surface):
 *   sdl_list_dashboards       List dashboards with owner and sharing metadata
 *   sdl_get_dashboard         Read one dashboard including its tabs
 *   sdl_create_dashboard      Create from a full dashboard-JSON config
 *   sdl_share_dashboard       Share with the account or with users
 *   sdl_save_dashboard_layout Save panel positions (layout only) of one tab
 *   sdl_delete_dashboard      Delete a dashboard
 *
 * Datatables (REST /sdl/v2/api/datatables, Bearer):
 *   sdl_datatable_list        List datatables visible at a scope
 *   sdl_datatable_get         Metadata of one datatable
 *   sdl_datatable_quota       Account datatable quota and upload size limit
 *   sdl_datatable_get_content Read a datatable's columns and rows
 *   sdl_datatable_create      Create a datatable from rows, a CSV file or a JSON file
 *   sdl_datatable_put_content Replace a datatable's content
 *   sdl_datatable_update      Change a datatable's description
 *   sdl_datatable_delete      Delete a datatable
 *
 * Ingest:
 *   hec_ingest                Ingest raw logs/events into SDL via HEC
 *
 * Config files and dashboards run on `POST /sdl/v2/graphql`. The legacy REST
 * `/sdl/api/*File` endpoints are NOT used: they silently omit every
 * udoId-addressed dashboard (1,914 vs 2,264 files on a live tenant) and return
 * `success/noSuchFile` for any of them.
 */

import {
  configFiles, configFile, putConfigFile, deleteConfigFile,
  listDashboards, getDashboard, createDashboard, shareDashboard,
  saveDashboardLayout, deleteDashboard,
  datatableList, datatableGet, datatableQuota, datatableGetContent, datatableCreate,
  datatablePutContent, datatableUpdate, datatableDelete, datatableContent, parseCsv,
} from '../lib/sdl.js';
import { resolveInputPath, readNoFollow } from './dac.js';
import { resolveOutputPath, writeOutput } from '../lib/output.js';
import { hecIngest } from '../lib/hec.js';

const UDOID_NOTE =
  'Dashboards are addressed by udoId, everything else by path. The console shows a dashboard as ' +
  '"/dashboards/id/<udoId>/<name>" in its Configuration Files grid; that display string is NOT a path, ' +
  'the number in it is the udoId and the real path is "/dashboards/<name>". ' +
  'udoId assignment is by namespace: only /dashboards/ files have one, /lookups/, /datatables/, ' +
  '/logParsers/ and /automaticLookups are all name-addressed with udoId null.';

const SCOPE_NOTE =
  'SDL config objects are filed against the scope of the request and reads are FILTERED by it, so this ' +
  'argument changes which objects exist as far as the caller can tell. Verified live: the same listing ' +
  'returned 113 files at account scope and 4 at a site scope. Format "<accountId>" for account scope or ' +
  '"<accountId>:<siteId>" for site scope; ids come from GET /web/api/v2.1/accounts and /sites. Omit to ' +
  'use the configured S1_SCOPE (environment or keychain), or the token default when that is unset. If an object you expect ' +
  'is missing, re-check at the scope it was created in before concluding it is gone.';

/** Shared scope property for every tool schema. */
const scopeProp = {
  type: 'string',
  description: `Optional S1-Scope, e.g. "1234567890123456789:9876543210987654321". ${SCOPE_NOTE}`,
};

/** Datatable content from inline columnNames + rows, or a local .csv / .json file. */
function contentFrom({ columnNames, rows, inputFile }) {
  const inline = columnNames !== undefined || rows !== undefined;
  if (inline && inputFile) throw new Error('Pass columnNames + rows or inputFile, not both.');
  let doc;
  if (inputFile) {
    const real = resolveInputPath(inputFile, 'file', 'inputFile');
    const text = readNoFollow(real).toString('utf-8');
    if (/\.csv$/i.test(real)) doc = parseCsv(text);
    else if (/\.json$/i.test(real)) {
      try { doc = JSON.parse(text); } catch (e) { throw new Error(`inputFile is not valid JSON: ${e.message}`); }
    } else throw new Error('inputFile must end in .csv or .json');
  } else if (inline) {
    doc = { columnNames, rows };
  } else {
    throw new Error('Give the content: columnNames + rows, or inputFile.');
  }
  const bytes = datatableContent(doc?.columnNames, doc?.rows);
  return { bytes, columns: doc.columnNames.length, rowCount: doc.rows.length };
}

export const tools = [
  // ─── sdl_list_files ───────────────────────────────────────────────────────
  {
    name: 'sdl_list_files',
    description: `List every configuration file visible at the given scope via the GraphQL configFiles query: /logParsers/, /dashboards/, /alerts/, /lookups/, /datatables/, /automaticLookups. Returns {udoId, name, readOnly, version} per file. ${UDOID_NOTE} Use this to discover what is deployed, and to resolve a dashboard name to the udoId that sdl_get_file/sdl_put_file need. THIS LISTING IS SCOPE-FILTERED: ${SCOPE_NOTE} Never conclude a file is absent from a listing produced any other way; the legacy REST listing omits ~350 dashboards.`,
    inputSchema: {
      type: 'object',
      properties: {
        pathPrefix: {
          type: 'string',
          description: 'Optional filter, e.g. "/dashboards/" or "/logParsers/". Applied client-side to the full listing.',
        },
        scope: scopeProp,
        // See the note in sdl_list_dashboards: no `default:` keywords, because the host
        // currently rejects any omitted property that declares one.
        limit: {
          type: 'number',
          description: 'Maximum files to return. Defaults to 500, clamped to 5000. Narrow with pathPrefix first; paging a filtered list is cheaper than paging everything.',
        },
        offset: {
          type: 'number',
          description: 'Index to start from. Defaults to 0. Page with offset += limit while offset is less than totalCount.',
        },
      },
      required: [],
    },
    async handler({ pathPrefix, scope, limit = 500, offset = 0 } = {}) {
      let files = await configFiles({ scope });
      if (pathPrefix) files = files.filter(f => (f.name || '').startsWith(pathPrefix));
      const lim = Math.max(1, Math.min(Number(limit) || 500, 5000));
      const off = Math.max(0, Number(offset) || 0);
      const page = files.slice(off, off + lim);
      const returnedEnd = off + page.length;
      return JSON.stringify({
        // `count` kept as the full post-filter total so existing callers that read it
        // still get the number they expect; `returned` is the size of this page.
        count: files.length,
        returned: page.length,
        offset: off,
        limit: lim,
        hasMore: returnedEnd < files.length,
        nextOffset: returnedEnd < files.length ? returnedEnd : null,
        scope: scope ?? null,
        files: page,
      }, null, 2);
    },
  },

  // ─── sdl_get_file ─────────────────────────────────────────────────────────
  {
    name: 'sdl_get_file',
    description: `Get the content and current version of a SDL configuration file. Pass "path" for name-addressed files (parsers, lookups, datatables, alerts, /automaticLookups) or "udoId" for a dashboard. ${UDOID_NOTE} Read this before sdl_put_file and pass the returned version as expectedVersion so the write is optimistically locked. If a lookup by path returns nothing, the file is probably udoId-addressed: list it with sdl_list_files and retry with its udoId rather than reporting it as missing.`,
    inputSchema: {
      type: 'object',
      properties: {
        path: {
          type: 'string',
          description: 'Full SDL config path, e.g. "/logParsers/FortiGate" or "/lookups/assets.csv".',
        },
        udoId: {
          type: 'string',
          description: 'Dashboard udoId, e.g. "3559330396332032". Get it from sdl_list_files. Required for /dashboards/ files.',
        },
        scope: scopeProp,
      },
      required: [],
    },
    async handler({ path, udoId, scope }) {
      const result = await configFile({ name: path, udoId, scope });
      if (!result) {
        return JSON.stringify({
          status: 'notFound',
          scope: scope ?? null,
          hint: 'No file at that address AT THIS SCOPE. Two things to check: (1) if this is a dashboard it is udoId-addressed, run sdl_list_files with pathPrefix "/dashboards/" and retry with its udoId; (2) the file may exist at a different scope, a site-scoped dashboard is invisible from account scope, so retry with the scope it was created in.',
        }, null, 2);
      }
      return JSON.stringify(result, null, 2);
    },
  },

  // ─── sdl_put_file ─────────────────────────────────────────────────────────
  {
    name: 'sdl_put_file',
    description: `Create or update a SDL configuration file. To create, pass "path". To update, pass the file's current address plus expectedVersion from sdl_get_file. ${UDOID_NOTE} CRITICAL for dashboards: update by udoId, never by path. A path-addressed write to /dashboards/ does not update, it creates a duplicate file sharing the name; that is how one tenant accumulated 152 copies of "/dashboards/AI Usage". This tool refuses path-addressed writes to /dashboards/ on an existing file for that reason. Name-addressed writes to every other namespace update in place normally.`,
    inputSchema: {
      type: 'object',
      properties: {
        path: {
          type: 'string',
          description: 'Full SDL config path, e.g. "/logParsers/MyParser". Use for creates, and for updates to non-dashboard files.',
        },
        udoId: {
          type: 'string',
          description: 'Dashboard udoId. REQUIRED to update an existing dashboard; a path-addressed dashboard write duplicates instead of updating.',
        },
        content: {
          type: 'string',
          description: 'File content as a string. For dashboards: valid dashboard JSON. For parsers: augmented-JSON parser definition. For lookups: CSV or JSON.',
        },
        expectedVersion: {
          type: 'number',
          description: 'Current file version from sdl_get_file, for optimistic locking. Enforced on BOTH address forms, path and udoId: a stale value is rejected and nothing is written. Omit only when creating a new file.',
        },
        scope: scopeProp,
      },
      required: ['content'],
    },
    async handler({ path, udoId, content, expectedVersion, scope }) {
      const result = await putConfigFile({ name: path, udoId, content, expectedVersion, scope });
      return JSON.stringify(result, null, 2);
    },
  },

  // ─── sdl_delete_file ──────────────────────────────────────────────────────
  {
    name: 'sdl_delete_file',
    description: `Delete a SDL configuration file (parser, dashboard, alert, lookup, datatable). Deletion is permanent. Pass "udoId" for dashboards, "path" for everything else. ${UDOID_NOTE} Always read the file with sdl_get_file first to confirm the address and to get expectedVersion.`,
    inputSchema: {
      type: 'object',
      properties: {
        path: {
          type: 'string',
          description: 'Full SDL config path to delete (non-dashboard files).',
        },
        udoId: {
          type: 'string',
          description: 'Dashboard udoId to delete. Required for /dashboards/ files.',
        },
        expectedVersion: {
          type: 'number',
          description: 'Current file version for optimistic locking (from sdl_get_file). Strongly recommended.',
        },
        scope: scopeProp,
      },
      required: [],
    },
    async handler({ path, udoId, expectedVersion, scope }) {
      const result = await deleteConfigFile({ name: path, udoId, expectedVersion, scope });
      return JSON.stringify(result, null, 2);
    },
  },

  // ─── sdl_list_dashboards ──────────────────────────────────────────────────
  {
    name: 'sdl_list_dashboards',
    description: `List dashboards visible at the given scope via the GraphQL dashboardsV2 query, returning {id, name, description, configType, access:{public, users, owner}} each. Prefer this over sdl_list_files when you need the owner or the sharing state; use sdl_list_files when you need the config-file version for optimistic locking. The "id" here IS the "udoId" in sdl_list_files, they address the same object. PAGINATED: the full listing is unbounded and on a large tenant it is enormous (measured on an MSSP account: 442,581 characters, 17,111 lines, far past any usable context budget), so this returns at most "limit" dashboards starting at "offset", newest API order preserved. totalCount always reports the full number so you can tell when you are seeing a page. Use namesOnly to get just {id, name} when you are resolving a name to an id, which is the common case and roughly four times smaller. NOTE that "id" is null for dashboards created the old, name-addressed way, before udoIds existed; only dashboards created through the dashboardsV2 surface carry one. On an established account most predate it: measured 397 of 1,555 with an id, and sdl_list_files reports exactly the same 397, so a null is the object's age and not a gap in this tool. Address a legacy dashboard by its "/dashboards/<name>" path. Results come back ordered by name and that order is stable across calls, so offset paging is safe; page on "name", not on "id". ${SCOPE_NOTE}`,
    inputSchema: {
      type: 'object',
      properties: {
        scope: scopeProp,
        // No `default:` keywords here deliberately. The Claude Code host currently
        // converts a JSON-Schema `default` into a non-optional Zod field, so a property
        // carrying one is REJECTED when omitted ("expected nonoptional, received
        // undefined") before the call ever reaches this server. Declaring defaults here
        // would make sdl_list_dashboards unusable without passing every argument, which
        // is the bug this release documents. Defaults live in the handler signature and
        // are stated in these descriptions instead.
        limit: {
          type: 'number',
          description: 'Maximum dashboards to return. Defaults to 100, clamped to 1000. The full listing is unbounded; this cap is what stops a large tenant blowing the context budget.',
        },
        offset: {
          type: 'number',
          description: 'Index to start from. Defaults to 0. Page with offset += limit while offset is less than totalCount.',
        },
        namesOnly: {
          type: 'boolean',
          description: 'Return only {id, name} per dashboard. Defaults to false. Much smaller; use when resolving a name to an id.',
        },
      },
      required: [],
    },
    async handler({ scope, limit = 100, offset = 0, namesOnly = false } = {}) {
      const all = await listDashboards({ scope });
      // Clamp rather than reject: a caller asking for 100000 wants "all of them", and
      // failing the call teaches nothing. The cap is what protects the context budget.
      const lim = Math.max(1, Math.min(Number(limit) || 100, 1000));
      const off = Math.max(0, Number(offset) || 0);
      const page = all.slice(off, off + lim);
      const dashboards = namesOnly
        ? page.map(d => ({ id: d.id, name: d.name }))
        : page;
      const returnedEnd = off + dashboards.length;
      return JSON.stringify({
        totalCount: all.length,
        returned: dashboards.length,
        offset: off,
        limit: lim,
        hasMore: returnedEnd < all.length,
        nextOffset: returnedEnd < all.length ? returnedEnd : null,
        scope: scope ?? null,
        dashboards,
      }, null, 2);
    },
  },

  // ─── sdl_get_dashboard ────────────────────────────────────────────────────
  {
    name: 'sdl_get_dashboard',
    description: `Read one dashboard including its tabs, description, duration, sharing and authorship, via getDashboardV2. Address by id (preferred) or name. NOTE tabs[].graphs, .parameters, .filters and .options come back as JSON STRINGS, not objects; parse each one to inspect panels. The "version" field here is a display string and is usually empty; it is NOT the optimistic-locking token, use sdl_get_file for the numeric version. Returns status notFound when the dashboard does not exist at this scope. ${SCOPE_NOTE}`,
    inputSchema: {
      type: 'object',
      properties: {
        id: { type: 'string', description: 'Dashboard id, e.g. "6994516145065984". Same value as udoId in sdl_list_files.' },
        name: { type: 'string', description: 'Dashboard display name, e.g. "Example Site". Use when you do not have the id; ambiguous if duplicates exist.' },
        scope: scopeProp,
      },
      required: [],
    },
    async handler({ id, name, scope }) {
      const result = await getDashboard({ id, name, scope });
      if (!result) {
        return JSON.stringify({
          status: 'notFound',
          scope: scope ?? null,
          hint: 'No dashboard at that address AT THIS SCOPE. A site-scoped dashboard is invisible from account scope and vice versa; retry with the scope it was created in, or run sdl_list_dashboards at that scope to confirm.',
        }, null, 2);
      }
      return JSON.stringify(result, null, 2);
    },
  },

  // ─── sdl_create_dashboard ─────────────────────────────────────────────────
  {
    name: 'sdl_create_dashboard',
    description: `Create a dashboard from a complete dashboard-JSON document via createDashboardV2, filed at the given scope. THIS IS THE PREFERRED WAY TO DEPLOY A NEW DASHBOARD: it accepts the whole document (configType, duration, description, tabs[]) in one call, unlike sdl_put_file which writes the raw config file. It also avoids the console's stub-append trap, where creating an empty dashboard in the UI and pasting JSON after the existing "{graphs: []}" stub yields "Content is invalid json / Additional text after JSON object" and leaves an empty dashboard behind. To deploy to a SITE, pass scope as "<accountId>:<siteId>". Duplicate names ARE allowed (the console itself makes "<name> - Copy" siblings); set failIfNameExists to refuse instead. Names reject punctuation with only "Invalid name" as the error: accepted are letters, digits, space, hyphen, underscore, dot and slash; rejected are ( ) [ ] { } : , & ' % #. ${SCOPE_NOTE}`,
    inputSchema: {
      type: 'object',
      properties: {
        name: { type: 'string', description: 'Dashboard display name, e.g. "Example Site Replica".' },
        config: { type: ['string', 'object'], description: 'The full dashboard JSON document, as a JSON string or an object:{"configType":"TABBED","duration":"24h","description":"...","tabs":[{"tabName":"Overview","graphs":[{"title":"Events","graphStyle":"number","query":"...","layout":{"x":0,"y":0,"w":20,"h":10}}]}]}. Each tab label key is "tabName", NOT "name" (a tab with only "name" is refused as "one of the tabs in dashboard has a blank name"). Panel layout is a 60-column grid: w=60 is full width, w=30 half, w=20 a third. Validated as JSON, and every tab checked for a non-empty tabName, before the mutation is sent.' },
        isPublic: { type: 'boolean', default: true, description: 'Share with all users in scope (the console\'s "Public" badge). DEFAULTS TO TRUE, unlike the raw API. access.owner is the calling identity, so with a service-account token a private dashboard is readable via API but INVISIBLE in the console to the human operator at any scope, which looks exactly like a failed deploy. Set false only if the dashboard should stay private to the service account.' },
        failIfNameExists: { type: 'boolean', description: 'Refuse if a dashboard of this name already exists at this scope. Default false, which permits siblings. Costs one extra listing call.' },
        scope: scopeProp,
      },
      required: ['name', 'config'],
    },
    async handler({ name, config, isPublic, failIfNameExists, scope }) {
      const result = await createDashboard({ name, config, isPublic, failIfNameExists, scope });
      return JSON.stringify({ status: 'created', scope: scope ?? null, dashboard: result }, null, 2);
    },
  },

  // ─── sdl_share_dashboard ──────────────────────────────────────────────────
  {
    name: 'sdl_share_dashboard',
    description: 'Share (or unshare) a dashboard with the account or with users via the shareResource mutation. This is not a deployment route: to deploy a dashboard to a site, create it at the site with sdl_create_dashboard and scope "<accountId>:<siteId>". Note the two different scope arguments: the "scopes" array lists the share targets, while "scope" is the header for this call, i.e. where you are standing when you share.',
    inputSchema: {
      type: 'object',
      properties: {
        id: { type: 'string', description: 'Dashboard id from sdl_list_dashboards or sdl_create_dashboard.' },
        scopes: {
          type: 'array',
          description: 'Share targets. Each entry is {scopeType, scopeId, operation}: scopeType is "account"; scopeId is the numeric account id from GET /web/api/v2.1/accounts; operation is "ADD" or "REMOVE" (default ADD). Example: [{"scopeType":"account","scopeId":"1234567890123456789","operation":"ADD"}]. To put a dashboard at a site, create it there with sdl_create_dashboard.',
          items: {
            type: 'object',
            properties: {
              scopeType: { type: 'string', enum: ['account'] },
              scopeId: { type: 'string' },
              operation: { type: 'string', enum: ['ADD', 'REMOVE'] },
            },
            required: ['scopeType'],
          },
        },
        users: { type: 'array', description: 'Optional user share targets, same command shape as the console sends. Pass [] when sharing only to scopes.', items: { type: 'object' } },
        scope: scopeProp,
      },
      required: ['id'],
    },
    async handler({ id, scopes, users, scope }) {
      const result = await shareDashboard({ id, scopes, users, scope });
      return JSON.stringify(result, null, 2);
    },
  },

  // ─── sdl_save_dashboard_layout ────────────────────────────────────────────
  {
    name: 'sdl_save_dashboard_layout',
    description: 'Save panel POSITIONS (layout x/y/w/h) for ONE tab via saveDashboardLayout, the console\'s drag/resize save. LAYOUT ONLY, matched by array index: titles, markdown and queries in the payload are ignored, and the panel count must equal the tab\'s current count (the API silently ignores a shorter payload and refuses a longer one). The tool reads the tab first, refuses a count mismatch, and returns a warning naming any panel whose content changes were dropped. To edit panel content or add or remove panels, use sdl_put_file with expectedVersion; for a new dashboard use sdl_create_dashboard. The graphs argument is a JSON string shaped {"graphs":[...]} including the wrapper key, even though the response echoes a bare array.',
    inputSchema: {
      type: 'object',
      properties: {
        id: { type: 'string', description: 'Dashboard id.' },
        name: { type: 'string', description: 'Dashboard display name, as an alternative to id.' },
        tabName: { type: 'string', description: 'Exact tab name to replace, e.g. "2. Example operations". Must match an existing tab.' },
        graphs: { type: 'string', description: 'JSON string shaped {"graphs":[{panel},...]}. Validated before sending; the top-level "graphs" array is required.' },
        options: { type: 'string', description: 'Optional tab options as a JSON string, e.g. "{}".' },
        scope: scopeProp,
      },
      required: ['graphs', 'tabName'],
    },
    async handler({ id, name, tabName, graphs, options, scope }) {
      const result = await saveDashboardLayout({ id, name, tabName, graphs, options, scope });
      return JSON.stringify(result, null, 2);
    },
  },

  // ─── sdl_delete_dashboard ─────────────────────────────────────────────────
  {
    name: 'sdl_delete_dashboard',
    description: `Delete a dashboard by id or name via the deleteDashboard mutation. Deletion is permanent. The mutation returns a bare boolean, so this tool re-reads the dashboard afterwards and only reports success once it is confirmed gone. Equivalent to sdl_delete_file by udoId; prefer this one when you are working through the dashboard surface. ${SCOPE_NOTE}`,
    inputSchema: {
      type: 'object',
      properties: {
        id: { type: 'string', description: 'Dashboard id to delete.' },
        name: { type: 'string', description: 'Dashboard name to delete, as an alternative to id. Ambiguous if duplicates exist; prefer id.' },
        scope: scopeProp,
      },
      required: [],
    },
    async handler({ id, name, scope }) {
      const result = await deleteDashboard({ id, name, scope });
      return JSON.stringify(result, null, 2);
    },
  },

  // ─── sdl_datatable_* ────────────────────────────────────────────────────────
  {
    name: 'sdl_datatable_list',
    description: `List the datatables (lookup tables) visible at a scope through the SDL REST API (GET /sdl/v2/api/datatables). Returns {count, datatables: [{id, description, sizeBytes, createdAt, updatedAt}]}. A PowerQuery reads one with | dataset 'config://datatables/<id>' (the id exactly as listed, leading pipe required). THIS LISTING IS SCOPE-FILTERED: ${SCOPE_NOTE}`,
    inputSchema: {
      type: 'object',
      properties: {
        prefix: { type: 'string', description: 'Optional id prefix, applied client-side.' },
        scope: scopeProp,
      },
      required: [],
    },
    async handler({ prefix, scope } = {}) {
      const all = await datatableList({ scope });
      const list = Array.isArray(all) ? all : [];
      const rows = prefix ? list.filter(d => String(d?.id || '').startsWith(prefix)) : list;
      return JSON.stringify({ count: rows.length, total: list.length, datatables: rows }, null, 2);
    },
  },
  {
    name: 'sdl_datatable_get',
    description: 'Metadata of one datatable: {id, description, sizeBytes, createdAt, updatedAt} (GET /sdl/v2/api/datatables/{id}). A missing id is an error with HTTP 404. Use sdl_datatable_get_content for the rows.',
    inputSchema: {
      type: 'object',
      properties: { id: { type: 'string', description: 'Datatable id, as sdl_datatable_list returns it.' }, scope: scopeProp },
      required: ['id'],
    },
    async handler({ id, scope }) {
      return JSON.stringify(await datatableGet({ id, scope }), null, 2);
    },
  },
  {
    name: 'sdl_datatable_quota',
    description: 'Datatable limits for the account (GET /sdl/v2/api/datatables:account-quota): {datatables: {currentCount, maxCount, currentStorageBytes, maxStorageBytes}, fileUpload: {maxSizeBytes}}. Check it before a large create or content replace. Needs the Datatables manage permission.',
    inputSchema: { type: 'object', properties: { scope: scopeProp }, required: [] },
    async handler({ scope } = {}) {
      return JSON.stringify(await datatableQuota({ scope }), null, 2);
    },
  },
  {
    name: 'sdl_datatable_get_content',
    description: 'Read a datatable\'s content (GET /sdl/v2/api/datatables/{id}/content). A table created from rows is stored as JSON and a CSV config file (an id ending in .csv) as CSV text; both are returned as {id, format, columnNames, rowCount, rows} with up to maxRows rows (default 100). With outputFile the full table is written to the local machine, as CSV when the name ends in .csv and as the JSON document otherwise, and only a summary is returned. Read-only.',
    inputSchema: {
      type: 'object',
      properties: {
        id: { type: 'string', description: 'Datatable id.' },
        maxRows: { type: 'number', description: 'Rows to return inline (default 100, max 1000). Ignored with outputFile.' },
        outputFile: { type: 'string', description: 'Optional absolute path for the full table (.csv for CSV, anything else for JSON). Inside S1_OUTPUT_DIRS (default home and temp; under the Docker launcher only the install --output-dir folder).' },
        overwrite: { type: 'boolean', description: 'Allow outputFile to replace an existing file.' },
        scope: scopeProp,
      },
      required: ['id'],
    },
    async handler({ id, maxRows, outputFile, overwrite, scope }) {
      if (outputFile) resolveOutputPath(outputFile, { overwrite: overwrite === true });
      const raw = await datatableGetContent({ id, scope });
      // A table created from rows returns the JSON document; a CSV config file (an id ending in
      // .csv) returns CSV text, header row first. Both come back as {columnNames, rows}. Text is
      // read as CSV only for a .csv id, and text that looks like JSON or HTML is refused, so an
      // error page or a malformed document never comes back as a table.
      const isCsvId = /\.csv$/i.test(String(id));
      let doc = raw, format = 'json';
      if (isCsvId && raw !== null && typeof raw !== 'object') {
        const text = String(raw);
        const head = text.replace(/^\uFEFF/, '').trimStart();
        if (/^[{[<]/.test(head)) {
          throw new Error(`Datatable ${id}: expected CSV text but the content looks like ${head[0] === '<' ? 'HTML' : 'JSON'} that could not be read`);
        }
        format = 'csv';
        try { doc = parseCsv(text, { allowEmpty: true }); } catch (e) {
          throw new Error(`Datatable ${id}: content is not readable CSV (${e.message})`);
        }
      } else if (typeof raw === 'string') {
        throw new Error(`Datatable ${id}: content is text, not the {columnNames, rows} document (only a .csv table returns CSV)`);
      }
      if (!doc || typeof doc !== 'object' || !Array.isArray(doc.columnNames)) {
        throw new Error(`Datatable ${id}: content is not the expected {columnNames, rows} document`);
      }
      if (doc.rows !== undefined && !Array.isArray(doc.rows)) {
        throw new Error(`Datatable ${id}: content has rows that are not a list`);
      }
      const rows = doc.rows || [];
      if (outputFile) {
        const csv = /\.csv$/i.test(outputFile);
        // A one-column row with an empty value is written as "" so it is not read as a blank line.
        const cell = v => { const t = String(v ?? ''); return /[",\r\n]/.test(t) ? `"${t.replace(/"/g, '""')}"` : t; };
        const line = r => (r.length === 1 && String(r[0] ?? '') === '' ? '""' : r.map(cell).join(','));
        const data = csv
          ? (doc.columnNames.length ? [doc.columnNames, ...rows].map(line).join('\n') + '\n' : '')
          : JSON.stringify(doc);
        const out = writeOutput(outputFile, data, { overwrite: overwrite === true });
        return JSON.stringify({ id, format, outputFile: out.path, bytesWritten: out.bytes, sha256: out.sha256, columnNames: doc.columnNames, rowCount: rows.length }, null, 2);
      }
      const cap = Math.max(1, Math.min(1000, Math.floor(Number(maxRows) || 100)));
      return JSON.stringify({ id, format, columnNames: doc.columnNames, rowCount: rows.length, truncated: rows.length > cap, rows: rows.slice(0, cap) }, null, 2);
    },
  },
  {
    name: 'sdl_datatable_create',
    description: 'Create a datatable (POST /sdl/v2/api/datatables). Give the content inline as columnNames + rows, or as inputFile: a .csv file (first line is the header) or a .json file holding {"columnNames": [...], "rows": [[...]]}. An existing id is refused with HTTP 409; replace content with sdl_datatable_put_content instead. Use lowercase snake_case ids. Datatables are account-level objects: create them at account scope when a detection rule reads them. Returns the new metadata.',
    inputSchema: {
      type: 'object',
      properties: {
        id: { type: 'string', description: 'New datatable id, e.g. "known_admin_hosts".' },
        description: { type: 'string', description: 'Optional description.' },
        columnNames: { type: 'array', items: { type: 'string' }, description: 'Column names, unique. With rows.' },
        rows: { type: 'array', items: { type: 'array' }, description: 'Rows, one value per column (string, number or boolean). With columnNames.' },
        inputFile: { type: 'string', description: 'Absolute path to a .csv or .json file on the machine running this server, instead of columnNames + rows. Same folder rules as outputFile.' },
        scope: scopeProp,
      },
      required: ['id'],
    },
    async handler({ id, description, columnNames, rows, inputFile, scope }) {
      const content = contentFrom({ columnNames, rows, inputFile });
      const meta = await datatableCreate({ id, description, content: content.bytes, scope });
      return JSON.stringify({ created: meta, columns: content.columns, rowCount: content.rowCount }, null, 2);
    },
  },
  {
    name: 'sdl_datatable_put_content',
    description: 'Replace the whole content of an existing datatable (PUT /sdl/v2/api/datatables/{id}/content). Same input forms as sdl_datatable_create. Every row not in the new content is gone, so read the current rows first when you mean to add to them. The description is kept. Returns the updated metadata.',
    inputSchema: {
      type: 'object',
      properties: {
        id: { type: 'string', description: 'Datatable id.' },
        columnNames: { type: 'array', items: { type: 'string' }, description: 'Column names. With rows.' },
        rows: { type: 'array', items: { type: 'array' }, description: 'Rows, one value per column. With columnNames.' },
        inputFile: { type: 'string', description: 'Absolute path to a .csv or .json file, instead of columnNames + rows.' },
        scope: scopeProp,
      },
      required: ['id'],
    },
    async handler({ id, columnNames, rows, inputFile, scope }) {
      const content = contentFrom({ columnNames, rows, inputFile });
      const meta = await datatablePutContent({ id, content: content.bytes, scope });
      return JSON.stringify({ updated: meta, columns: content.columns, rowCount: content.rowCount }, null, 2);
    },
  },
  {
    name: 'sdl_datatable_update',
    description: 'Change a datatable\'s description (PATCH /sdl/v2/api/datatables/{id}). Content is not touched. Returns the updated metadata.',
    inputSchema: {
      type: 'object',
      properties: {
        id: { type: 'string', description: 'Datatable id.' },
        description: { type: 'string', description: 'New description.' },
        scope: scopeProp,
      },
      required: ['id', 'description'],
    },
    async handler({ id, description, scope }) {
      return JSON.stringify(await datatableUpdate({ id, description, scope }), null, 2);
    },
  },
  {
    name: 'sdl_datatable_delete',
    description: 'Delete a datatable and its content (DELETE /sdl/v2/api/datatables/{id}). Permanent. A detection rule or query that reads the table stops matching, so check for readers first. Confirms by reading the table back and failing unless it is gone.',
    inputSchema: {
      type: 'object',
      properties: { id: { type: 'string', description: 'Datatable id.' }, scope: scopeProp },
      required: ['id'],
    },
    async handler({ id, scope }) {
      await datatableDelete({ id, scope });
      try {
        await datatableGet({ id, scope });
      } catch (e) {
        if (/→ 404/.test(String(e?.message))) return JSON.stringify({ deleted: id, verified: true }, null, 2);
        throw e;
      }
      throw new Error(`Datatable ${id} still exists after the delete.`);
    },
  },

  // ─── hec_ingest ─────────────────────────────────────────────────────────────
  {
    name: 'hec_ingest',
    description: `Ingest raw logs/events into the SentinelOne AI SIEM Singularity Data Lake via the HEC (HTTP Event Collector) endpoint. Applies a named parser via ?sourcetype and lands the data in the Data Lake for Event Search, PowerQuery, and detection rules. Replaces the removed sdl_upload_logs. NOT UAM ingest (the uam_* tools post OCSF indicators/alerts to /v1/* on the same host but a separate API). POST {S1_HEC_INGEST_URL}/services/collector/raw with Authorization: Bearer <S1_HEC_TOKEN>, an SDL Log Write Key. NOT the Management Console API token: the collector refuses it. Measured on a live tenant, identical request: write key returns 200 {"text":"Success","code":0}, console token returns 400 {"text":"Missing S1-Scope header","code":5}. Mint the key at Console > Singularity Data Lake > API Keys > Log Write Key; no API creates one. The key is issued for one account or site and writes only there, so it fixes the destination and NO S1-Scope header is sent. Query params become fields, gzip recommended, 10 MB uncompressed per request.`,
    inputSchema: {
      type: 'object',
      properties: {
        logContent: { type: 'string', description: 'Raw log text. For the /raw endpoint, newline-separated lines become separate events.' },
        parser: { type: 'string', description: 'Parser name, sent as the ?sourcetype= query param. Omit to skip parsing (structured JSON on /event auto-parses).' },
        fields: { type: 'object', description: 'Extra key-value pairs sent as query params; each key becomes a field in the UI, e.g. {"server":"dev","region":"ap1"}. Avoid HEC-reserved names (event, time, host, source, sourcetype, index, fields) as keys; use the parser arg to set sourcetype.' },
        scope: { type: 'string', description: 'IGNORED, accepted only so older callers do not break. The Log Write Key already fixes the destination and no S1-Scope header is sent, so passing this has no effect. To write to a different account or site, use a key minted for that scope.' },
        endpoint: { type: 'string', enum: ['raw','event'], description: "HEC endpoint: 'raw' (default, raw text) or 'event' (structured JSON)." },
        compress: { type: 'boolean', description: 'gzip the body (Content-Encoding: gzip). Default true.' },
        isParsed: { type: 'boolean', description: 'For /event with structured JSON: set ?isParsed=true so SDL indexes the JSON fields directly, with no SDL parser. Confirmed working.' },
      },
      // `scope` is NOT required any more. Leaving it in `required` made the schema
      // demand an argument the implementation discards, so a correct call looked
      // invalid and an invalid one looked correct.
      required: ['logContent'],
    },
    async handler({ logContent, parser, fields, scope, endpoint, compress, isParsed }) {
      const result = await hecIngest(logContent, { parser, fields, scope, endpoint, compress, isParsed });
      return JSON.stringify(result, null, 2);
    },
  },
];
