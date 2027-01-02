/**
 * s1-secops-mcp release version: the MCP serverInfo version and the version in
 * the User-Agent of every outbound request (lib/http.js). A leaf module with no
 * imports, so any module can read it without an import cycle. The smoke and
 * stdio tests check it against package.json.
 */
export const VERSION = '1.7.11';
