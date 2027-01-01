-- Zeek http.log (JSON) to OCSF HTTP Activity
-- OCSF 1.3.0 | Class: HTTP Activity (4002) | Category: Network Activity (4)
--
-- Input: one Zeek http.log record as written by Zeek's JSON log writer
-- (LogAscii::use_json=T) or by Corelight sensors. Field names follow
-- HTTP::Info:
--   https://docs.zeek.org/en/master/scripts/base/protocols/http/main.zeek.html
--
-- Handles both shapes a pipeline may hand over:
--   * flat dotted keys, as Zeek writes them:  event["id.orig_h"]
--   * nested tables, after a dotted-key expansion: event.id.orig_h
-- Handles both timestamp styles: epoch seconds (Zeek default, JSON::TS_EPOCH)
-- and ISO 8601 (JSON::TS_ISO8601, Corelight default). All times are emitted as
-- epoch milliseconds in UTC; no local-time conversion is used.
--
-- Multi-file arrays (orig_fuids, resp_fuids, orig_filenames, resp_filenames,
-- orig_mime_types, resp_mime_types) are preserved honestly as arrays under
-- unmapped and are not position-zipped. Zeek's `proxied` field lists header
-- names (not IP addresses), so it stays in unmapped rather than going into
-- http_request.x_forwarded_for.
--
-- Records that carry a non-http `_path` or do not look like http.log (none
-- of method, uri, status_code, host, user_agent, trans_depth) are returned
-- unchanged. Clear-text Basic-Auth `password` is masked as "[REDACTED]" in
-- unmapped rather than copied verbatim.

local CLASS_UID = 4002
local CATEGORY_UID = 4
local CLASS_NAME = "HTTP Activity"
local CATEGORY_NAME = "Network Activity"
local OCSF_VERSION = "1.3.0"

local METHOD_ACTIVITY_MAP = {
    CONNECT = {1, "Connect"},
    DELETE  = {2, "Delete"},
    GET     = {3, "Get"},
    HEAD    = {4, "Head"},
    OPTIONS = {5, "Options"},
    POST    = {6, "Post"},
    PUT     = {7, "Put"},
    TRACE   = {8, "Trace"},
}

function getField(event, path)
    if type(event) ~= "table" or path == nil then return nil end
    local v = event[path]
    if v ~= nil then return v end
    local current = event
    for key in string.gmatch(path, "[^.]+") do
        if type(current) ~= "table" then return nil end
        current = current[key]
        if current == nil then return nil end
    end
    return current
end

function setNestedField(obj, path, value)
    if value == nil or value == "" or path == nil or path == "" then return end
    local keys = {}
    for key in string.gmatch(path, "[^.]+") do table.insert(keys, key) end
    if #keys == 0 then return end
    local current = obj
    for i = 1, #keys - 1 do
        if type(current[keys[i]]) ~= "table" then current[keys[i]] = {} end
        current = current[keys[i]]
    end
    current[keys[#keys]] = value
end

function toStringVal(v)
    if v == nil or v == "" or v == "-" then return nil end
    return tostring(v)
end

function toNumber(v)
    if type(v) == "number" then return v end
    if type(v) == "string" and v ~= "" and v ~= "-" then return tonumber(v) end
    return nil
end

-- Days since 1970-01-01 for a proleptic Gregorian date (no os.time, no TZ).
function daysFromCivil(y, m, d)
    if m <= 2 then y = y - 1 end
    local era = math.floor(y / 400)
    local yoe = y - era * 400
    local mp = (m + 9) % 12
    local doy = math.floor((153 * mp + 2) / 5) + d - 1
    local doe = yoe * 365 + math.floor(yoe / 4) - math.floor(yoe / 100) + doy
    return era * 146097 + doe - 719468
end

-- Seconds (float, microsecond precision) -> whole milliseconds, truncated.
function secondsToMs(sec)
    local us = math.floor(sec * 1000000 + 0.5)
    return math.floor(us / 1000)
end

-- Epoch seconds (number/numeric string) or ISO 8601 -> epoch ms (UTC).
function toEpochMs(v)
    local n = toNumber(v)
    if n then
        if n > 100000000000 then return math.floor(n) end
        return secondsToMs(n)
    end
    if type(v) ~= "string" then return nil end
    local y, mo, d, h, mi, s, rest =
        v:match("^(%d%d%d%d)-(%d%d)-(%d%d)[T ](%d%d):(%d%d):(%d%d)(.*)$")
    if not y then return nil end
    local fracStr = rest:match("^%.(%d+)")
    local frac = fracStr and tonumber("0." .. fracStr) or 0
    local zone = fracStr and rest:sub(#fracStr + 2) or rest
    local sign, oh, om = zone:match("^([%+%-])(%d%d):?(%d%d)$")
    local offset = sign and (tonumber(oh) * 3600 + tonumber(om) * 60)
        * ((sign == "-") and -1 or 1) or 0
    local secs = daysFromCivil(tonumber(y), tonumber(mo), tonumber(d)) * 86400
        + tonumber(h) * 3600 + tonumber(mi) * 60 + tonumber(s) - offset
    return secondsToMs(secs + frac)
end

local MAPPED_KEYS = {
    ts = true, uid = true, ["id.orig_h"] = true, ["id.orig_p"] = true,
    ["id.resp_h"] = true, ["id.resp_p"] = true, method = true, host = true,
    dest_host = true, uri = true, referrer = true, version = true,
    user_agent = true, request_body_len = true, response_body_len = true,
    status_code = true, status_msg = true, origin = true, accept = true,
    accept_language = true, accept_encoding = true, tags = true,
    username = true, password = true, _path = true, _write_ts = true,
    _system_name = true,
}

function copyUnmappedFields(event, result)
    for k, v in pairs(event) do
        if k == "id" and type(v) == "table" then
            for ik, iv in pairs(v) do
                if not MAPPED_KEYS["id." .. ik] and iv ~= nil and iv ~= "" then
                    setNestedField(result, "unmapped.id_" .. ik, iv)
                end
            end
        elseif not MAPPED_KEYS[k] and k ~= "_ob" and v ~= nil and v ~= "" then
            result.unmapped = result.unmapped or {}
            result.unmapped[(string.gsub(k, "%.", "_"))] = v
        end
    end
end

function addObservable(list, name, typeId, typeName, value)
    local s = toStringVal(value)
    if s then
        table.insert(list, {
            name = name, type_id = typeId, type = typeName, value = s,
        })
    end
end

function addHeader(list, name, value)
    local s = toStringVal(value)
    if s then
        table.insert(list, {name = name, value = s})
    end
end

-- Parse authority ("host", "host:port", "[ipv6]", "[ipv6]:port") into host, port.
function parseHostPort(authority)
    if not authority or authority == "" then return nil, nil end
    local v6host, v6port = authority:match("^%[([^%]]+)%]:(%d+)$")
    if v6host then return v6host, tonumber(v6port) end
    local v6only = authority:match("^%[([^%]]+)%]$")
    if v6only then return v6only, nil end
    local host, port = authority:match("^([^:%s]+):(%d+)$")
    if host then return host, tonumber(port) end
    if authority:find(":", 1, true) then return authority, nil end
    return authority, nil
end

-- Split Zeek uri into URL scheme, authority host, authority port, path and query_string.
function parseUri(uri, methodUpper)
    if methodUpper == "CONNECT" then
        local host, port = parseHostPort(uri)
        return nil, host, port, nil, nil
    end
    local scheme, rest = uri:match("^(https?)://(.+)$")
    local uriHost, uriPort = nil, nil
    local pathAndQuery = uri
    if scheme then
        local slash = rest:find("/", 1, true)
        local q = rest:find("?", 1, true)
        local authEnd = #rest
        if slash and (not q or slash < q) then
            authEnd = slash - 1
            pathAndQuery = rest:sub(slash)
        elseif q then
            authEnd = q - 1
            pathAndQuery = rest:sub(q)
        else
            pathAndQuery = "/"
        end
        local authority = rest:sub(1, authEnd)
        uriHost, uriPort = parseHostPort(authority)
        if not uriPort then
            uriPort = (scheme == "https") and 443 or 80
        end
    end
    local qpos = pathAndQuery:find("?", 1, true)
    if qpos then
        local pathPart = pathAndQuery:sub(1, qpos - 1)
        local queryPart = pathAndQuery:sub(qpos + 1)
        return scheme, uriHost, uriPort, (pathPart ~= "" and pathPart or "/"),
            (queryPart ~= "" and queryPart or nil)
    end
    return scheme, uriHost, uriPort, pathAndQuery, nil
end

function processEvent(event)
    if type(event) ~= "table" then return event end
    local pathTag = toStringVal(getField(event, "_path"))
    if pathTag and string.lower(pathTag) ~= "http" then
        return event
    end
    local methodRaw = toStringVal(getField(event, "method"))
    local uriRaw = toStringVal(getField(event, "uri"))
    local statusCode = toNumber(getField(event, "status_code"))
    local hostRaw = toStringVal(getField(event, "host"))
        or toStringVal(getField(event, "dest_host"))
    local uaRaw = toStringVal(getField(event, "user_agent"))
    local transDepth = toNumber(getField(event, "trans_depth"))
    if methodRaw == nil and uriRaw == nil and statusCode == nil
        and hostRaw == nil and uaRaw == nil and transDepth == nil then
        return event
    end

    local result = {}
    local methodUpper = methodRaw and string.upper(methodRaw) or nil
    local info = methodUpper and METHOD_ACTIVITY_MAP[methodUpper] or nil
    local activityId = info and info[1] or (methodUpper and 99 or 0)
    local activityName = info and info[2] or (methodUpper and "Other" or "Unknown")

    result.class_uid = CLASS_UID
    result.class_name = CLASS_NAME
    result.category_uid = CATEGORY_UID
    result.category_name = CATEGORY_NAME
    result.activity_id = activityId
    result.activity_name = activityName
    result.type_uid = CLASS_UID * 100 + activityId
    result.type_name = CLASS_NAME .. ": " .. activityName
    result.severity_id = 1
    result.severity = "Informational"

    -- Times (UTC epoch milliseconds)
    local startMs = toEpochMs(getField(event, "ts"))
    result.time = startMs or (os.time() * 1000)
    result.start_time = startMs

    -- Metadata
    setNestedField(result, "metadata.version", OCSF_VERSION)
    setNestedField(result, "metadata.product.name", "Zeek")
    setNestedField(result, "metadata.product.vendor_name", "Zeek")
    setNestedField(result, "metadata.log_name", getField(event, "_path") or "http")
    setNestedField(result, "metadata.uid", toStringVal(getField(event, "uid")))
    setNestedField(result, "metadata.logged_time",
        toEpochMs(getField(event, "_write_ts")))
    local systemName = toStringVal(getField(event, "_system_name"))
    if systemName then
        setNestedField(result, "metadata.loggers", {{name = systemName}})
    end

    -- Endpoints and connection_info
    local origH = toStringVal(getField(event, "id.orig_h"))
    local respH = toStringVal(getField(event, "id.resp_h"))
    local respP = toNumber(getField(event, "id.resp_p"))
    setNestedField(result, "src_endpoint.ip", origH)
    setNestedField(result, "src_endpoint.port", toNumber(getField(event, "id.orig_p")))
    result.dst_endpoint = {}
    setNestedField(result, "dst_endpoint.ip", respH)
    setNestedField(result, "dst_endpoint.port", respP)

    local ipVer = origH and (string.find(origH, ":", 1, true) and 6 or 4) or nil
    if ipVer then
        setNestedField(result, "connection_info.protocol_ver_id", ipVer)
        setNestedField(result, "connection_info.protocol_ver",
            ipVer == 6 and "Internet Protocol version 6 (IPv6)"
                or "Internet Protocol version 4 (IPv4)")
    end
    setNestedField(result, "connection_info.direction_id", 0)
    setNestedField(result, "connection_info.direction", "Unknown")

    -- HTTP request (required object in OCSF 1.3.0 HTTP Activity)
    result.http_request = {}
    setNestedField(result, "http_request.http_method", methodUpper)
    setNestedField(result, "http_request.version",
        toStringVal(getField(event, "version")))
    setNestedField(result, "http_request.user_agent", uaRaw)
    setNestedField(result, "http_request.referrer",
        toStringVal(getField(event, "referrer")))
    setNestedField(result, "http_request.length",
        toNumber(getField(event, "request_body_len")))

    local urlHost = hostRaw
    if hostRaw or uriRaw then
        local scheme, uriHost, uriPort, pathPart, queryPart = nil, nil, nil, nil, nil
        if uriRaw then
            scheme, uriHost, uriPort, pathPart, queryPart = parseUri(uriRaw, methodUpper)
        end
        local hostName, hostPort = parseHostPort(hostRaw)
        urlHost = uriHost or hostName or hostRaw
        local urlPort = uriPort or hostPort or respP
        setNestedField(result, "http_request.url.hostname", urlHost)
        setNestedField(result, "http_request.url.port", urlPort)
        setNestedField(result, "http_request.url.scheme", scheme)
        setNestedField(result, "http_request.url.path", pathPart)
        setNestedField(result, "http_request.url.query_string", queryPart)
    end

    local reqHeaders = {}
    addHeader(reqHeaders, "Origin", getField(event, "origin"))
    addHeader(reqHeaders, "Accept", getField(event, "accept"))
    addHeader(reqHeaders, "Accept-Language", getField(event, "accept_language"))
    addHeader(reqHeaders, "Accept-Encoding", getField(event, "accept_encoding"))
    if #reqHeaders > 0 then
        result.http_request.http_headers = reqHeaders
    end

    -- HTTP response (required object in OCSF 1.3.0 HTTP Activity)
    result.http_response = {}
    local statusMsg = toStringVal(getField(event, "status_msg"))
    if statusCode then
        local codeInt = math.floor(statusCode)
        result.http_response.code = codeInt
        result.http_status = codeInt
        result.status_code = tostring(codeInt)
        if codeInt >= 200 and codeInt < 400 then
            result.status_id = 1
            result.status = "Success"
        elseif codeInt >= 400 and codeInt < 600 then
            result.status_id = 2
            result.status = "Failure"
        else
            result.status_id = 99
            result.status = "Other"
        end
    end
    setNestedField(result, "http_response.message", statusMsg)
    setNestedField(result, "http_response.status", statusMsg)
    setNestedField(result, "http_response.length",
        toNumber(getField(event, "response_body_len")))
    if statusMsg then result.status_detail = statusMsg end

    -- Tags (keep raw array in unmapped; join into message when present)
    local tags = getField(event, "tags")
    if type(tags) == "table" and #tags > 0 then
        result.message = table.concat(tags, ", ")
        setNestedField(result, "unmapped.tags", tags)
    elseif type(tags) == "string" and tags ~= "" and tags ~= "-" then
        result.message = tags
        setNestedField(result, "unmapped.tags", tags)
    end

    -- Preserve basic-auth username as observable and unmapped; redact password
    local username = toStringVal(getField(event, "username"))
    if username then setNestedField(result, "unmapped.username", username) end
    local password = toStringVal(getField(event, "password"))
    if password then setNestedField(result, "unmapped.password", "[REDACTED]") end

    -- Observables
    local observables = {}
    addObservable(observables, "src_endpoint.ip", 2, "IP Address", origH)
    addObservable(observables, "dst_endpoint.ip", 2, "IP Address", respH)
    addObservable(observables, "http_request.url.hostname", 1, "Hostname", urlHost)
    addObservable(observables, "http_request.user_agent", 16,
        "HTTP User-Agent", uaRaw)
    addObservable(observables, "unmapped.username", 4, "User Name", username)
    if #observables > 0 then result.observables = observables end

    copyUnmappedFields(event, result)
    return result
end
