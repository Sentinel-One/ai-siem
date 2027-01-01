-- Zeek ssh.log (JSON) to OCSF SSH Activity
-- OCSF 1.3.0 | Class: SSH Activity (4007) | Category: Network Activity (4)
--
-- Input: one Zeek ssh.log record as written by Zeek's JSON log writer
-- (LogAscii::use_json=T) or by Corelight sensors. Field names follow
-- SSH::Info:
--   https://docs.zeek.org/en/master/scripts/base/protocols/ssh/main.zeek.html
--
-- Handles flat dotted keys (event["id.orig_h"]) and nested tables
-- (event.id.orig_h), plus epoch-seconds and ISO 8601 timestamps emitted as
-- UTC epoch milliseconds without os.time() table conversion.
--
-- Uses standard OCSF 1.3.0 ssh_activity activity_id values:
--   * auth_success == true  -> 1 (Open), status_id 1 (Success)
--   * auth_success == false -> 4 (Fail), status_id 2 (Failure)
--   * auth_success unset    -> 6 (Traffic)
-- Negotiated algorithms, host key fields and auth_attempts remain under
-- unmapped (OCSF count tracks event occurrences, not auth attempts).
-- remote_location follows Zeek geo-data.zeek: dst_endpoint.location when
-- direction is OUTBOUND, src_endpoint.location otherwise.
--
-- Records that do not look like ssh.log (none of version, auth_success,
-- auth_attempts, client, server, hassh, hasshServer, cipher_alg, kex_alg,
-- host_key) are returned unchanged.

local CLASS_UID = 4007
local CATEGORY_UID = 4
local CLASS_NAME = "SSH Activity"
local CATEGORY_NAME = "Network Activity"
local OCSF_VERSION = "1.3.0"

local ACTIVITY_NAMES = {
    [1] = "Open",
    [4] = "Fail",
    [6] = "Traffic",
}

local DIRECTION_MAP = {
    INBOUND  = {1, "Inbound"},
    OUTBOUND = {2, "Outbound"},
    LATERAL  = {3, "Lateral"},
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

function toBool(v)
    if v == true or v == "T" or v == "true" or v == 1 then return true end
    if v == false or v == "F" or v == "false" or v == 0 then return false end
    return nil
end

function daysFromCivil(y, m, d)
    if m <= 2 then y = y - 1 end
    local era = math.floor(y / 400)
    local yoe = y - era * 400
    local mp = (m + 9) % 12
    local doy = math.floor((153 * mp + 2) / 5) + d - 1
    local doe = yoe * 365 + math.floor(yoe / 4) - math.floor(yoe / 100) + doy
    return era * 146097 + doe - 719468
end

function secondsToMs(sec)
    local us = math.floor(sec * 1000000 + 0.5)
    return math.floor(us / 1000)
end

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
    ["id.resp_h"] = true, ["id.resp_p"] = true, version = true,
    auth_success = true, auth_attempts = true, direction = true,
    client = true, server = true, hassh = true, hasshServer = true,
    ["remote_location.city"] = true, ["remote_location.country_code"] = true,
    ["remote_location.region"] = true, ["remote_location.latitude"] = true,
    ["remote_location.longitude"] = true,
    _path = true, _write_ts = true, _system_name = true,
}

local NESTED_PARENTS = {
    id = true, remote_location = true,
}

function copyUnmappedFields(event, result)
    for k, v in pairs(event) do
        if NESTED_PARENTS[k] and type(v) == "table" then
            for ik, iv in pairs(v) do
                local dotted = k .. "." .. ik
                if not MAPPED_KEYS[dotted] and iv ~= nil and iv ~= "" then
                    setNestedField(result, "unmapped." .. k .. "_" .. ik, iv)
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

function processEvent(event)
    if type(event) ~= "table" then return event end
    local version = toStringVal(getField(event, "version"))
    local authSuccess = toBool(getField(event, "auth_success"))
    local authAttempts = toNumber(getField(event, "auth_attempts"))
    local client = toStringVal(getField(event, "client"))
    local server = toStringVal(getField(event, "server"))
    local hassh = toStringVal(getField(event, "hassh"))
    local hasshServer = toStringVal(getField(event, "hasshServer"))
    local cipherAlg = toStringVal(getField(event, "cipher_alg"))
    local kexAlg = toStringVal(getField(event, "kex_alg"))
    local hostKey = toStringVal(getField(event, "host_key"))
    if version == nil and authSuccess == nil and authAttempts == nil
        and client == nil and server == nil and hassh == nil
        and hasshServer == nil and cipherAlg == nil and kexAlg == nil
        and hostKey == nil then
        return event
    end

    local result = {}
    local activityId = (authSuccess == true) and 1
        or ((authSuccess == false) and 4 or 6)
    if authSuccess == true then
        result.status_id = 1
        result.status = "Success"
    elseif authSuccess == false then
        result.status_id = 2
        result.status = "Failure"
    end
    local activityName = ACTIVITY_NAMES[activityId]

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
    setNestedField(result, "metadata.log_name", getField(event, "_path") or "ssh")
    setNestedField(result, "metadata.uid", toStringVal(getField(event, "uid")))
    setNestedField(result, "metadata.logged_time",
        toEpochMs(getField(event, "_write_ts")))
    local systemName = toStringVal(getField(event, "_system_name"))
    if systemName then
        setNestedField(result, "metadata.loggers", {{name = systemName}})
    end

    -- Direction (needed for remote_location attribution per Zeek geo-data.zeek)
    local dirRaw = toStringVal(getField(event, "direction"))
    local dirInfo = dirRaw and DIRECTION_MAP[string.upper(dirRaw)] or nil
    local locPrefix = (dirInfo and dirInfo[1] == 2)
        and "dst_endpoint.location." or "src_endpoint.location."

    -- Endpoints
    local origH = toStringVal(getField(event, "id.orig_h"))
    local respH = toStringVal(getField(event, "id.resp_h"))
    setNestedField(result, "src_endpoint.ip", origH)
    setNestedField(result, "src_endpoint.port", toNumber(getField(event, "id.orig_p")))
    if client then
        setNestedField(result, "src_endpoint.agent_list", {
            {name = client, type_id = 9, type = "Remote Access"},
        })
    end

    result.dst_endpoint = {}
    setNestedField(result, "dst_endpoint.ip", respH)
    setNestedField(result, "dst_endpoint.port", toNumber(getField(event, "id.resp_p")))
    if server then
        setNestedField(result, "dst_endpoint.agent_list", {
            {name = server, type_id = 9, type = "Remote Access"},
        })
    end

    setNestedField(result, locPrefix .. "city",
        toStringVal(getField(event, "remote_location.city")))
    setNestedField(result, locPrefix .. "country",
        toStringVal(getField(event, "remote_location.country_code")))
    setNestedField(result, locPrefix .. "region",
        toStringVal(getField(event, "remote_location.region")))
    setNestedField(result, locPrefix .. "lat",
        toNumber(getField(event, "remote_location.latitude")))
    setNestedField(result, locPrefix .. "long",
        toNumber(getField(event, "remote_location.longitude")))

    -- Connection info
    local ipVer = origH and (string.find(origH, ":", 1, true) and 6 or 4) or nil
    if ipVer then
        setNestedField(result, "connection_info.protocol_ver_id", ipVer)
        setNestedField(result, "connection_info.protocol_ver",
            ipVer == 6 and "Internet Protocol version 6 (IPv6)"
                or "Internet Protocol version 4 (IPv4)")
    end
    setNestedField(result, "connection_info.protocol_name", "tcp")
    setNestedField(result, "connection_info.protocol_num", 6)
    if dirInfo then
        setNestedField(result, "connection_info.direction_id", dirInfo[1])
        setNestedField(result, "connection_info.direction", dirInfo[2])
    else
        setNestedField(result, "connection_info.direction_id", 0)
        setNestedField(result, "connection_info.direction", "Unknown")
    end

    -- SSH-specific attributes
    setNestedField(result, "protocol_ver", version)
    setNestedField(result, "unmapped.auth_attempts", authAttempts)
    if hassh then
        result.client_hassh = {
            fingerprint = {algorithm_id = 1, algorithm = "MD5", value = hassh},
        }
    end
    if hasshServer then
        result.server_hassh = {
            fingerprint = {
                algorithm_id = 1, algorithm = "MD5", value = hasshServer,
            },
        }
    end

    -- Observables
    local observables = {}
    addObservable(observables, "src_endpoint.ip", 2, "IP Address", origH)
    addObservable(observables, "dst_endpoint.ip", 2, "IP Address", respH)
    addObservable(observables, "client_hassh.fingerprint.value",
        30, "Fingerprint", hassh)
    addObservable(observables, "server_hassh.fingerprint.value",
        30, "Fingerprint", hasshServer)
    if #observables > 0 then result.observables = observables end

    copyUnmappedFields(event, result)
    return result
end
