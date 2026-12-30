-- Zeek rdp.log (JSON) to OCSF RDP Activity
-- OCSF 1.3.0 | Class: RDP Activity (4005) | Category: Network Activity (4)
--
-- Input: one Zeek rdp.log record as written by Zeek's JSON log writer
-- (LogAscii::use_json=T) or by Corelight sensors. Field names follow
-- RDP::Info:
--   https://docs.zeek.org/en/master/scripts/base/protocols/rdp/main.zeek.html
--
-- Handles flat dotted keys (event["id.orig_h"]) and nested tables
-- (event.id.orig_h), plus epoch-seconds and ISO 8601 timestamps emitted as
-- UTC epoch milliseconds without os.time() table conversion.
--
-- Zeek reports requested_color_depth as strings like "32bit" or integers, and
-- encryption_method as strings like "RC4_128BIT". Numeric values are parsed
-- into remote_display.color_depth and tls.key_length when unambiguous; the
-- raw strings stay in unmapped when they cannot be parsed cleanly.
--
-- Records that do not look like rdp.log (none of cookie, result,
-- security_protocol, client_name, client_build, requested_color_depth,
-- desktop_width, desktop_height, encryption_method, cert_type) are returned
-- unchanged.

local CLASS_UID = 4005
local CATEGORY_UID = 4
local CLASS_NAME = "RDP Activity"
local CATEGORY_NAME = "Network Activity"
local OCSF_VERSION = "1.3.0"
local ACTIVITY_ID = 6
local ACTIVITY_NAME = "Traffic"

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

function parseBitInt(v)
    local n = toNumber(v)
    if n then return math.floor(n) end
    if type(v) == "string" then
        local d = v:match("^(%d+)[bB][iI][tT]$") or v:match("_(%d+)[bB][iI][tT]$")
        if d then return tonumber(d) end
    end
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
    ["id.resp_h"] = true, ["id.resp_p"] = true, cookie = true, result = true,
    security_protocol = true, client_name = true, client_build = true,
    client_dig_product_id = true, desktop_width = true, desktop_height = true,
    auth_success = true,
    _path = true, _write_ts = true, _system_name = true,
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

function processEvent(event)
    if type(event) ~= "table" then return event end
    local cookie = toStringVal(getField(event, "cookie"))
    local rdpResult = toStringVal(getField(event, "result"))
    local secProto = toStringVal(getField(event, "security_protocol"))
    local clientName = toStringVal(getField(event, "client_name"))
    local clientBuild = toStringVal(getField(event, "client_build"))
    local colorDepthRaw = getField(event, "requested_color_depth")
    local desktopW = toNumber(getField(event, "desktop_width"))
    local desktopH = toNumber(getField(event, "desktop_height"))
    local encMethodRaw = toStringVal(getField(event, "encryption_method"))
    local certType = toStringVal(getField(event, "cert_type"))
    if cookie == nil and rdpResult == nil and secProto == nil
        and clientName == nil and clientBuild == nil and colorDepthRaw == nil
        and desktopW == nil and desktopH == nil and encMethodRaw == nil
        and certType == nil then
        return event
    end

    local result = {}
    result.class_uid = CLASS_UID
    result.class_name = CLASS_NAME
    result.category_uid = CATEGORY_UID
    result.category_name = CATEGORY_NAME
    result.activity_id = ACTIVITY_ID
    result.activity_name = ACTIVITY_NAME
    result.type_uid = CLASS_UID * 100 + ACTIVITY_ID
    result.type_name = CLASS_NAME .. ": " .. ACTIVITY_NAME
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
    setNestedField(result, "metadata.log_name", getField(event, "_path") or "rdp")
    setNestedField(result, "metadata.uid", toStringVal(getField(event, "uid")))
    setNestedField(result, "metadata.logged_time",
        toEpochMs(getField(event, "_write_ts")))
    local systemName = toStringVal(getField(event, "_system_name"))
    if systemName then
        setNestedField(result, "metadata.loggers", {{name = systemName}})
    end

    -- Endpoints
    local origH = toStringVal(getField(event, "id.orig_h"))
    local respH = toStringVal(getField(event, "id.resp_h"))
    setNestedField(result, "src_endpoint.ip", origH)
    setNestedField(result, "src_endpoint.port", toNumber(getField(event, "id.orig_p")))
    setNestedField(result, "src_endpoint.hostname", clientName)
    local prodId = toStringVal(getField(event, "client_dig_product_id"))
    if clientBuild or prodId then
        local agent = {type_id = 9, type = "Remote Access"}
        setNestedField(agent, "name", clientBuild)
        setNestedField(agent, "version", prodId)
        result.src_endpoint = result.src_endpoint or {}
        result.src_endpoint.agent_list = {agent}
    end
    result.dst_endpoint = {}
    setNestedField(result, "dst_endpoint.ip", respH)
    setNestedField(result, "dst_endpoint.port", toNumber(getField(event, "id.resp_p")))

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
    setNestedField(result, "connection_info.direction_id", 0)
    setNestedField(result, "connection_info.direction", "Unknown")

    -- RDP-specific fields
    setNestedField(result, "identifier_cookie", cookie)
    setNestedField(result, "status_detail", rdpResult)
    setNestedField(result, "protocol_ver", secProto)

    local authSuccess = toBool(getField(event, "auth_success"))
    if authSuccess == true then
        result.status_id = 1
        result.status = "Success"
    elseif authSuccess == false then
        result.status_id = 2
        result.status = "Failure"
    end

    -- TLS metadata only when security_protocol indicates SSL/TLS/HYBRID
    local keyLen = encMethodRaw and parseBitInt(encMethodRaw) or nil
    if secProto then
        local upper = string.upper(secProto)
        if upper:find("SSL", 1, true) or upper:find("TLS", 1, true)
            or upper:find("HYBRID", 1, true) then
            result.tls = {version = secProto}
            if keyLen then result.tls.key_length = keyLen end
        end
    end

    -- Remote display dimensions
    local colorDepth = parseBitInt(colorDepthRaw)
    if colorDepth or desktopW or desktopH then
        result.remote_display = {}
        setNestedField(result, "remote_display.color_depth", colorDepth)
        setNestedField(result, "remote_display.physical_width",
            desktopW and math.floor(desktopW) or nil)
        setNestedField(result, "remote_display.physical_height",
            desktopH and math.floor(desktopH) or nil)
    end

    -- Observables
    local observables = {}
    addObservable(observables, "src_endpoint.ip", 2, "IP Address", origH)
    addObservable(observables, "dst_endpoint.ip", 2, "IP Address", respH)
    addObservable(observables, "src_endpoint.hostname", 1, "Hostname", clientName)
    addObservable(observables, "unmapped.rdfp_hash", 8, "Hash",
        getField(event, "rdfp_hash"))
    addObservable(observables, "unmapped.rdfp_string", 30, "Fingerprint",
        getField(event, "rdfp_string"))
    if #observables > 0 then result.observables = observables end

    copyUnmappedFields(event, result)
    return result
end
