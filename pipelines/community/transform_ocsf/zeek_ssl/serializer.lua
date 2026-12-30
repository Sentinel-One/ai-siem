-- Zeek ssl.log (JSON) to OCSF Network Activity
-- OCSF 1.3.0 | Class: Network Activity (4001) | Category: Network Activity (4)
--
-- Input: one Zeek ssl.log record as written by Zeek's JSON log writer
-- (LogAscii::use_json=T) or by Corelight sensors. Field names follow
-- SSL::Info:
--   https://docs.zeek.org/en/master/scripts/base/protocols/ssl/main.zeek.html
--
-- Handles flat dotted keys (event["id.orig_h"]) and nested tables
-- (event.id.orig_h), plus epoch-seconds and ISO 8601 timestamps emitted as
-- UTC epoch milliseconds without os.time() table conversion.
--
-- OCSF 1.3.0 tls carries version, cipher, sni, ja3_hash and ja3s_hash.
-- Zeek fields with no direct OCSF 1.3.0 tls attribute (curve, established,
-- resumed, validation_status, ja4, ja4s, next_protocol, ssl_history,
-- last_alert, cert_chain_fuids/fps) are kept honestly under unmapped.
-- Subject and issuer also stay in unmapped rather than fabricating NULL
-- values for certificate.serial_number and certificate.fingerprints, which
-- OCSF 1.3.0 marks required inside tls.certificate.
--
-- Records that do not look like ssl.log (none of version, cipher, server_name,
-- established, validation_status, ja3, ja4, ssl_history, cert_chain_fps,
-- cert_chain_fuids) are returned unchanged.

local CLASS_UID = 4001
local CATEGORY_UID = 4
local CLASS_NAME = "Network Activity"
local CATEGORY_NAME = "Network Activity"
local OCSF_VERSION = "1.3.0"

local ACTIVITY_NAMES = {
    [4] = "Fail",
    [6] = "Traffic",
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
    ["id.resp_h"] = true, ["id.resp_p"] = true, version = true, cipher = true,
    server_name = true, ja3 = true, ja3s = true,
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
    local version = toStringVal(getField(event, "version"))
    local cipher = toStringVal(getField(event, "cipher"))
    local serverName = toStringVal(getField(event, "server_name"))
    local established = toBool(getField(event, "established"))
    local validationStatus = toStringVal(getField(event, "validation_status"))
    local ja3 = toStringVal(getField(event, "ja3"))
    local ja4 = toStringVal(getField(event, "ja4"))
    local sslHistory = toStringVal(getField(event, "ssl_history"))
    local certChainFps = getField(event, "cert_chain_fps")
    local certChainFuids = getField(event, "cert_chain_fuids")
    if version == nil and cipher == nil and serverName == nil
        and established == nil and validationStatus == nil and ja3 == nil
        and ja4 == nil and sslHistory == nil and certChainFps == nil
        and certChainFuids == nil then
        return event
    end

    local result = {}
    local activityId = (established == false) and 4 or 6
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
    setNestedField(result, "metadata.log_name", getField(event, "_path") or "ssl")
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
    setNestedField(result, "src_endpoint.ip", origH)
    setNestedField(result, "src_endpoint.port", toNumber(getField(event, "id.orig_p")))
    result.dst_endpoint = {}
    setNestedField(result, "dst_endpoint.ip", respH)
    setNestedField(result, "dst_endpoint.port", toNumber(getField(event, "id.resp_p")))

    local ipVer = origH and (string.find(origH, ":", 1, true) and 6 or 4) or nil
    if ipVer then
        setNestedField(result, "connection_info.protocol_ver_id", ipVer)
        setNestedField(result, "connection_info.protocol_ver",
            ipVer == 6 and "Internet Protocol version 6 (IPv6)"
                or "Internet Protocol version 4 (IPv4)")
    end
    setNestedField(result, "connection_info.direction_id", 0)
    setNestedField(result, "connection_info.direction", "Unknown")

    result.app_name = "ssl"

    -- TLS object (OCSF 1.3.0 requires tls.version when tls is emitted)
    local ja3s = toStringVal(getField(event, "ja3s"))
    result.tls = {
        version = version or "Unknown",
    }
    setNestedField(result, "tls.cipher", cipher)
    setNestedField(result, "tls.sni", serverName)
    if ja3 then
        result.tls.ja3_hash = {
            algorithm_id = 1,
            algorithm = "MD5",
            value = ja3,
        }
    end
    if ja3s then
        result.tls.ja3s_hash = {
            algorithm_id = 1,
            algorithm = "MD5",
            value = ja3s,
        }
    end

    -- Observables
    local observables = {}
    addObservable(observables, "src_endpoint.ip", 2, "IP Address", origH)
    addObservable(observables, "dst_endpoint.ip", 2, "IP Address", respH)
    addObservable(observables, "tls.sni", 1, "Hostname", serverName)
    addObservable(observables, "tls.ja3_hash.value", 30, "Fingerprint", ja3)
    addObservable(observables, "tls.ja3s_hash.value", 30, "Fingerprint", ja3s)
    addObservable(observables, "unmapped.ja4", 30, "Fingerprint", ja4)
    if #observables > 0 then result.observables = observables end

    copyUnmappedFields(event, result)
    return result
end
