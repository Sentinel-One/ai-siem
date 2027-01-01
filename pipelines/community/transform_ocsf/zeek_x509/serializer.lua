-- Zeek x509.log (JSON) to OCSF Network Activity
-- OCSF 1.3.0 | Class: Network Activity (4001) | Category: Network Activity (4)
--
-- Input: one Zeek x509.log record as written by Zeek's JSON log writer
-- (LogAscii::use_json=T) or by Corelight sensors. Field names follow
-- X509::Info:
--   https://docs.zeek.org/en/master/scripts/base/files/x509/main.zeek.html
--
-- Handles flat dotted keys (event["certificate.serial"]) and nested tables
-- (event.certificate.serial), plus epoch-seconds and ISO 8601 timestamps
-- emitted as UTC epoch milliseconds without os.time() table conversion.
--
-- Targets OCSF 1.3.0 Network Activity (4001, activity_id=99 "Other",
-- type_uid=400199) using exact OCSF 1.3.0 field names:
--   * tls.certificate.{serial_number, version, issuer, subject, created_time,
--     expiration_time, uid, fingerprints, is_self_signed}
--   * tls.sans[] as {type, name} objects (OCSF 1.3.0 places SANs on tls)
--   * tls.key_length
--   * tls.version = "Unknown" (required on OCSF 1.3.0 tls; x509.log does not
--     record the TLS protocol version)
--   * fingerprint algorithm inferred from hex digest length (32=MD5,
--     40=SHA-1, 64=SHA-256, 128=SHA-512), not from certificate.sig_alg.
--
-- Records that do not look like x509.log (none of certificate.serial,
-- certificate.subject, certificate.issuer, certificate.not_valid_before,
-- certificate.not_valid_after, fingerprint) are returned unchanged.

local CLASS_UID = 4001
local CATEGORY_UID = 4
local CLASS_NAME = "Network Activity"
local CATEGORY_NAME = "Network Activity"
local OCSF_VERSION = "1.3.0"
local ACTIVITY_ID = 99
local ACTIVITY_NAME = "Other"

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

-- Epoch seconds (number/numeric string) or ISO 8601 -> epoch ms (UTC).
-- Used for log timestamps (ts, _write_ts) where values > 1e11 are ms.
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

-- Certificate validity fields in Zeek x509.log are always epoch seconds
-- (or ISO 8601 strings); avoid the >1e11 ms heuristic so RFC 5280
-- 9999-12-31 (253402300799 s) is not misread as 1978-01-11.
function certTimeMs(v)
    local n = toNumber(v)
    if n then return math.floor(n * 1000) end
    return toEpochMs(v)
end

function fingerprintAlgo(fp)
    local hex = fp:gsub("[:%s]", "")
    local len = #hex
    if hex:match("^[0-9a-fA-F]+$") then
        if len == 32 then return 1, "MD5" end
        if len == 40 then return 2, "SHA-1" end
        if len == 64 then return 3, "SHA-256" end
        if len == 128 then return 4, "SHA-512" end
    end
    return 0, "Unknown"
end

local MAPPED_KEYS = {
    ts = true, id = true, fingerprint = true,
    ["id.orig_h"] = true, ["id.orig_p"] = true,
    ["id.resp_h"] = true, ["id.resp_p"] = true,
    ["certificate.version"] = true, ["certificate.serial"] = true,
    ["certificate.subject"] = true, ["certificate.issuer"] = true,
    ["certificate.not_valid_before"] = true,
    ["certificate.not_valid_after"] = true,
    ["certificate.key_length"] = true,
    ["san.dns"] = true, ["san.uri"] = true,
    ["san.email"] = true, ["san.ip"] = true,
    _path = true, _write_ts = true, _system_name = true,
}

local NESTED_PARENTS = {
    id = true, certificate = true, san = true, basic_constraints = true,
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

function appendSans(sans, obs, values, sanType, obsTypeId, obsTypeName)
    if type(values) == "string" and values ~= "" and values ~= "-" then
        values = {values}
    end
    if type(values) ~= "table" then return end
    for _, item in ipairs(values) do
        local s = toStringVal(item)
        if s then
            table.insert(sans, {type = sanType, name = s})
            if obsTypeId then
                addObservable(obs, "tls.sans.name", obsTypeId, obsTypeName, s)
            end
        end
    end
end

function processEvent(event)
    if type(event) ~= "table" then return event end
    local serial = toStringVal(getField(event, "certificate.serial"))
    local subject = toStringVal(getField(event, "certificate.subject"))
    local issuer = toStringVal(getField(event, "certificate.issuer"))
    local notBefore = getField(event, "certificate.not_valid_before")
    local notAfter = getField(event, "certificate.not_valid_after")
    local fp = toStringVal(getField(event, "fingerprint"))
    if serial == nil and subject == nil and issuer == nil
        and notBefore == nil and notAfter == nil and fp == nil then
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
    local certId = toStringVal(getField(event, "id"))
    setNestedField(result, "metadata.version", OCSF_VERSION)
    setNestedField(result, "metadata.product.name", "Zeek")
    setNestedField(result, "metadata.product.vendor_name", "Zeek")
    setNestedField(result, "metadata.log_name", getField(event, "_path") or "x509")
    setNestedField(result, "metadata.uid", certId or fp)
    setNestedField(result, "metadata.logged_time",
        toEpochMs(getField(event, "_write_ts")))
    local systemName = toStringVal(getField(event, "_system_name"))
    if systemName then
        setNestedField(result, "metadata.loggers", {{name = systemName}})
    end

    -- Endpoints: raw x509.log has no IP tuple; keep dst_endpoint present
    local origH = toStringVal(getField(event, "id.orig_h"))
    local respH = toStringVal(getField(event, "id.resp_h"))
    setNestedField(result, "src_endpoint.ip", origH)
    setNestedField(result, "src_endpoint.port", toNumber(getField(event, "id.orig_p")))
    result.dst_endpoint = {}
    setNestedField(result, "dst_endpoint.ip", respH)
    setNestedField(result, "dst_endpoint.port", toNumber(getField(event, "id.resp_p")))

    -- TLS and certificate (OCSF 1.3.0 field names)
    result.tls = {
        version = "Unknown",
    }
    setNestedField(result, "tls.key_length",
        toNumber(getField(event, "certificate.key_length")))

    local cert = {}
    setNestedField(cert, "uid", certId or fp)
    setNestedField(cert, "serial_number", serial)
    local certVer = toStringVal(getField(event, "certificate.version"))
    setNestedField(cert, "version", certVer)
    setNestedField(cert, "issuer", issuer)
    setNestedField(cert, "subject", subject)
    setNestedField(cert, "created_time", certTimeMs(notBefore))
    setNestedField(cert, "expiration_time", certTimeMs(notAfter))
    if subject and issuer then
        cert.is_self_signed = (subject == issuer)
    end
    if fp then
        local algoId, algoName = fingerprintAlgo(fp)
        cert.fingerprints = {
            {algorithm_id = algoId, algorithm = algoName, value = fp},
        }
    end
    result.tls.certificate = cert

    -- SANs live on tls.sans[] in OCSF 1.3.0 as {type, name} objects
    local sans = {}
    local observables = {}
    addObservable(observables, "src_endpoint.ip", 2, "IP Address", origH)
    addObservable(observables, "dst_endpoint.ip", 2, "IP Address", respH)
    addObservable(observables, "tls.certificate.fingerprints.value",
        30, "Fingerprint", fp)
    appendSans(sans, observables, getField(event, "san.dns"),
        "DNS", 1, "Hostname")
    appendSans(sans, observables, getField(event, "san.ip"),
        "IP Address", 2, "IP Address")
    appendSans(sans, observables, getField(event, "san.email"),
        "Email", 5, "Email Address")
    appendSans(sans, observables, getField(event, "san.uri"),
        "URI", 6, "URL String")
    if #sans > 0 then result.tls.sans = sans end
    if #observables > 0 then result.observables = observables end

    copyUnmappedFields(event, result)
    return result
end
