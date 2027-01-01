-- Zeek dns.log (JSON) to OCSF DNS Activity
-- OCSF 1.3.0 | Class: DNS Activity (4003) | Category: Network Activity (4)
--
-- Input: one Zeek dns.log record as written by Zeek's JSON log writer
-- (LogAscii::use_json=T) or by Corelight sensors. Field names follow
-- DNS::Info: https://docs.zeek.org/en/master/scripts/base/protocols/dns/main.zeek.html
--
-- Accepts flat dotted keys (event["id.orig_h"]) or nested tables (event.id.orig_h),
-- and epoch-seconds or ISO 8601 timestamps. Times are emitted as epoch
-- milliseconds in UTC; no local-time conversion is used.
--
-- Mapping follows the OCSF Zeek dns_log dossier (ocsf/examples,
-- mappings/markdown/Zeek/v1.3.0/dns_log). One Zeek record holds a query and,
-- when seen, its response, so activity is 6 (Traffic) when a response code is
-- present and 1 (Query) when it is not. Header flags (AA, RD, RA) go on
-- each answer's flag_ids, the only place OCSF 1.3.0 carries them. TC stays in
-- unmapped: Zeek takes it from the query, so it does not show a truncated
-- response (flag 2).
--
-- Records that do not look like dns.log (no query, no rcode, no trans_id) are
-- returned unchanged, so a mis-routed event is never dropped.

local CLASS_UID = 4003
local CATEGORY_UID = 4
local CLASS_NAME = "DNS Activity"
local CATEGORY_NAME = "Network Activity"
local OCSF_VERSION = "1.3.0"

local ACTIVITY_NAMES = { [1] = "Query", [2] = "Response", [6] = "Traffic", [99] = "Other" }

-- DNS RCODE values OCSF 1.3.0 enumerates as-is, with their OCSF captions.
-- Other values map to 25 (Reserved) for 3841 to 4095 and 65535, else 24
-- (Unassigned), as in the ocsf/examples Zeek dns_log dossier.
local RCODE_CAPTIONS = {
    [0] = "NoError", [1] = "FormError", [2] = "ServError", [3] = "NXDomain",
    [4] = "NotImp", [5] = "Refused", [6] = "YXDomain", [7] = "YXRRSet",
    [8] = "NXRRSet", [9] = "NotAuth", [10] = "NotZone", [11] = "DSOTYPENI",
    [16] = "BADSIG_VERS", [17] = "BADKEY", [18] = "BADTIME", [19] = "BADMODE",
    [20] = "BADNAME", [21] = "BADALG", [22] = "BADTRUNC", [23] = "BADCOOKIE",
    [24] = "Unassigned", [25] = "Reserved",
}

function rcodeId(rcode)
    if rcode >= 0 and rcode <= 11 or rcode >= 16 and rcode <= 23 then return rcode end
    if rcode >= 3841 and rcode <= 4095 or rcode == 65535 then return 25 end
    return 24
end

-- Zeek header flag -> OCSF answers[].flag_ids value and caption
local FLAG_MAP = {
    {key = "AA", id = 1, name = "Authoritative Answer"},
    {key = "RD", id = 3, name = "Recursion Desired"},
    {key = "RA", id = 4, name = "Recursion Available"},
}

local PROTOCOL_NUMS = { icmp = 1, tcp = 6, udp = 17, sctp = 132 }

-- Field lookup: try the literal (possibly dotted) key first, then a nested path.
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
    if value == nil or path == nil or path == "" then return end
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

-- Days since 1970-01-01 for a proleptic Gregorian date (no os.time, no local TZ).
function daysFromCivil(y, m, d)
    if m <= 2 then y = y - 1 end
    local era = math.floor(y / 400)
    local yoe = y - era * 400
    local mp = (m + 9) % 12
    local doy = math.floor((153 * mp + 2) / 5) + d - 1
    local doe = yoe * 365 + math.floor(yoe / 4) - math.floor(yoe / 100) + doy
    return era * 146097 + doe - 719468
end

-- Seconds (float, microsecond precision) -> whole milliseconds, truncated
function secondsToMs(sec)
    local us = math.floor(sec * 1000000 + 0.5)
    return math.floor(us / 1000)
end

-- Epoch seconds (number or numeric string) or ISO 8601 -> epoch milliseconds (UTC).
function toEpochMs(v)
    local n = toNumber(v)
    if n then
        if n > 100000000000 then return math.floor(n) end -- already milliseconds
        return secondsToMs(n)
    end
    if type(v) ~= "string" then return nil end
    local y, mo, d, h, mi, s, rest = v:match("^(%d%d%d%d)-(%d%d)-(%d%d)[T ](%d%d):(%d%d):(%d%d)(.*)$")
    if not y then return nil end
    local fracStr = rest:match("^%.(%d+)")
    local frac = fracStr and tonumber("0." .. fracStr) or 0
    local zone = fracStr and rest:sub(#fracStr + 2) or rest
    local sign, oh, om = zone:match("^([%+%-])(%d%d):?(%d%d)$")
    local offset = sign and (tonumber(oh) * 3600 + tonumber(om) * 60) * ((sign == "-") and -1 or 1) or 0
    local secs = daysFromCivil(tonumber(y), tonumber(mo), tonumber(d)) * 86400
        + tonumber(h) * 3600 + tonumber(mi) * 60 + tonumber(s) - offset
    return secondsToMs(secs + frac)
end

-- Every source key read below; anything else is kept under unmapped.
local MAPPED_KEYS = {
    ts = true, uid = true, ["id.orig_h"] = true, ["id.orig_p"] = true,
    ["id.resp_h"] = true, ["id.resp_p"] = true, proto = true, trans_id = true,
    rtt = true, query = true, qclass_name = true, qtype_name = true,
    rcode = true, rcode_name = true, answers = true, TTLs = true, rejected = true,
    AA = true, RD = true, RA = true,
    _path = true, _write_ts = true, _system_name = true,
}

function copyUnmappedFields(event, result)
    for k, v in pairs(event) do
        if k == "id" and type(v) == "table" then
            for ik, iv in pairs(v) do
                if not MAPPED_KEYS["id." .. ik] then setNestedField(result, "unmapped.id_" .. ik, iv) end
            end
        elseif not MAPPED_KEYS[k] and k ~= "_ob" and v ~= nil and v ~= "" then
            result.unmapped = result.unmapped or {}
            result.unmapped[(string.gsub(k, "%.", "_"))] = v
        end
    end
end

function addObservable(list, name, typeId, typeName, value)
    if value ~= nil and value ~= "" then
        table.insert(list, {name = name, type_id = typeId, type = typeName, value = tostring(value)})
    end
end

function processEvent(event)
    if type(event) ~= "table" then return event end
    local queryName = getField(event, "query")
    local rcode = toNumber(getField(event, "rcode"))
    local transId = toNumber(getField(event, "trans_id"))
    if queryName == nil and rcode == nil and transId == nil and getField(event, "qtype") == nil then
        return event -- not a dns.log record; pass through untouched
    end

    local result = {}
    local activityId = (rcode ~= nil) and 6 or 1

    result.class_uid = CLASS_UID
    result.class_name = CLASS_NAME
    result.category_uid = CATEGORY_UID
    result.category_name = CATEGORY_NAME
    result.activity_id = activityId
    result.activity_name = ACTIVITY_NAMES[activityId]
    result.type_uid = CLASS_UID * 100 + activityId
    result.type_name = CLASS_NAME .. ": " .. ACTIVITY_NAMES[activityId]
    result.severity_id = 1
    result.severity = "Informational"

    -- Times
    local startMs = toEpochMs(getField(event, "ts"))
    result.time = startMs or (os.time() * 1000)
    result.start_time = startMs
    local rttSec = toNumber(getField(event, "rtt"))
    if rttSec then
        result.duration = secondsToMs(rttSec)
        if startMs then result.response_time = startMs + result.duration end
    end

    -- Metadata
    setNestedField(result, "metadata.version", OCSF_VERSION)
    setNestedField(result, "metadata.product.name", "Zeek")
    setNestedField(result, "metadata.product.vendor_name", "Zeek")
    setNestedField(result, "metadata.log_name", getField(event, "_path") or "dns")
    setNestedField(result, "metadata.uid", getField(event, "uid"))
    setNestedField(result, "metadata.logged_time", toEpochMs(getField(event, "_write_ts")))
    local systemName = getField(event, "_system_name")
    if systemName ~= nil then
        setNestedField(result, "metadata.loggers", {{name = systemName}})
    end

    -- Endpoints and transport
    setNestedField(result, "src_endpoint.ip", getField(event, "id.orig_h"))
    setNestedField(result, "src_endpoint.port", toNumber(getField(event, "id.orig_p")))
    setNestedField(result, "dst_endpoint.ip", getField(event, "id.resp_h"))
    setNestedField(result, "dst_endpoint.port", toNumber(getField(event, "id.resp_p")))
    local proto = getField(event, "proto")
    if type(proto) == "string" then
        local p = string.lower(proto)
        setNestedField(result, "connection_info.protocol_name", p)
        setNestedField(result, "connection_info.protocol_num", PROTOCOL_NUMS[p])
    end
    -- dns.log carries no locality flags
    setNestedField(result, "connection_info.direction_id", 0)
    setNestedField(result, "connection_info.direction", "Unknown")

    -- Query (OCSF requires a hostname on the query object)
    if queryName ~= nil and queryName ~= "" and queryName ~= "-" then
        setNestedField(result, "query.hostname", queryName)
        setNestedField(result, "query.type", getField(event, "qtype_name"))
        setNestedField(result, "query.class", getField(event, "qclass_name"))
        setNestedField(result, "query.packet_uid", transId)
    else
        setNestedField(result, "unmapped.qtype_name", getField(event, "qtype_name"))
        setNestedField(result, "unmapped.qclass_name", getField(event, "qclass_name"))
        setNestedField(result, "unmapped.trans_id", transId)
    end

    -- Response code
    if rcode ~= nil then
        result.rcode_id = rcodeId(rcode)
        result.rcode = RCODE_CAPTIONS[result.rcode_id]
        if result.rcode_id == 24 or result.rcode_id == 25 then
            setNestedField(result, "unmapped.rcode", rcode)
            setNestedField(result, "unmapped.rcode_name", getField(event, "rcode_name"))
        end
    end

    -- Status from Zeek's rejected flag
    local rejected = toBool(getField(event, "rejected"))
    if rejected == true then
        result.status_id = 2
        result.status = "Failure"
    elseif rejected == false then
        result.status_id = 1
        result.status = "Success"
    end

    -- Header flags, carried on each answer
    local flagIds, flagNames = {}, {}
    for _, f in ipairs(FLAG_MAP) do
        if toBool(getField(event, f.key)) == true then
            table.insert(flagIds, f.id)
            table.insert(flagNames, f.name)
        end
    end

    -- Answers: Zeek gives parallel arrays answers[] and TTLs[]
    local answers = getField(event, "answers")
    local ttls = getField(event, "TTLs")
    if type(answers) == "string" then answers = {answers} end
    if type(ttls) ~= "table" then ttls = {} end
    if type(answers) == "table" and #answers > 0 then
        local out = {}
        for i, rdata in ipairs(answers) do
            local a = {rdata = tostring(rdata), packet_uid = transId}
            local ttl = toNumber(ttls[i])
            if ttl then a.ttl = math.floor(ttl + 0.5) end
            if #flagIds > 0 then
                a.flag_ids = flagIds
                a.flags = flagNames
            end
            table.insert(out, a)
        end
        result.answers = out
    else
        -- no answers to hang the flags on; keep them visible
        for _, f in ipairs(FLAG_MAP) do
            local v = getField(event, f.key)
            if v ~= nil then setNestedField(result, "unmapped." .. f.key, v) end
        end
    end

    -- Observables
    local observables = {}
    addObservable(observables, "src_endpoint.ip", 2, "IP Address", getField(event, "id.orig_h"))
    addObservable(observables, "dst_endpoint.ip", 2, "IP Address", getField(event, "id.resp_h"))
    addObservable(observables, "query.hostname", 1, "Hostname", queryName)
    if #observables > 0 then result.observables = observables end

    copyUnmappedFields(event, result)
    return result
end
