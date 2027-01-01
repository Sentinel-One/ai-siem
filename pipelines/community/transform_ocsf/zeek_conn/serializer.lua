-- Zeek conn.log (JSON) to OCSF Network Activity
-- OCSF 1.3.0 | Class: Network Activity (4001) | Category: Network Activity (4)
--
-- Input: one Zeek conn.log record as written by Zeek's JSON log writer
-- (LogAscii::use_json=T) or by Corelight sensors. Field names follow
-- Conn::Info: https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html
--
-- Handles both shapes a pipeline may hand over:
--   * flat dotted keys, as Zeek writes them:  event["id.orig_h"]
--   * nested tables, after a dotted-key expansion: event.id.orig_h
-- Handles both timestamp styles: epoch seconds (Zeek default, JSON::TS_EPOCH)
-- and ISO 8601 (JSON::TS_ISO8601, Corelight default). All times are emitted as
-- epoch milliseconds in UTC; no local-time conversion is used.
--
-- Mapping follows the OCSF Zeek conn_log dossier (ocsf/examples,
-- mappings/markdown/Zeek/v1.3.0/conn_log), with one change: RST* states map to
-- activity 3 (Reset) instead of 2 (Close), since OCSF 1.3.0 has a Reset activity.
--
-- Records that do not look like conn.log (none of conn_state, history,
-- orig_pkts) are returned unchanged, so a mis-routed event is never dropped.

local CLASS_UID = 4001
local CATEGORY_UID = 4
local CLASS_NAME = "Network Activity"
local CATEGORY_NAME = "Network Activity"
local OCSF_VERSION = "1.3.0"

-- conn_state -> OCSF activity_id, plus Zeek's own description of the state
local CONN_STATE_MAP = {
    S0     = {4, "Connection attempt seen, no reply"},
    S1     = {6, "Connection established, not terminated"},
    SF     = {2, "Normal establishment and termination"},
    REJ    = {5, "Connection attempt rejected"},
    S2     = {6, "Established, close attempt by originator seen (but no reply from responder)"},
    S3     = {6, "Established, close attempt by responder seen (but no reply from originator)"},
    RSTO   = {3, "Connection established, originator aborted (sent a RST)"},
    RSTR   = {3, "Responder sent a RST"},
    RSTOS0 = {3, "Originator sent a SYN followed by a RST, never saw a SYN-ACK from the responder"},
    RSTRH  = {3, "Responder sent a SYN ACK followed by a RST, never saw a SYN from the (purported) originator"},
    SH     = {6, "Originator sent a SYN followed by a FIN, never saw a SYN ACK from the responder"},
    SHR    = {6, "Responder sent a SYN ACK followed by a FIN, never saw a SYN from the originator"},
    OTH    = {6, "No SYN seen, just midstream traffic"},
}

local ACTIVITY_NAMES = {
    [0] = "Unknown", [1] = "Open", [2] = "Close", [3] = "Reset", [4] = "Fail",
    [5] = "Refuse", [6] = "Traffic", [7] = "Listen", [99] = "Other",
}

-- Zeek writes proto "icmp" for both ICMP and ICMPv6 (transport_proto has no
-- separate ICMPv6 value), so ICMPv6 is told apart by the address family below.
-- The ipv6_icmp keys only match input from other tools.
local PROTOCOL_NUMS = { icmp = 1, tcp = 6, udp = 17, ipv6_icmp = 58, ["ipv6-icmp"] = 58, sctp = 132 }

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
    ["id.resp_h"] = true, ["id.resp_p"] = true, proto = true, service = true,
    duration = true, orig_bytes = true, resp_bytes = true, conn_state = true,
    local_orig = true, local_resp = true, orig_pkts = true, resp_pkts = true,
    orig_l2_addr = true, resp_l2_addr = true, vlan = true, inner_vlan = true,
    orig_cc = true, resp_cc = true, _path = true, _write_ts = true, _system_name = true,
}

function copyUnmappedFields(event, result)
    for k, v in pairs(event) do
        if k == "id" and type(v) == "table" then
            for ik, iv in pairs(v) do
                if not MAPPED_KEYS["id." .. ik] then setNestedField(result, "unmapped.id_" .. ik, iv) end
            end
        elseif not MAPPED_KEYS[k] and k ~= "_ob" and v ~= nil and v ~= "" then
            -- keep dotted Zeek names readable as one key under unmapped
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
    if getField(event, "conn_state") == nil and getField(event, "history") == nil
        and getField(event, "orig_pkts") == nil then
        return event -- not a conn.log record; pass through untouched
    end

    local result = {}

    -- Activity from connection state
    local connState = getField(event, "conn_state")
    local stateInfo = connState and CONN_STATE_MAP[connState]
    local activityId = stateInfo and stateInfo[1] or 6
    if connState ~= nil and stateInfo == nil then activityId = 99 end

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

    if connState ~= nil then
        result.status_code = connState
        if stateInfo then result.status_detail = stateInfo[2] end
    end

    -- Times
    local startMs = toEpochMs(getField(event, "ts"))
    result.time = startMs or (os.time() * 1000)
    result.start_time = startMs
    local durationSec = toNumber(getField(event, "duration"))
    if durationSec then
        result.duration = secondsToMs(durationSec)
        if startMs then result.end_time = startMs + result.duration end
    end

    -- Metadata
    setNestedField(result, "metadata.version", OCSF_VERSION)
    setNestedField(result, "metadata.product.name", "Zeek")
    setNestedField(result, "metadata.product.vendor_name", "Zeek")
    setNestedField(result, "metadata.log_name", getField(event, "_path") or "conn")
    setNestedField(result, "metadata.uid", getField(event, "uid"))
    setNestedField(result, "metadata.logged_time", toEpochMs(getField(event, "_write_ts")))
    local systemName = getField(event, "_system_name")
    if systemName ~= nil then
        setNestedField(result, "metadata.loggers", {{name = systemName}})
    end

    -- Endpoints
    setNestedField(result, "src_endpoint.ip", getField(event, "id.orig_h"))
    setNestedField(result, "src_endpoint.port", toNumber(getField(event, "id.orig_p")))
    setNestedField(result, "src_endpoint.mac", getField(event, "orig_l2_addr"))
    setNestedField(result, "src_endpoint.location.country", getField(event, "orig_cc"))
    setNestedField(result, "dst_endpoint.ip", getField(event, "id.resp_h"))
    setNestedField(result, "dst_endpoint.port", toNumber(getField(event, "id.resp_p")))
    setNestedField(result, "dst_endpoint.mac", getField(event, "resp_l2_addr"))
    setNestedField(result, "dst_endpoint.location.country", getField(event, "resp_cc"))
    -- vlan and inner_vlan describe the link both endpoints share
    local vlan = toNumber(getField(event, "vlan"))
    if vlan then
        setNestedField(result, "src_endpoint.vlan_uid", tostring(vlan))
        setNestedField(result, "dst_endpoint.vlan_uid", tostring(vlan))
    end
    local innerVlan = getField(event, "inner_vlan")
    if innerVlan ~= nil then setNestedField(result, "unmapped.inner_vlan", innerVlan) end

    -- Connection info
    local origH = getField(event, "id.orig_h")
    local ipVersion = nil
    if type(origH) == "string" and origH ~= "" then
        if string.find(origH, ":", 1, true) then ipVersion = 6 else ipVersion = 4 end
        setNestedField(result, "connection_info.protocol_ver_id", ipVersion)
        setNestedField(result, "connection_info.protocol_ver",
            ipVersion == 6 and "Internet Protocol version 6 (IPv6)" or "Internet Protocol version 4 (IPv4)")
    end
    local proto = getField(event, "proto")
    if type(proto) == "string" then
        local p = string.lower(proto)
        local protoNum = PROTOCOL_NUMS[p]
        if p == "icmp" and ipVersion == 6 then protoNum = 58 end
        setNestedField(result, "connection_info.protocol_name", p)
        setNestedField(result, "connection_info.protocol_num", protoNum)
    end
    local localOrig = toBool(getField(event, "local_orig"))
    local localResp = toBool(getField(event, "local_resp"))
    local directionId = 0
    if localOrig == true and localResp == false then directionId = 2
    elseif localOrig == false and localResp == true then directionId = 1
    elseif localOrig == true and localResp == true then directionId = 3 end
    local directionNames = {[0] = "Unknown", [1] = "Inbound", [2] = "Outbound", [3] = "Lateral"}
    setNestedField(result, "connection_info.direction_id", directionId)
    setNestedField(result, "connection_info.direction", directionNames[directionId])
    if localOrig ~= nil then setNestedField(result, "unmapped.local_orig", localOrig) end
    if localResp ~= nil then setNestedField(result, "unmapped.local_resp", localResp) end

    -- Application protocol(s) Zeek identified, e.g. "dns" or "ssl,http"
    local service = getField(event, "service")
    if service ~= nil and service ~= "" and service ~= "-" then
        result.app_name = type(service) == "table" and table.concat(service, ",") or tostring(service)
    end

    -- Traffic counters (payload bytes, as Zeek counts them)
    local bytesOut = toNumber(getField(event, "orig_bytes"))
    local bytesIn = toNumber(getField(event, "resp_bytes"))
    local pktsOut = toNumber(getField(event, "orig_pkts"))
    local pktsIn = toNumber(getField(event, "resp_pkts"))
    setNestedField(result, "traffic.bytes_out", bytesOut)
    setNestedField(result, "traffic.bytes_in", bytesIn)
    setNestedField(result, "traffic.packets_out", pktsOut)
    setNestedField(result, "traffic.packets_in", pktsIn)
    if bytesOut or bytesIn then setNestedField(result, "traffic.bytes", (bytesOut or 0) + (bytesIn or 0)) end
    if pktsOut or pktsIn then setNestedField(result, "traffic.packets", (pktsOut or 0) + (pktsIn or 0)) end

    -- Observables
    local observables = {}
    addObservable(observables, "src_endpoint.ip", 2, "IP Address", getField(event, "id.orig_h"))
    addObservable(observables, "dst_endpoint.ip", 2, "IP Address", getField(event, "id.resp_h"))
    if #observables > 0 then result.observables = observables end

    copyUnmappedFields(event, result)
    return result
end
