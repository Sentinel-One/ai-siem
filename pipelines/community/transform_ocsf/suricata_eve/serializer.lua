-- Suricata EVE JSON to OCSF
-- OCSF 1.3.0
--   event_type "alert" -> Detection Finding (2004), Category: Findings (2)
--   event_type "flow"  -> Network Activity (4001), Category: Network Activity (4)
--   any other event_type is returned unchanged (route it to another transform)
--
-- Input: one EVE record as Suricata writes it to eve.json, syslog or Redis.
-- Field names follow the EVE format:
-- https://docs.suricata.io/en/latest/output/eve/eve-json-format.html
-- Timestamps carry a UTC offset ("+0000"); times are emitted as epoch
-- milliseconds in UTC with no local-time conversion.
--
-- Alerts: src/dst follow the packet that matched (EVE's own convention), the
-- rule becomes finding_info.analytic, ET-style MITRE metadata becomes
-- finding_info.attacks, and the 5-tuple goes in evidences[]. Suricata
-- severity 1 (highest) maps to OCSF High, 2 to Medium, 3 to Low, others to
-- Informational. Flows: src/dst follow the flow (client to server).

local CLASS_DETECTION_FINDING = 2004
local CLASS_NETWORK_ACTIVITY = 4001
local OCSF_VERSION = "1.3.0"

local SEVERITY_MAP = { [1] = {4, "High"}, [2] = {3, "Medium"}, [3] = {2, "Low"} }

-- flow.state -> Network Activity activity_id; TCP flags refine this below
-- (RST from server to a bare SYN = Refuse, any RST = Reset, unanswered SYN = Fail)
local FLOW_STATE_MAP = { closed = 2, established = 6, new = 6, bypassed = 6 }

local NETWORK_ACTIVITY_NAMES = {
    [1] = "Open", [2] = "Close", [3] = "Reset", [4] = "Fail", [5] = "Refuse",
    [6] = "Traffic", [99] = "Other",
}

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

function addObservable(list, name, typeId, typeName, value)
    if value ~= nil and value ~= "" then
        table.insert(list, {name = name, type_id = typeId, type = typeName, value = tostring(value)})
    end
end

-- Lua 5.1-safe bit test on a TCP flags byte
function hasFlag(flags, bit)
    if type(flags) ~= "number" then return false end
    return math.floor(flags / bit) % 2 == 1
end

function firstValue(v)
    if type(v) == "table" then return v[1] end
    return v
end

-- Copy top-level keys not listed in mapped into result.unmapped
function copyUnmappedFields(event, mapped, result)
    for k, v in pairs(event) do
        if not mapped[k] and k ~= "_ob" and v ~= nil and v ~= "" then
            result.unmapped = result.unmapped or {}
            result.unmapped[k] = v
        end
    end
end

-- Shared: endpoints, transport, metadata
function buildCommon(event, result, productLog)
    setNestedField(result, "metadata.version", OCSF_VERSION)
    setNestedField(result, "metadata.product.name", "Suricata")
    setNestedField(result, "metadata.product.vendor_name", "OISF")
    setNestedField(result, "metadata.log_name", productLog)
    local flowId = getField(event, "flow_id")
    if flowId ~= nil then
        setNestedField(result, "metadata.correlation_uid", string.format("%.0f", toNumber(flowId) or 0))
    end
    local host = getField(event, "host") or getField(event, "sensor_name")
    if host ~= nil then setNestedField(result, "metadata.loggers", {{name = host}}) end

    local src, dst = {}, {}
    src.ip = getField(event, "src_ip")
    src.port = toNumber(getField(event, "src_port"))
    dst.ip = getField(event, "dest_ip")
    dst.port = toNumber(getField(event, "dest_port"))
    src.mac = getField(event, "ether.src_mac") or firstValue(getField(event, "ether.src_macs"))
    dst.mac = getField(event, "ether.dest_mac") or firstValue(getField(event, "ether.dest_macs"))
    local vlan = firstValue(getField(event, "vlan"))
    if vlan ~= nil then
        src.vlan_uid = tostring(vlan)
        dst.vlan_uid = tostring(vlan)
    end
    local iface = getField(event, "in_iface")
    if iface ~= nil then src.interface_name = iface end

    -- EVE carries no locality flags
    local conn = {direction_id = 0, direction = "Unknown"}
    local proto = getField(event, "proto")
    if proto ~= nil then
        local p = string.lower(tostring(proto))
        conn.protocol_name = p
        conn.protocol_num = PROTOCOL_NUMS[p] or toNumber(proto)
    end
    local ipVersion = nil
    if type(src.ip) == "string" then
        if string.find(src.ip, ":", 1, true) then ipVersion = 6 else ipVersion = 4 end
        conn.protocol_ver_id = ipVersion
        conn.protocol_ver = ipVersion == 6 and "Internet Protocol version 6 (IPv6)" or "Internet Protocol version 4 (IPv4)"
    end
    return src, dst, conn
end

function processAlert(event)
    local result = {}
    local alert = getField(event, "alert") or {}

    result.class_uid = CLASS_DETECTION_FINDING
    result.class_name = "Detection Finding"
    result.category_uid = 2
    result.category_name = "Findings"
    result.activity_id = 1
    result.activity_name = "Create"
    result.type_uid = CLASS_DETECTION_FINDING * 100 + 1
    result.type_name = "Detection Finding: Create"

    local sev = SEVERITY_MAP[toNumber(alert.severity) or 0]
    result.severity_id = sev and sev[1] or 1
    result.severity = sev and sev[2] or "Informational"
    result.status_id = 1
    result.status = "New"

    local timeMs = toEpochMs(getField(event, "timestamp"))
    result.time = timeMs or (os.time() * 1000)

    local src, dst, conn = buildCommon(event, result, "eve")

    -- What the engine did with the matching packet. action and disposition
    -- belong to the security_control profile, so the event declares it.
    local action = alert.action
    if action == "blocked" then
        result.action_id, result.action = 2, "Denied"
        result.disposition_id, result.disposition = 2, "Blocked"
    elseif action == "allowed" then
        result.action_id, result.action = 1, "Allowed"
        result.disposition_id, result.disposition = 1, "Allowed"
    end
    if result.action_id ~= nil then
        setNestedField(result, "metadata.profiles", {"security_control"})
    end

    -- Finding and the rule that produced it
    local sid = toNumber(alert.signature_id)
    local gid = toNumber(alert.gid) or 1
    local rev = toNumber(alert.rev)
    local flowId = toNumber(getField(event, "flow_id"))
    local finding = {
        title = alert.signature or ("Suricata alert " .. tostring(sid)),
        desc = alert.category,
        uid = string.format("%.0f:%d:%s:%s", flowId or 0, gid, tostring(sid), tostring(timeMs)),
        created_time = timeMs,
        types = alert.category and {alert.category} or nil,
        data_sources = {"Suricata EVE"},
        analytic = {
            uid = sid and string.format("%d:%d", gid, sid) or nil,
            name = alert.signature,
            category = alert.category,
            version = rev and tostring(rev) or nil,
            type_id = 1,
            type = "Rule",
        },
    }
    -- ET/ETPro rule metadata carries MITRE ATT&CK ids as arrays
    local md = alert.metadata
    if type(md) == "table" then
        local techIds = md.mitre_technique_id
        if type(techIds) == "table" and #techIds > 0 then
            local attacks = {}
            for i, tid in ipairs(techIds) do
                local atk = {technique = {uid = tid}}
                if type(md.mitre_technique_name) == "table" and md.mitre_technique_name[i] then
                    atk.technique.name = string.gsub(md.mitre_technique_name[i], "_", " ")
                end
                if type(md.mitre_tactic_id) == "table" and md.mitre_tactic_id[i] then
                    atk.tactic = {uid = md.mitre_tactic_id[i]}
                    if type(md.mitre_tactic_name) == "table" and md.mitre_tactic_name[i] then
                        atk.tactic.name = string.gsub(md.mitre_tactic_name[i], "_", " ")
                    end
                end
                table.insert(attacks, atk)
            end
            finding.attacks = attacks
        end
    end
    result.finding_info = finding

    -- The matching packet's 5-tuple, as evidence
    result.evidences = {{src_endpoint = src, dst_endpoint = dst, connection_info = conn}}

    local observables = {}
    addObservable(observables, "evidences[0].src_endpoint.ip", 2, "IP Address", src.ip)
    addObservable(observables, "evidences[0].dst_endpoint.ip", 2, "IP Address", dst.ip)
    if #observables > 0 then result.observables = observables end

    -- rule fields not mapped above stay visible
    local alertRest = {}
    for k, v in pairs(alert) do
        if k ~= "signature" and k ~= "signature_id" and k ~= "gid" and k ~= "rev"
            and k ~= "category" and k ~= "severity" and k ~= "action" then
            alertRest[k] = v
        end
    end
    if next(alertRest) ~= nil then setNestedField(result, "unmapped.alert", alertRest) end

    copyUnmappedFields(event, {
        timestamp = true, event_type = true, flow_id = true, src_ip = true, src_port = true,
        dest_ip = true, dest_port = true, proto = true, alert = true,
        host = true, in_iface = true, ether = true,
    }, result)
    return result
end

function processFlow(event)
    local result = {}
    local flow = getField(event, "flow") or {}

    local state = flow.state
    local activityId = (state and FLOW_STATE_MAP[state]) or 6
    if type(state) == "string" and FLOW_STATE_MAP[state] == nil then activityId = 99 end
    -- TCP: refine with the flags each side sent
    local tsFlags = tonumber(getField(event, "tcp.tcp_flags_ts") or "", 16)
    local tcFlags = tonumber(getField(event, "tcp.tcp_flags_tc") or "", 16)
    if tsFlags or tcFlags then
        if hasFlag(tcFlags, 0x04) and not hasFlag(tsFlags, 0x10) then
            activityId = 5 -- server answered the SYN with a RST: refused
        elseif hasFlag(tsFlags, 0x04) or hasFlag(tcFlags, 0x04) then
            activityId = 3 -- reset
        elseif state == "new" and (toNumber(flow.pkts_toclient) or 0) == 0 then
            activityId = 4 -- SYN never answered: failed
        end
    end

    result.class_uid = CLASS_NETWORK_ACTIVITY
    result.class_name = "Network Activity"
    result.category_uid = 4
    result.category_name = "Network Activity"
    result.activity_id = activityId
    result.activity_name = NETWORK_ACTIVITY_NAMES[activityId]
    result.type_uid = CLASS_NETWORK_ACTIVITY * 100 + activityId
    result.type_name = "Network Activity: " .. NETWORK_ACTIVITY_NAMES[activityId]
    result.severity_id = 1
    result.severity = "Informational"

    local startMs = toEpochMs(flow.start)
    local endMs = toEpochMs(flow["end"])
    result.time = startMs or toEpochMs(getField(event, "timestamp")) or (os.time() * 1000)
    result.start_time = startMs
    result.end_time = endMs
    if startMs and endMs then result.duration = endMs - startMs end

    local src, dst, conn = buildCommon(event, result, "eve")
    local flowId = toNumber(getField(event, "flow_id"))
    if flowId then setNestedField(result, "metadata.uid", string.format("%.0f", flowId)) end

    local tcpFlags = getField(event, "tcp.tcp_flags")
    if type(tcpFlags) == "string" and tcpFlags ~= "" then
        conn.tcp_flags = tonumber(tcpFlags, 16)
    end
    result.src_endpoint = src
    result.dst_endpoint = dst
    result.connection_info = conn
    local appProto = getField(event, "app_proto")
    if appProto ~= nil and appProto ~= "failed" then result.app_name = appProto end

    if state ~= nil then result.status_code = state end
    if flow.reason ~= nil then result.status_detail = "flow ended: " .. tostring(flow.reason) end

    -- client (to_server) is src, so to_server counts are "out"
    local bOut, bIn = toNumber(flow.bytes_toserver), toNumber(flow.bytes_toclient)
    local pOut, pIn = toNumber(flow.pkts_toserver), toNumber(flow.pkts_toclient)
    setNestedField(result, "traffic.bytes_out", bOut)
    setNestedField(result, "traffic.bytes_in", bIn)
    setNestedField(result, "traffic.packets_out", pOut)
    setNestedField(result, "traffic.packets_in", pIn)
    if bOut or bIn then setNestedField(result, "traffic.bytes", (bOut or 0) + (bIn or 0)) end
    if pOut or pIn then setNestedField(result, "traffic.packets", (pOut or 0) + (pIn or 0)) end

    local observables = {}
    addObservable(observables, "src_endpoint.ip", 2, "IP Address", src.ip)
    addObservable(observables, "dst_endpoint.ip", 2, "IP Address", dst.ip)
    if #observables > 0 then result.observables = observables end

    -- flow fields not mapped above stay visible
    local flowRest = {}
    for k, v in pairs(flow) do
        if k ~= "start" and k ~= "end" and k ~= "state" and k ~= "reason"
            and k ~= "bytes_toserver" and k ~= "bytes_toclient"
            and k ~= "pkts_toserver" and k ~= "pkts_toclient" then
            flowRest[k] = v
        end
    end
    if next(flowRest) ~= nil then setNestedField(result, "unmapped.flow", flowRest) end

    copyUnmappedFields(event, {
        timestamp = true, event_type = true, flow_id = true, src_ip = true, src_port = true,
        dest_ip = true, dest_port = true, proto = true, flow = true, app_proto = true,
        host = true, in_iface = true, ether = true,
    }, result)
    return result
end

function processEvent(event)
    if type(event) ~= "table" then return event end
    local eventType = getField(event, "event_type")
    if eventType == "alert" then return processAlert(event) end
    if eventType == "flow" then return processFlow(event) end
    return event -- other EVE types pass through untouched
end
