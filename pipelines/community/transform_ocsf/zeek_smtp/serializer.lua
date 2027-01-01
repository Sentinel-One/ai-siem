-- Zeek smtp.log (JSON) to OCSF Email Activity
-- OCSF 1.3.0 | Class: Email Activity (4009) | Category: Network Activity (4)
--
-- Input: one Zeek smtp.log record as written by Zeek's JSON log writer
-- (LogAscii::use_json=T) or by Corelight sensors. Field names follow
-- SMTP::Info:
--   https://docs.zeek.org/en/master/scripts/base/protocols/smtp/main.zeek.html
--
-- Handles flat dotted keys (event["id.orig_h"]) and nested tables
-- (event.id.orig_h), plus epoch-seconds and ISO 8601 timestamps emitted as
-- UTC epoch milliseconds without os.time() table conversion.
--
-- Maps to activity_id = 1 (Send, type_uid = 400901) with direction_id = 0
-- (Unknown), because Zeek smtp.log logs SMTP message transfers without local
-- directionality; the ocsf/examples dossier lists 400903, which is Scan in
-- OCSF 1.3.0. OCSF 1.3.0 email_activity has no connection_info attribute, and
-- email.message_uid is a string (not an integer). Display names in `from` and
-- `to` headers are stripped to bare addresses for OCSF email_t compliance;
-- raw headers that differ from the extracted addresses are kept in
-- unmapped.raw_from / unmapped.raw_to.
--
-- Records that do not look like smtp.log (none of mailfrom, rcptto, from, to,
-- subject, msg_id, helo, last_reply, trans_depth) are returned unchanged.

local CLASS_UID = 4009
local CATEGORY_UID = 4
local CLASS_NAME = "Email Activity"
local CATEGORY_NAME = "Network Activity"
local OCSF_VERSION = "1.3.0"
local ACTIVITY_ID = 1
local ACTIVITY_NAME = "Send"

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

function trimStr(s)
    return (s:gsub("^%s+", ""):gsub("%s+$", ""))
end

-- Extract bare address from RFC 5322 mailbox string (e.g. "Name <a@b>" -> "a@b").
-- Returns addr, changed (true when raw differed from extracted addr).
function extractEmailAddress(raw)
    local s = toStringVal(raw)
    if not s then return nil, false end
    local trimmed = trimStr(s)
    local inside = trimmed:match("<([^<>]+)>")
    if inside then
        local addr = trimStr(inside)
        if addr ~= "" then return addr, (trimmed ~= addr) end
    end
    return trimmed, false
end

-- Split comma-separated RFC 5322 address list while ignoring commas in quotes.
function splitHeaderAddresses(raw)
    if type(raw) ~= "string" then return nil end
    local parts = {}
    local buf = {}
    local inQuotes = false
    local escaped = false
    for i = 1, #raw do
        local c = raw:sub(i, i)
        if escaped then
            buf[#buf + 1] = c
            escaped = false
        elseif c == "\\" and inQuotes then
            buf[#buf + 1] = c
            escaped = true
        elseif c == '"' then
            buf[#buf + 1] = c
            inQuotes = not inQuotes
        elseif c == "," and not inQuotes then
            local item = trimStr(table.concat(buf))
            if item ~= "" then table.insert(parts, item) end
            buf = {}
        else
            buf[#buf + 1] = c
        end
    end
    local last = trimStr(table.concat(buf))
    if last ~= "" then table.insert(parts, last) end
    if #parts > 0 then return parts end
    return nil
end

function extractEmailList(raw)
    local items = toStringArray(raw)
    if not items then return nil, nil, false end
    local addrs = {}
    local rawItems = {}
    local changed = false
    for _, item in ipairs(items) do
        local split = splitHeaderAddresses(item)
        if split then
            for _, entry in ipairs(split) do
                table.insert(rawItems, entry)
                local addr, didChange = extractEmailAddress(entry)
                if addr then
                    table.insert(addrs, addr)
                    if didChange then changed = true end
                end
            end
        end
    end
    if #addrs == 0 then return nil, nil, false end
    return addrs, rawItems, changed
end

function toStringArray(v)
    if v == nil or v == "" or v == "-" then return nil end
    if type(v) == "string" then return {v} end
    if type(v) == "table" then
        local out = {}
        for _, item in ipairs(v) do
            local s = toStringVal(item)
            if s then table.insert(out, s) end
        end
        if #out > 0 then return out end
    end
    return nil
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
    ["id.resp_h"] = true, ["id.resp_p"] = true, mailfrom = true,
    rcptto = true, from = true, to = true, cc = true, reply_to = true,
    subject = true, msg_id = true, helo = true, last_reply = true,
    x_originating_ip = true,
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
    local mailfrom = toStringVal(getField(event, "mailfrom"))
    local rcptto = toStringArray(getField(event, "rcptto"))
    local fromHeaderRaw = toStringVal(getField(event, "from"))
    local fromHeader, fromChanged = extractEmailAddress(fromHeaderRaw)
    local toHeaderRaw = getField(event, "to")
    local toHeader, toRawList, toChanged = extractEmailList(toHeaderRaw)
    local subject = toStringVal(getField(event, "subject"))
    local msgId = toStringVal(getField(event, "msg_id"))
    local helo = toStringVal(getField(event, "helo"))
    local lastReply = toStringVal(getField(event, "last_reply"))
    local transDepth = toNumber(getField(event, "trans_depth"))
    if mailfrom == nil and rcptto == nil and fromHeader == nil
        and toHeader == nil and subject == nil and msgId == nil
        and helo == nil and lastReply == nil and transDepth == nil then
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
    result.direction_id = 0
    result.direction = "Unknown"

    -- Times (UTC epoch milliseconds)
    local startMs = toEpochMs(getField(event, "ts"))
    result.time = startMs or (os.time() * 1000)
    result.start_time = startMs

    -- Metadata
    setNestedField(result, "metadata.version", OCSF_VERSION)
    setNestedField(result, "metadata.product.name", "Zeek")
    setNestedField(result, "metadata.product.vendor_name", "Zeek")
    setNestedField(result, "metadata.log_name", getField(event, "_path") or "smtp")
    setNestedField(result, "metadata.uid", toStringVal(getField(event, "uid")))
    setNestedField(result, "metadata.logged_time",
        toEpochMs(getField(event, "_write_ts")))
    local systemName = toStringVal(getField(event, "_system_name"))
    if systemName then
        setNestedField(result, "metadata.loggers", {{name = systemName}})
    end

    -- Endpoints (email_activity has no connection_info attribute in OCSF 1.3.0)
    local origH = toStringVal(getField(event, "id.orig_h"))
    local respH = toStringVal(getField(event, "id.resp_h"))
    setNestedField(result, "src_endpoint.ip", origH)
    setNestedField(result, "src_endpoint.port", toNumber(getField(event, "id.orig_p")))
    setNestedField(result, "dst_endpoint.ip", respH)
    setNestedField(result, "dst_endpoint.port", toNumber(getField(event, "id.resp_p")))

    -- SMTP hello and reply status
    setNestedField(result, "smtp_hello", helo)
    setNestedField(result, "status_detail", lastReply)
    if lastReply then
        local code = lastReply:match("^(%d%d%d)")
        if code then
            result.status_code = code
            local num = tonumber(code)
            if num >= 200 and num < 400 then
                result.status_id = 1
                result.status = "Success"
            elseif num >= 400 and num < 600 then
                result.status_id = 2
                result.status = "Failure"
            end
        end
    end

    -- Email object (required in OCSF 1.3.0 Email Activity)
    result.email = {}
    setNestedField(result, "email.from", fromHeader)
    setNestedField(result, "email.to", toHeader)
    if fromChanged then setNestedField(result, "unmapped.raw_from", fromHeaderRaw) end
    if toChanged then setNestedField(result, "unmapped.raw_to", toRawList) end
    setNestedField(result, "email.smtp_from", mailfrom)
    setNestedField(result, "email.smtp_to", rcptto)
    setNestedField(result, "email.cc", toStringArray(getField(event, "cc")))
    setNestedField(result, "email.reply_to", toStringVal(getField(event, "reply_to")))
    setNestedField(result, "email.subject", subject)
    setNestedField(result, "email.message_uid", msgId)
    setNestedField(result, "email.x_originating_ip",
        toStringArray(getField(event, "x_originating_ip")))

    -- Observables
    local observables = {}
    addObservable(observables, "src_endpoint.ip", 2, "IP Address", origH)
    addObservable(observables, "dst_endpoint.ip", 2, "IP Address", respH)
    addObservable(observables, "email.from", 5, "Email Address", fromHeader)
    addObservable(observables, "email.smtp_from", 5, "Email Address", mailfrom)
    if toHeader then
        for _, addr in ipairs(toHeader) do
            addObservable(observables, "email.to", 5, "Email Address", addr)
        end
    end
    if rcptto then
        for _, addr in ipairs(rcptto) do
            addObservable(observables, "email.smtp_to", 5, "Email Address", addr)
        end
    end
    if #observables > 0 then result.observables = observables end

    copyUnmappedFields(event, result)
    return result
end
