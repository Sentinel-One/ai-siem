"""Field names, bounded collection queries and evidence masking for SentinelOne EDR."""

import json
import re

COMMON = ["event.time", "event.type", "event.id", "agent.uuid", "endpoint.name"]
SRC = [
    "src.process.pid", "src.process.name", "src.process.cmdline", "src.process.user",
    "src.process.image.path", "src.process.storyline.id", "src.process.uid",
    "src.process.integrityLevel", "src.process.parent.name", "src.process.parent.pid",
]
PROC = COMMON + SRC + [
    "tgt.process.pid", "tgt.process.name", "tgt.process.cmdline", "tgt.process.user",
    "tgt.process.image.path", "tgt.process.image.sha1", "tgt.process.storyline.id",
    "tgt.process.uid", "tgt.process.integrityLevel", "tgt.process.sessionId",
    "tgt.process.signedStatus", "tgt.process.publisher",
]
FILE = COMMON + SRC + [
    "tgt.file.path", "tgt.file.oldPath", "tgt.file.size", "tgt.file.sha1", "tgt.file.sha256",
    "tgt.file.extension", "tgt.file.isExecutable",
]
NET = COMMON + SRC + [
    "event.network.direction", "event.network.connectionStatus", "event.network.protocolName",
    "src.ip.address", "src.port.number", "dst.ip.address", "dst.port.number",
]
LOGIN = COMMON + [
    "event.login.userName", "event.login.loginIsSuccessful", "event.login.type",
    "event.login.failureReason", "event.login.isAdministratorEquivalent",
    "event.login.tgt.domainName", "src.endpoint.ip.address", "src.process.name", "src.process.pid",
]
DNS = COMMON + SRC + ["event.dns.request", "event.dns.response"]
SCRIPT = COMMON + SRC + [
    "cmdScript.applicationName", "cmdScript.content", "cmdScript.sha256",
    "cmdScript.isComplete", "cmdScript.originalSize",
]
REG = COMMON + SRC + ["registry.keyPath", "registry.value", "registry.valueType"]
IND = COMMON + SRC + ["indicator.name", "indicator.category", "indicator.description", "indicator.metadata"]
TASK = COMMON + SRC + ["task.name", "task.path"]
HTTP = COMMON + SRC + ["url.address", "event.url.action", "dst.ip.address", "dst.port.number"]
XPROC = COMMON + SRC + [
    "tgt.process.pid", "tgt.process.name", "tgt.process.cmdline", "tgt.process.image.path",
    "tgt.process.storyline.id",
]
FIELDS = {
    "COMMON": COMMON, "SRC": SRC, "PROC": PROC, "FILE": FILE, "NET": NET, "LOGIN": LOGIN,
    "DNS": DNS, "SCRIPT": SCRIPT, "REG": REG, "IND": IND, "TASK": TASK, "HTTP": HTTP, "XPROC": XPROC,
}


def cols(*families):
    """Return the union of the requested projections in their original order."""
    return list(dict.fromkeys(field for family in families for field in FIELDS[family]))


def quote_list(items):
    """Quote S1QL string literals, including Windows paths and names containing apostrophes."""
    values = []
    for item in items:
        value = str(item)
        if not value or any(ord(char) < 32 for char in value):
            raise ValueError("A query literal is empty or contains a control character")
        values.append("'" + value.replace("\\", "\\\\").replace("'", "\\'") + "'")
    if not values:
        raise ValueError("A query needs at least one value for its filter")
    return ", ".join(values)


TOOLS = [
    "cmd.exe", "powershell.exe", "pwsh.exe", "certutil.exe", "curl.exe", "bitsadmin.exe", "mshta.exe",
    "rundll32.exe", "regsvr32.exe", "wscript.exe", "cscript.exe", "net.exe", "net1.exe", "reg.exe",
    "findstr.exe", "appcmd.exe", "whoami.exe", "vbc.exe", "csc.exe", "msbuild.exe", "installutil.exe",
    "wmic.exe", "schtasks.exe", "sc.exe", "nltest.exe", "tasklist.exe", "systeminfo.exe", "ipconfig.exe",
    "quser.exe", "query.exe", "ntdsutil.exe", "vssadmin.exe", "wevtutil.exe", "bash", "sh", "python",
    "python3", "perl", "wget", "curl", "nc", "ncat", "dash", "zsh", "ksh", "busybox", "socat", "node", "ruby",
    "php", "base64", "openssl", "crontab", "systemctl", "osascript",
]
RISKY_EXT = [
    "aspx", "ashx", "asmx", "asp", "cshtml", "vbhtml", "jsp", "jspx", "php", "exe", "dll", "ps1",
    "psm1", "bat", "cmd", "vbs", "js", "hta", "sh", "py", "zip", "rar", "7z", "dmp", "so", "elf", "pl", "rb",
    "service", "timer", "plist",
]
# Linux and macOS persistence and staging locations. Their files often have no telling extension.
PERSIST_PATHS = [
    "/etc/cron", "/var/spool/cron", "/etc/systemd/", "/lib/systemd/system/", "/.config/systemd/", "/etc/init.d/",
    "/etc/rc.local", "/etc/ld.so.preload", "/authorized_keys", "/etc/sudoers", "/etc/profile", "/.bashrc",
    "/.bash_profile", "/.zshrc", "/etc/passwd", "/etc/shadow", "/dev/shm/", "/LaunchAgents/", "/LaunchDaemons/",
]
PERSIST_KEYS = [
    r"CurrentVersion\Run", "Winlogon", "Image File Execution Options", "TaskCache", "AppInit",
    r"Control\Lsa", r"SAM\Domains\Account\Users", "Terminal Server", "WDigest", "SecurityProviders",
    r"Policies\System", "Windows Defender", "SentinelOne", "Sentinel", "inetsrv", "W3SVC", "ASP.NET",
]


def groups(app_processes):
    """Return (name, filter, columns) for each lean per-host collection."""
    tools = quote_list(dict.fromkeys([*TOOLS, *app_processes]))
    noisy = quote_list([*app_processes, "System", "ntoskrnl.exe"])
    return [
        ("core", ("event.type in ('Process Creation','Behavioral Indicators','Threat Intelligence Indicators',"
         "'Command Script','Login','Logout','DNS Resolved','DNS Unresolved','Task Register','Task Update',"
         "'Task Start','Task Delete','Task Trigger')"), cols("PROC", "IND", "SCRIPT", "LOGIN", "DNS", "TASK")),
        ("files_f", ("event.type in ('File Creation','File Rename','File Deletion') "
         f"(src.process.name in:anycase ({tools}) OR tgt.file.extension in:anycase ({quote_list(RISKY_EXT)}) "
         f"OR tgt.file.path contains:anycase ({quote_list(PERSIST_PATHS)}))"),
         cols("FILE")),
        ("registry_f", ("event.type in ('Registry Key Create','Registry Value Create','Registry Value Modified',"
         "'Registry Key Delete','Registry Value Delete','Registry Key Rename') "
         f"registry.keyPath contains:anycase({quote_list(PERSIST_KEYS)})"), cols("REG")),
        ("network_f", f"event.type in ('IP Connect','IP Listen') !(src.process.name in:anycase ({noisy}))",
         cols("NET")),
    ]


def _limit(value):
    if type(value) is not int or value < 1:
        raise ValueError("The row limit must be a positive integer")
    return f" | limit {value}"


def scoping_queries(uuids, app_processes, limit=50000):
    hosts = f"agent.uuid in ({quote_list(uuids)}) "
    app = f"src.process.name in:anycase ({quote_list(app_processes)})"
    span = "n=count(), first=min(event.time), last=max(event.time)"
    queries = {
        "app_children": f"event.type = 'Process Creation' {app} | group {span}, "
                        "users=array_agg_distinct(tgt.process.user, 5), cmds=array_agg_distinct(tgt.process.cmdline, 8) "
                        "by endpoint.name, src.process.name, tgt.process.name",
        "indicators": f"event.type = 'Behavioral Indicators' | group {span}, "
                      "procs=array_agg_distinct(src.process.name, 10) by endpoint.name, indicator.name, indicator.category",
        "app_files": f"event.type in ('File Creation','File Rename','File Modification') {app} "
                     f"tgt.file.extension in:anycase ({quote_list([*RISKY_EXT, 'config'])}) | group {span}, "
                     "paths=array_agg_distinct(tgt.file.path, 10) by endpoint.name, event.type, tgt.file.extension",
        "app_net_out": f"event.type = 'IP Connect' {app} event.network.direction = 'OUTGOING' "
                       f"| let private_ip = net_rfc1918(dst.ip.address) | filter private_ip = false | group {span} "
                       "by endpoint.name, dst.ip.address, dst.port.number",
        "logins": "event.type = 'Login' | group n=count(), ok=count(event.login.loginIsSuccessful = true), "
                  "users=array_agg_distinct(event.login.userName, 25), srcs=array_agg_distinct(src.endpoint.ip.address, 25) "
                  "by endpoint.name, event.login.type",
    }
    return {name: hosts + query + " | sort -n" + _limit(limit) for name, query in queries.items()}


def host_query(uuid, predicate, columns, limit):
    return (f"agent.uuid = {quote_list([uuid])} {predicate} | columns {', '.join(columns)}"
            " | sort -event.time" + _limit(limit))


def storyline_query(uuid, sid, limit=10000):
    value = quote_list([sid])
    return host_query(uuid, f"(src.process.storyline.id = {value} OR tgt.process.storyline.id = {value})",
                      cols("PROC", "FILE", "NET", "DNS", "SCRIPT", "REG", "IND", "TASK", "XPROC", "HTTP", "LOGIN"), limit)


def inbound_query(uuid, limit=5000):
    return host_query(uuid, "event.type in ('IP Connect','IP Listen') event.network.direction = 'INCOMING'",
                      cols("NET"), limit)


_FORBIDDEN = re.compile(r"\b(savelookup|deletelookup|putfile|addconfigfile|deleteconfigfile|mutation|nolimit)\b", re.IGNORECASE)


def check_query(q):
    """Apply the same conservative read-only guard at planning and ingestion."""
    if not isinstance(q, str) or not q.strip():
        raise ValueError("Empty PowerQuery")
    match = _FORBIDDEN.search(q)
    if match:
        raise PermissionError(f"Refused collection command {match.group(1)!r}")


MASK = "<REDACTED>"
# Commonly encountered in process command lines, headers, configuration and URL parameters.
_SECRET = (r"(?:[a-z0-9_.-]*(?:password|passwd|passphrase|pwd|token)|[a-z0-9_.-]*secret"
           r"(?:[_.-]?(?:access[_.-]?)?key)?|(?:api|account|access|subscription|private|shared[_.-]?access)[_.-]?key"
           r"|sharedaccesssignature|connection[ _.-]?strings?)")
_QUOTED = r"""(?:\\"[^\n]*?(?:\\"|$)|\\'[^\n]*?(?:\\'|$)|"(?:\\.|""|[^"\\])*(?:"|$)|'(?:\\.|''|[^'\\])*(?:'|$)|\{(?:}}|[^}])*(?:}|$))"""
_VALUE = rf"""(?:{_QUOTED}|[^\s;&,"'<>]+)"""
_ASSIGNMENT = re.compile(r"""(?i)(?P<prefix>(?<![a-z0-9_.-])(?:x[-_])?""" + _SECRET
                         + r"""["']?\]?\s*[:=]\s*)""" + _VALUE)
_OPTION = re.compile(r"(?i)(?P<prefix>(?<!\S)(?:--?" + _SECRET + r"|/password)(?:[:=]|\s+))" + _VALUE)
# A bare -p is a port, a parents flag or a prompt option for most tools (ssh -p 22, mkdir -p,
# agetty -o -p), so it is masked only with a quoted value or for tools whose -p takes a password.
_QUOTED_P = re.compile(r"(?P<prefix>(?<!\S)-p\s*)(?=[\"'])" + _QUOTED)
_TOOL_PASSWORD = re.compile(
    r"(?i)(?P<prefix>\b(?:"
    r"(?:psexec(?:64)?|paexec|sshpass|winexe)(?:\.exe)?\b[^\n|;]*?(?<!\S)-p\s+"
    r"|(?:7z|7za|7zr|rar|unrar|winrar)(?:\.exe)?\b[^\n|;]*?(?<!\S)-p(?=\S)"
    r"|(?:zip|unzip)(?:\.exe)?\b[^\n|;]*?(?<!\S)(?-i:-P)\s+"
    r"|[wx]freerdp(?:\.exe)?\b[^\n|;]*?(?<!\S)/p:"
    r"))(?![-/])" + _VALUE)
_NET_USER = re.compile(r"""(?i)(?P<prefix>\bnet1?(?:\.exe)?\s+user\s+(?:"[^"\n]+"|[^\s/"]+)\s+)(?![/*])""" + _VALUE)
_AWS_ACCESS_KEY = re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")
_URL_USERINFO = re.compile(r"""(?i)([a-z][a-z0-9+.-]*://)[^/?#\s"'<>]+@""")
_URL_SIGNATURE = re.compile(r"""(?i)([?&](?:sig|signature|x-amz-signature|x-goog-signature)=)[^&#\s"'<>]+""")
# user:password after a long user option, or after curl's -u / -U. A short -u is a user name,
# a UDP flag or a user agent for most other tools (dnsmasq -u, psexec -u, wget -U, nsenter -U).
_USER_PASS = re.compile(r"""(?P<prefix>(?:(?<!\S)(?i:--user|--proxy-user|--http-user)"""
                        r"""|(?i:\bcurl(?:\.exe)?)\b[^\n|;]*?(?<!\S)(?:-u|-U))(?:\s+|=)["']?[\w.@$\\+-]+:)""" + _VALUE)
_AUTH_HEADER = re.compile(r"""(?i)(?P<prefix>\b(?:proxy-)?authorization["']?\s*[:=]\s*["']?"""
                          r"""(?:(?:basic|bearer|apitoken|token|negotiate|ntlm|digest)\s+)?)""" + _VALUE)
# Outside a header the scheme word is also ordinary prose ("Basic settings", "Bearer token"), so
# the value must look like a credential: a digit, base64/JWT punctuation or mixed case.
_AUTH = re.compile(r"(?i)(?P<prefix>\b(?:basic|bearer|apitoken)\s+)"
                   r"(?=(?-i:[A-Za-z0-9+/=._~-]{8,}))(?=(?-i:[^\s\"']*(?:[0-9+/=_~-]|\.[^\s\"'.,;]|[a-z][A-Z])))" + _VALUE)
_CONNECTION = re.compile(r"(?i)\b(?:server|data source|database|initial catalog|driver|dsn|user id|uid|provider)\s*=")
_CONNECTION_PASSWORD = re.compile(r"(?i)(\b(?:pwd|password)\s*=\s*)(?:" + _QUOTED + r"""|[^;'"<>\r\n]+)""")
_NET_USE = re.compile(r"(?i)(?P<prefix>\bnet(?:\.exe)?\s+use\b[^\n]*?/u(?:ser)?:\S+\s+)(?!/)" + _VALUE)
_MYSQL_PASSWORD = re.compile(r"(?i)(?P<prefix>\b(?:mysql|mysqldump|mysqladmin|mariadb)(?:\.exe)?\b[^\n]*?(?<!\S)-p)(?=[^\s-])" + _VALUE)
_SECURE_STRING = re.compile(r"(?i)(?P<prefix>\bConvertTo-SecureString\s+(?:-String\s+)?)(?=[^\n]*-AsPlainText)" + _VALUE)
_COOKIE = re.compile(r"""(?i)(?P<prefix>(?<![a-z0-9_-])(?:set-)?cookie\s*:\s*)[^\r\n"']+""")
_SECRET_KEY = re.compile(r"(?i)(?:^|[._-])(?:" + _SECRET + r"|(?:proxy[_.-]?)?authorization|(?:set[_.-]?)?cookie)$")


def redact(v):
    """Mask secret-bearing assignments in text and secret-valued keys in structured evidence."""
    if isinstance(v, dict):
        return redact_row(v)
    if isinstance(v, list):
        return [redact(item) for item in v]
    if not isinstance(v, str):
        return v
    if v.lstrip().startswith(("{", "[")):
        try:
            obj = json.loads(v)
        except ValueError:
            pass
        else:
            masked = redact(obj)
            return v if masked == obj else json.dumps(masked, ensure_ascii=False)
    v = _URL_USERINFO.sub(r"\1" + MASK + "@", v)
    v = _URL_SIGNATURE.sub(r"\1" + MASK, v)
    v = _AUTH_HEADER.sub(lambda m: m["prefix"] + MASK, v)
    v = _AUTH.sub(lambda m: m["prefix"] + MASK, v)
    v = _AWS_ACCESS_KEY.sub(MASK, v)
    if ";" in v and _CONNECTION.search(v):
        v = _CONNECTION_PASSWORD.sub(r"\1" + MASK, v)
    for pattern in (_ASSIGNMENT, _OPTION, _QUOTED_P, _TOOL_PASSWORD, _USER_PASS, _NET_USE, _NET_USER,
                    _MYSQL_PASSWORD, _SECURE_STRING, _COOKIE):
        v = pattern.sub(lambda m: m["prefix"] + MASK, v)
    return v


def redact_row(row):
    return {k: MASK if _SECRET_KEY.search(k) else redact(value) for k, value in row.items()}
