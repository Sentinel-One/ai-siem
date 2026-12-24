"""Run one allowlisted skill script inside a Python audit-hook sandbox.

Started by s1-secops-mcp/http/lib/script-runner.js as:

    python3 -I -B -X utf8 sandbox_boot.py <script.py> [args...]

with the policy in environment variables (see script-runner.js). The script runs as it
would from a shell (`python3 <script.py> args`), with these limits:

  * no network: every socket operation is refused;
  * no other programs: only another allowlisted script, started with this same
    interpreter, which runs inside this sandbox too;
  * no native code loading (ctypes);
  * files: writes only inside the work folder; reads only from the work folder, the
    skills, the Python installation and a few system files;
  * CPU time, file size and (on Linux) memory limits.

The scripts are vetted, unchanged skill code and the caller controls only their
arguments and input files. The audit hook is a second line of defence against a script
being steered, through its arguments, outside its work folder: it is not meant to contain
hostile code, which never runs here.
"""
import os
import sys

BOOT = os.path.realpath(__file__)
PY = os.path.realpath(sys.executable)


def _paths(name):
    return [os.path.realpath(p) for p in os.environ.get(name, "").split(os.pathsep) if p]


WORKDIR = os.path.realpath(os.environ["S1_SANDBOX_WORKDIR"])
SCRIPTS = set(_paths("S1_SANDBOX_SCRIPTS"))
EXTRA_PATH = _paths("S1_SANDBOX_EXTRA_PATH")
READ_ROOTS = [WORKDIR] + _paths("S1_SANDBOX_READ_ROOTS") + EXTRA_PATH + sorted({os.path.dirname(p) for p in SCRIPTS}) + [
    os.path.realpath(p) for p in {sys.prefix, sys.base_prefix, sys.exec_prefix, sys.base_exec_prefix}
] + [os.path.realpath(p) for p in sys.path if p and os.path.isdir(p)]
READ_FILES = {"/dev/null", "/dev/urandom", "/dev/random", "/etc/localtime", "/etc/timezone",
              "/proc/cpuinfo", "/proc/meminfo", "/etc/mime.types"}
READ_PREFIXES = ["/usr/share/zoneinfo", "/sys/devices/system/cpu", "/sys/fs/cgroup"]
CHILD_PREFIX = [PY, "-I", "-B", "-X", "utf8", BOOT]
# Where installed Python code lives: the only place a native library may be loaded from.
PY_ROOTS = EXTRA_PATH + [os.path.realpath(p) for p in {sys.prefix, sys.base_prefix, sys.exec_prefix, sys.base_exec_prefix}]


def _real(p):
    if isinstance(p, int):
        return None
    p = os.fsdecode(os.fspath(p))
    return os.path.realpath(os.path.join(os.getcwd(), p) if not os.path.isabs(p) else p)


def _inside(path, roots):
    return any(path == r or path.startswith(r + os.sep) for r in roots)


def _can_read(path):
    return (path in READ_FILES or _inside(path, READ_ROOTS)
            or any(path == p or path.startswith(p + os.sep) for p in READ_PREFIXES))


def _child_ok(argv):
    """An allowed child: this interpreter, this bootstrap, an allowlisted script."""
    try:
        argv = [os.fsdecode(a) for a in argv]
    except TypeError:
        return False
    n = len(CHILD_PREFIX)
    return (len(argv) > n and [os.path.realpath(argv[0])] + argv[1:n] == CHILD_PREFIX
            and os.path.realpath(argv[n]) in SCRIPTS)


WRITE_EVENTS = {"os.remove", "os.rmdir", "os.mkdir", "os.chmod", "os.chown", "os.truncate",
                "os.utime", "os.link", "os.symlink", "os.rename", "shutil.rmtree", "shutil.move",
                "shutil.copyfile", "shutil.copymode", "shutil.copystat", "shutil.chown",
                "os.lchmod", "os.lchown", "os.chflags", "os.lchflags", "os.setxattr", "os.removexattr"}
TWO_PATH = {"os.rename", "os.link", "os.symlink", "shutil.move", "shutil.copyfile",
            "shutil.copymode", "shutil.copystat"}
# Libraries such as numpy import ctypes and open the process's own handle, which is allowed,
# as is a native library shipped inside the Python installation. Looking up or calling a
# foreign function is not: that is what reaching libc's system() through ctypes would need.
# The skill scripts themselves never import ctypes (scripts/audit_scripts.py enforces it).
BLOCKED = {"os.system", "os.exec", "os.spawn", "os.fork", "os.forkpty", "os.startfile",
           "os.kill", "os.killpg", "pty.spawn", "ctypes.dlsym", "ctypes.dlsym/handle",
           "ctypes.call_function", "webbrowser.open", "sys.remote_exec",
           "cpython.remote_debugger_script"}


def _deny(what):
    raise PermissionError(f"Not allowed in the skill script sandbox: {what}")


def _hook(event, args):
    if event == "open":
        path, mode, flags = args[0], args[1], args[2]
        real = _real(path)
        if real is None:
            return
        writing = (mode is not None and any(c in str(mode) for c in "wax+")) or (
            mode is None and flags & (os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_TRUNC | os.O_APPEND))
        if writing:
            if not _inside(real, [WORKDIR]):
                _deny(f"writing {path}")
        elif not _can_read(real):
            _deny(f"reading {path}")
    elif event in ("os.listdir", "os.scandir", "glob.glob", "os.chdir"):
        if args and args[0] is not None:
            real = _real(args[0]) if not isinstance(args[0], int) else None
            if real is not None and not _can_read(real):
                _deny(f"listing {args[0]}")
    elif event in WRITE_EVENTS:
        targets = list(args[:2]) if event in TWO_PATH else list(args[:1])
        for i, t in enumerate(targets):
            if t is None or isinstance(t, int):
                continue
            real = _real(t)
            if event in TWO_PATH and i == 0 and event in ("shutil.copyfile", "shutil.copymode", "shutil.copystat"):
                if not _can_read(real):
                    _deny(f"{event} from {t}")
            elif not _inside(real, [WORKDIR]):
                _deny(f"{event} {t}")
    elif event.startswith("socket.") or event in ("urllib.Request", "http.client.connect", "ftplib.connect",
                                                  "smtplib.connect", "imaplib.open", "poplib.connect",
                                                  "nntplib.connect", "telnetlib.Telnet.open"):
        _deny("network access")
    elif event == "subprocess.Popen":
        argv = args[1]
        if isinstance(argv, (str, bytes)) or not _child_ok(list(argv)):
            _deny("starting another program")
    elif event == "os.posix_spawn":
        if not _child_ok(list(args[1])):
            _deny("starting another program")
    elif event == "ctypes.dlopen":
        name = args[0]
        if name is not None:
            real = _real(name) if os.sep in os.fsdecode(name) else None
            if real is None or not _inside(real, PY_ROOTS):
                _deny(f"loading native library {name}")
    elif event in BLOCKED or event.startswith("os.exec") or event.startswith("os.spawn"):
        _deny(event)


def _route_children():
    """Make `subprocess.run([sys.executable, 'other.py', ...])` start the other script
    through this bootstrap, so the child is sandboxed too."""
    import subprocess

    real_popen = subprocess.Popen

    class Popen(real_popen):
        def __init__(self, args, *a, **kw):
            if (isinstance(args, (list, tuple)) and len(args) >= 2
                    and os.path.realpath(os.fsdecode(args[0])) in (PY, os.path.realpath(sys.executable))
                    and os.fsdecode(args[1]).endswith(".py")):
                args = CHILD_PREFIX + [os.fsdecode(a) for a in args[1:]]
            super().__init__(args, *a, **kw)

    subprocess.Popen = Popen


def _limits():
    try:
        import resource
    except ImportError:
        return
    cpu = int(os.environ.get("S1_SANDBOX_CPU_SECONDS", "120"))
    wanted = [(resource.RLIMIT_CPU, cpu), (resource.RLIMIT_FSIZE, 64 * 1024 * 1024)]
    if sys.platform.startswith("linux"):
        wanted.append((resource.RLIMIT_AS, int(os.environ.get("S1_SANDBOX_MEMORY_MB", "2048")) * 1024 * 1024))
    for res, val in wanted:
        try:
            soft, hard = resource.getrlimit(res)
            cap = val if hard == resource.RLIM_INFINITY else min(val, hard)
            resource.setrlimit(res, (cap, hard))
        except (ValueError, OSError):
            pass


def main():
    if len(sys.argv) < 2:
        sys.exit("usage: sandbox_boot.py <script.py> [args...]")
    script = os.path.realpath(sys.argv[1])
    if script not in SCRIPTS:
        sys.exit(f"Not an allowlisted skill script: {sys.argv[1]}")
    sys.dont_write_bytecode = True
    for p in reversed(EXTRA_PATH):
        sys.path.insert(0, p)
    sys.path.insert(0, os.path.dirname(script))   # as `python3 script.py` would
    sys.argv = [script] + sys.argv[2:]
    os.chdir(WORKDIR)
    _limits()
    _route_children()
    import runpy
    sys.addaudithook(_hook)
    runpy.run_path(script, run_name="__main__")


if __name__ == "__main__":
    main()
