#!/usr/bin/env python3
"""Finds out, on a real Mac, which part of the sandbox profile breaks programs.

  python3 -I scripts/sandbox-diagnose.py --app "/Applications/Claude Hardened.app" \
      --report diagnose-report.txt [--crash-dir crash-reports] [--since-file FILE]

It runs small "canary" programs (curl, defaults, zsh, git, python, node...)
with sandbox-exec under the generated profile and under variants of it: each
section left out, each section alone, then each rule of a suspicious section
left out or alone, and with variants of the environment. For every run it
records how the program ended: normal exit, signal (a crash) or time-out.
The section and rule whose removal makes the crashes go away is the culprit.

It also checks how macOS applies network-inbound and network-bind rules to
servers (which addresses a server inside the sandbox can be reached on), and
summarizes the crash reports and sandbox refusals written meanwhile.

Information only: it exits 0 unless it cannot run at all. Needs Claude
Hardened installed and its configuration written (scripts/policy-tests.sh
does that), and nothing else beyond the Python standard library.
"""

import argparse
import datetime
import glob
import json
import os
import platform
import re
import select
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time

SANDBOX_EXEC = os.environ.get("CH_SANDBOX_EXEC", "/usr/bin/sandbox-exec")   # changed only for testing this script
CRASH_CODES = {"TRAP", "ABRT", "SEGV", "BUS", "ILL", "KILL", "T/O"}
SIGNAL_CODES = {4: "ILL", 5: "TRAP", 6: "ABRT", 9: "KILL", 10: "BUS", 11: "SEGV", 15: "TERM"}


# --------------------------------------------------------------- profile parsing

def scan_form(text, i):
    """Returns the end of the parenthesized form that starts at text[i]."""
    depth, n = 0, len(text)
    while i < n:
        c = text[i]
        if c == '"' or (c == "#" and i + 1 < n and text[i + 1] == '"'):
            i += 2 if c == "#" else 1
            while i < n and text[i] != '"':
                i += 2 if text[i] == "\\" else 1
            i += 1
            continue
        if c == ";":
            j = text.find("\n", i)
            i = n if j < 0 else j
            continue
        if c == "(":
            depth += 1
        elif c == ")":
            depth -= 1
            if depth == 0:
                return i + 1
        i += 1
    raise ValueError("unbalanced parentheses in the profile")


def parse_profile(text):
    """Splits a profile into its header forms and its sections of forms.

    Sections start at comment lines like ";; ---- files -----", which the
    profile builder writes."""
    header, sections, current = [], [], None
    i, n = 0, len(text)
    while i < n:
        c = text[i]
        if c.isspace():
            i += 1
        elif c == ";":
            j = text.find("\n", i)
            j = n if j < 0 else j
            m = re.match(r";;\s*----\s+(.*?)\s*-*\s*$", text[i:j])
            if m:
                current = [m.group(1), []]
                sections.append(current)
            i = j
        elif c == "(":
            j = scan_form(text, i)
            (current[1] if current else header).append(text[i:j])
            i = j
        else:
            raise ValueError("unexpected %r at offset %d of the profile" % (c, i))
    return header, sections


def short(form, width=72):
    s = re.sub(r"\s+", " ", form)
    return s if len(s) <= width else s[: width - 3] + "..."


# ---------------------------------------------------------------------- running

class Runner:
    def __init__(self, env, cwd, workdir, budget=1200):
        self.env = env
        self.cwd = cwd
        self.workdir = workdir
        self.count = 0
        self.runs = 0
        self.notes = {}
        self.deadline = time.time() + budget

    def profile_file(self, text):
        self.count += 1
        path = os.path.join(self.workdir, "variant-%04d.sb" % self.count)
        with open(path, "w") as f:
            f.write(text)
        return path

    def run(self, argv, profile=None, env=None, timeout=15):
        """Runs argv (under the profile text, if any); returns a short code."""
        if time.time() > self.deadline:
            return "skip"
        self.runs += 1
        cmd = list(argv)
        if profile is not None:
            cmd = [SANDBOX_EXEC, "-f", self.profile_file(profile)] + cmd
        try:
            p = subprocess.run(cmd, env=env or self.env, cwd=self.cwd, stdin=subprocess.DEVNULL,
                               stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=timeout)
        except subprocess.TimeoutExpired:
            return "T/O"
        except OSError as e:
            return "OSERR%d" % e.errno
        err = p.stderr.decode("utf-8", "replace").strip()
        if p.returncode < 0:
            code = SIGNAL_CODES.get(-p.returncode, "SIG%d" % -p.returncode)
        elif err.startswith("sandbox-exec:"):
            code = "SBX"
        elif p.returncode == 0:
            code = "ok"
        else:
            code = "e%d" % p.returncode
        if code != "ok" and err:
            first = err.splitlines()[0][:160]
            self.notes.setdefault((os.path.basename(argv[0]), code, first), 0)
            self.notes[(os.path.basename(argv[0]), code, first)] += 1
        return code


def is_crash(code):
    return code in CRASH_CODES or code.startswith("SIG")


# -------------------------------------------------------------------- canaries

PY_PREFS = r'''
import ctypes
cf = ctypes.CDLL("/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation")
cf.CFStringCreateWithCString.restype = ctypes.c_void_p
cf.CFStringCreateWithCString.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_uint32]
cf.CFPreferencesCopyAppValue.restype = ctypes.c_void_p
cf.CFPreferencesCopyAppValue.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
key = cf.CFStringCreateWithCString(None, b"AppleLocale", 0x08000100)
anyapp = ctypes.c_void_p.in_dll(cf, "kCFPreferencesAnyApplication")
cf.CFPreferencesCopyAppValue(key, anyapp)
print("ok")
'''

PY_SCPROXY = r'''
import ctypes
sc = ctypes.CDLL("/System/Library/Frameworks/SystemConfiguration.framework/SystemConfiguration")
sc.SCDynamicStoreCopyProxies.restype = ctypes.c_void_p
sc.SCDynamicStoreCopyProxies.argtypes = [ctypes.c_void_p]
sc.SCDynamicStoreCopyProxies(None)
print("ok")
'''

def find_program(name, path_env):
    for d in path_env.split(":"):
        p = os.path.join(d, name)
        if os.path.isfile(p) and os.access(p, os.X_OK):
            return os.path.realpath(p)
    return None


def canaries(loopback_port):
    c = [
        ("curl-ver", "local", ["/usr/bin/curl", "--version"]),
        ("defaults", "local", ["/usr/bin/defaults", "read", "-g", "AppleLocale"]),
        ("sw_vers", "local", ["/usr/bin/sw_vers"]),
        ("plutil", "local", ["/usr/bin/plutil", "-p", "/System/Library/CoreServices/SystemVersion.plist"]),
        ("scutil", "local", ["/usr/sbin/scutil", "--proxy"]),
        ("security", "local", ["/usr/bin/security", "list-keychains"]),
        ("zsh -l", "local", ["/bin/zsh", "-lc", "echo ok"]),
        ("git", "local", ["/usr/bin/git", "--version"]),
        ("cat", "local", ["/bin/cat", "/System/Library/CoreServices/SystemVersion.plist"]),
    ]
    outside_path = os.environ.get("PATH", "") + ":/opt/homebrew/bin:/usr/local/bin"
    py = find_program("python3", outside_path)
    if py and not py.startswith("/usr/bin/"):
        c.append(("python", "local", [py, "-c", "import socket; socket.getaddrinfo('localhost', 80); print('ok')"]))
        # The two things curl and many other programs do when they start:
        # read a preference, and ask the system for its proxy settings.
        c.append(("py-prefs", "local", [py, "-I", "-c", PY_PREFS]))
        c.append(("py-proxy", "local", [py, "-I", "-c", PY_SCPROXY]))
    node = find_program("node", outside_path)
    if node:
        c.append(("node", "local", [node, "-e", "require('os').homedir(); console.log('ok')"]))
    c.append(("curl-net", "net", ["/usr/bin/curl", "-sS", "-m", "5", "--noproxy", "*", "-o", "/dev/null",
                                   "-w", "%{http_code}", "https://example.com"]))
    c.append(("curl-lo", "net", ["/usr/bin/curl", "-sS", "-m", "5", "--noproxy", "*", "-o", "/dev/null",
                                  "-w", "%{http_code}", "http://127.0.0.1:%d/" % loopback_port]))
    return c


def run_row(runner, cans, profile=None, env=None, local_only=False):
    row = {}
    for name, kind, argv in cans:
        if local_only and kind != "local":
            continue
        row[name] = runner.run(argv, profile=profile, env=env, timeout=10 if kind == "net" else 12)
    return row


def table(rows, cans, out):
    names = [c[0] for c in cans]
    width = max([len(r[0]) for r in rows] + [20])
    out.append(" " * (width + 2) + " ".join("%-9s" % n for n in names))
    for label, row in rows:
        out.append(("%-" + str(width) + "s  ") % label + " ".join("%-9s" % row.get(n, "-") for n in names))


# ------------------------------------------------------------------- servers

SERVER = r'''
import socket, sys
host, port = sys.argv[1], int(sys.argv[2])
fam = socket.AF_INET6 if ":" in host else socket.AF_INET
try:
    s = socket.socket(fam, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    if fam == socket.AF_INET6:
        s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
except OSError as e:
    print("socket-error errno %d" % e.errno, flush=True)
    sys.exit(3)
try:
    s.bind((host, port))
except OSError as e:
    print("bind-error errno %d" % e.errno, flush=True)
    sys.exit(3)
try:
    s.listen(8)
except OSError as e:
    print("listen-error errno %d" % e.errno, flush=True)
    sys.exit(3)
print("listening", flush=True)
s.settimeout(20)
while True:
    try:
        c, a = s.accept()
    except socket.timeout:
        break
    except OSError as e:
        print("accept-error errno %d" % e.errno, flush=True)
        continue
    try:
        c.sendall(b"ok")
        c.close()
    except OSError:
        pass
'''

CLIENT = r'''
import socket, sys
host, port = sys.argv[1], int(sys.argv[2])
fam = socket.AF_INET6 if ":" in host else socket.AF_INET
try:
    s = socket.socket(fam, socket.SOCK_STREAM)
    if fam == socket.AF_INET6:
        s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
    s.settimeout(3)
    s.connect((host, port))
    print("ok" if s.recv(8) == b"ok" else "closed")
except socket.timeout:
    print("timeout")
except OSError as e:
    print("errno %d" % e.errno)
'''


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def connect(host, port):
    fam = socket.AF_INET6 if ":" in host else socket.AF_INET
    s = socket.socket(fam, socket.SOCK_STREAM)
    s.settimeout(3)
    try:
        s.connect((host, port))
        data = s.recv(8)
        return "ok" if data == b"ok" else "closed"
    except socket.timeout:
        return "timeout"
    except ConnectionRefusedError:
        return "refused"
    except ConnectionResetError:
        return "reset"
    except OSError as e:
        return "errno %d" % e.errno
    finally:
        s.close()


def lan_address():
    try:
        r = subprocess.run(["/usr/sbin/ipconfig", "getifaddr", "en0"], stdout=subprocess.PIPE,
                           stderr=subprocess.DEVNULL, timeout=5)
        a = r.stdout.decode().strip()
        if a:
            return a
    except (OSError, subprocess.TimeoutExpired):
        pass
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("192.0.2.1", 9))
        a = s.getsockname()[0]
        s.close()
        return None if a.startswith("127.") else a
    except OSError:
        return None


def server_matrix(runner, python, profiles, lan, out):
    binds = [("127.0.0.1", ["127.0.0.1"]), ("0.0.0.0", ["127.0.0.1"] + ([lan] if lan else [])),
             ("::", ["127.0.0.1", "::1"] + ([lan] if lan else [])), ("::1", ["::1"])]
    for label, prof in profiles:
        path = runner.profile_file(prof)
        for host, targets in binds:
            port = free_port()
            cmd = [SANDBOX_EXEC, "-f", path, python, "-I", "-c", SERVER, host, str(port)]
            try:
                p = subprocess.Popen(cmd, env=runner.env, cwd=runner.cwd, stdin=subprocess.DEVNULL,
                                     stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            except OSError as e:
                out.append("  %-28s bind %-10s cannot start: %s" % (label, host, e))
                continue
            first = ""
            r, _, _ = select.select([p.stdout], [], [], 6)
            if r:
                first = p.stdout.readline().decode("utf-8", "replace").strip()
            results = []
            if first == "listening":
                for t in targets:
                    results.append("%s -> %s" % (t, connect(t, port)))
            time.sleep(0.3)
            p.terminate()
            try:
                rest, err = p.communicate(timeout=5)
            except subprocess.TimeoutExpired:
                p.kill()
                rest, err = p.communicate()
            said = [first] + rest.decode("utf-8", "replace").split()
            said = " ".join(x for x in said if x)
            if p.returncode is not None and p.returncode < 0 and p.returncode != -15:
                said += " [server ended by signal %d]" % -p.returncode
            errline = err.decode("utf-8", "replace").strip().splitlines()
            if errline and not first:
                said += " [" + errline[0][:120] + "]"
            out.append("  %-28s bind %-10s %s   (server: %s)" % (label, host, "; ".join(results) or "-", said[:160]))


def outbound_mapped(runner, python, out):
    """Can a dual-stack socket reach the filter port (::ffff:127.0.0.1)?"""
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    srv.listen(8)
    port = srv.getsockname()[1]
    stop = threading.Event()

    def serve():
        srv.settimeout(0.5)
        while not stop.is_set():
            try:
                c, _ = srv.accept()
                c.sendall(b"ok")
                c.close()
            except OSError:
                pass

    t = threading.Thread(target=serve, daemon=True)
    t.start()
    prof = '(version 1)(allow default)(deny network-outbound)(allow network-outbound (remote ip "localhost:%d"))' % port
    path = runner.profile_file(prof)
    for host in ["127.0.0.1", "::ffff:127.0.0.1", "localhost"]:
        try:
            r = subprocess.run([SANDBOX_EXEC, "-f", path, python, "-I", "-c", CLIENT, host, str(port)],
                               env=runner.env, cwd=runner.cwd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=15)
            res = r.stdout.decode().strip() or ("exit %d %s" % (r.returncode, r.stderr.decode()[:80]))
        except subprocess.TimeoutExpired:
            res = "T/O"
        out.append("  connect to %-18s port %d (only that port allowed): %s" % (host, port, res))
    stop.set()
    srv.close()


# --------------------------------------------------------------- crash reports

def crash_summaries(since, crash_dir, out):
    dirs = [os.path.expanduser("~/Library/Logs/DiagnosticReports"), "/Library/Logs/DiagnosticReports"]
    files = []
    for d in dirs:
        for f in glob.glob(os.path.join(d, "*.ips")) + glob.glob(os.path.join(d, "*.crash")):
            try:
                if os.path.getmtime(f) >= since:
                    files.append(f)
            except OSError:
                pass
    files.sort(key=os.path.getmtime)
    out.append("%d crash reports" % len(files))
    if crash_dir:
        os.makedirs(crash_dir, exist_ok=True)
        for f in files[:60]:
            try:
                shutil.copy2(f, crash_dir)
            except OSError:
                pass
    groups = {}
    for f in files:
        try:
            with open(f, encoding="utf-8", errors="replace") as fh:
                text = fh.read()
            nl = text.find("\n")
            body = json.loads(text[nl + 1:]) if nl > 0 else {}
        except (OSError, ValueError):
            groups.setdefault(("(unreadable) " + os.path.basename(f),), []).append(f)
            continue
        if not isinstance(body, dict) or "procName" not in body:
            continue
        exc = body.get("exception", {}) or {}
        term = body.get("termination", {}) or {}
        images = body.get("usedImages", []) or []
        frames_out = []
        threads = body.get("threads", []) or []
        ft = body.get("faultingThread", 0)
        frames = threads[ft].get("frames", []) if 0 <= ft < len(threads) else []
        for fr in frames[:14]:
            idx = fr.get("imageIndex", -1)
            img = images[idx].get("name", "?") if 0 <= idx < len(images) else "?"
            sym = fr.get("symbol") or "+0x%x" % fr.get("imageOffset", 0)
            frames_out.append("%s  %s" % (img, sym))
        asi = body.get("asi", {}) or {}
        asi_text = "; ".join("%s: %s" % (k, " | ".join(v) if isinstance(v, list) else v) for k, v in asi.items())
        key = (body.get("procName", "?"), exc.get("type", "?"), exc.get("signal", "?"),
               term.get("indicator", ""), asi_text[:300], tuple(frames_out[:6]))
        groups.setdefault(key, []).append((f, frames_out, body))
    for key, items in sorted(groups.items(), key=lambda kv: -len(kv[1])):
        if len(key) == 1:
            out.append("  %s" % key[0])
            continue
        proc, etype, sig, ind, asi_text, _ = key
        f, frames_out, body = items[0]
        out.append("")
        out.append("  %d x %s (%s): %s %s, %s" % (len(items), proc, body.get("procPath", ""), etype, sig, ind))
        if asi_text:
            out.append("    application specific: %s" % asi_text)
        if body.get("ktriageinfo"):
            out.append("    kernel triage: %s" % str(body.get("ktriageinfo")).strip()[:300])
        for line in frames_out:
            out.append("      " + line)
        leb = body.get("lastExceptionBacktrace")
        if leb:
            out.append("    last exception backtrace:")
            images = body.get("usedImages", []) or []
            for fr in leb[:10]:
                idx = fr.get("imageIndex", -1)
                img = images[idx].get("name", "?") if 0 <= idx < len(images) else "?"
                out.append("      %s  %s" % (img, fr.get("symbol") or "+0x%x" % fr.get("imageOffset", 0)))
        out.append("    first report: %s" % os.path.basename(f))


def sandbox_refusals(since, out):
    start = datetime.datetime.fromtimestamp(since - 2).strftime("%Y-%m-%d %H:%M:%S")
    try:
        r = subprocess.run(["/usr/bin/log", "show", "--start", start, "--style", "compact", "--predicate",
                            'eventMessage BEGINSWITH "Sandbox: " AND eventMessage CONTAINS " deny("'],
                           stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=300)
    except (OSError, subprocess.TimeoutExpired) as e:
        out.append("log show failed: %s" % e)
        return
    groups = {}
    pat = re.compile(r"Sandbox: ([^(]+)\(\d+\) deny\(\d+\) (\S+)\s*(.*)$")
    for line in r.stdout.decode("utf-8", "replace").splitlines():
        m = pat.search(line)
        if not m:
            continue
        proc, op, detail = m.group(1), m.group(2), m.group(3).strip()
        if detail.startswith("/"):
            parts = detail.split("/")
            detail = "/".join(parts[:6]) + ("/..." if len(parts) > 6 else "")
        groups[(proc, op, detail)] = groups.get((proc, op, detail), 0) + 1
    out.append("%d refusals in %d kinds (count, process, operation, detail)" % (sum(groups.values()), len(groups)))
    for (proc, op, detail), n in sorted(groups.items(), key=lambda kv: -kv[1])[:150]:
        out.append("  %5d  %s %s %s" % (n, proc, op, detail))


# ------------------------------------------------------------------------ main

def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--app", required=True, help="Claude Hardened.app")
    ap.add_argument("--report", default="diagnose-report.txt")
    ap.add_argument("--crash-dir", help="copy crash reports here")
    ap.add_argument("--since-file", help="include crash reports and refusals newer than this file")
    args = ap.parse_args()

    started = time.time()
    since = os.path.getmtime(args.since_file) if args.since_file and os.path.exists(args.since_file) else started
    ch = os.path.join(args.app, "Contents/MacOS/claude-hardened")
    out = []

    def flush():
        with open(args.report, "w") as f:
            f.write("\n".join(out) + "\n")

    try:
        ver = subprocess.run(["/usr/bin/sw_vers"], stdout=subprocess.PIPE).stdout.decode().split()
    except OSError:
        ver = [platform.platform()]
    out.append("Claude Hardened sandbox diagnosis, %s, %s, %s" % (
        datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"), " ".join(ver), platform.machine()))

    prof = subprocess.run([ch, "profile", "--print"], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    profile_text = prof.stdout.decode()
    if prof.returncode != 0 or "(version 1)" not in profile_text:
        out.append("cannot get the profile: %s" % prof.stderr.decode())
        flush()
        return 1
    envr = subprocess.run([ch, "probe", "--", "/usr/bin/printenv"], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    sandbox_env = {}
    for line in envr.stdout.decode().splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            sandbox_env[k] = v
    if "HOME" not in sandbox_env:
        out.append("cannot get the sandbox environment: %s" % envr.stderr.decode())
        flush()
        return 1
    for k in list(sandbox_env):
        if "proxy" in k.lower() or k == "CLAUDE_HARDENED_PROXY_PORT":
            del sandbox_env[k]   # the filter of the probe has ended

    header, sections = parse_profile(profile_text)
    workdir = tempfile.mkdtemp(prefix="ch-diagnose-")
    runner = Runner(sandbox_env, sandbox_env["HOME"], workdir)
    web_dir = tempfile.mkdtemp(prefix="ch-web-")
    with open(os.path.join(web_dir, "index.html"), "w") as f:
        f.write("ok\n")
    port = free_port()
    web = subprocess.Popen([sys.executable, "-I", "-m", "http.server", str(port), "--bind", "127.0.0.1",
                            "--directory", web_dir], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    for _ in range(50):   # until the test server answers
        try:
            socket.create_connection(("127.0.0.1", port), timeout=0.5).close()
            break
        except OSError:
            time.sleep(0.2)
    cans = canaries(port)
    try:
        out.append("")
        out.append("Canary programs:")
        for name, kind, argv in cans:
            out.append("  %-9s %s" % (name, " ".join(argv)[:150]))
        out.append("Results: ok = exit 0; eN = exit code N (an ordinary error, e.g. a refused connection);")
        out.append("TRAP, ABRT, SEGV, BUS, ILL, KILL = ended by that signal (a crash); T/O = time-out;")
        out.append("SBX = sandbox-exec itself refused (profile error, or the program may not be started); skip = time budget used up.")

        def build(forms_by_section, head=header):
            parts = list(head)
            for title, forms in forms_by_section:
                parts.append(";; ---- %s" % title)
                parts.extend(forms)
            return "\n".join(parts) + "\n"

        base_head = [h for h in header if "debug" not in h]
        rows = []
        rows.append(("no sandbox (environment only)", run_row(runner, cans)))
        rows.append(("sandbox, empty profile", run_row(runner, cans, profile="(version 1)\n(allow default)\n")))
        full_row = run_row(runner, cans, profile=profile_text)
        rows.append(("generated profile", full_row))
        rows.append(("generated, without (debug deny)", run_row(runner, cans, profile=build(sections, base_head))))
        for i, (title, forms) in enumerate(sections):
            rest = [s for j, s in enumerate(sections) if j != i]
            rows.append(("without: " + title, run_row(runner, cans, profile=build(rest))))
        for title, forms in sections:
            rows.append(("only: " + title, run_row(runner, cans, profile=build([(title, forms)]))))
        out.append("")
        out.append("== 1. Profile variants")
        table(rows, cans, out)
        flush()

        # How macOS combines a deny of named operations with later allows.
        ops = ("process-info-pidinfo process-info-pidfdinfo process-info-pidfileportinfo process-info-setcontrol "
               "process-info-dirtycontrol process-info-rusage process-info-codesignature")
        forms = [
            ("deny pidinfo, allow pidinfo for self", "(deny process-info-pidinfo)(allow process-info-pidinfo (target self))"),
            ("deny pidinfo, allow process-info* for self", "(deny process-info-pidinfo)(allow process-info* (target self))"),
            ("deny all named, allow all named for self", "(deny %s)(allow %s (target self))" % (ops, ops)),
            ("deny process-info*, allow process-info* for self", "(deny process-info*)(allow process-info* (target self))"),
            ("deny pidinfo, allow pidinfo same-sandbox", "(deny process-info-pidinfo)(allow process-info-pidinfo (target same-sandbox))"),
        ]
        form_cans = [c for c in cans if c[0] in ("sw_vers", "curl-ver", "defaults", "python", "node")]
        form_rows = [(label, run_row(runner, form_cans, profile="(version 1)\n(allow default)\n" + rule + "\n"))
                     for label, rule in forms]
        out.append("")
        out.append("== 1b. Forms of the rule on other processes (alone, on an empty profile)")
        table(form_rows, form_cans, out)
        flush()

        # Rules of sections that crash programs on their own, or whose
        # removal stops the crashes.
        empty = rows[1][1]
        local = [c[0] for c in cans if c[1] == "local"]
        suspicious = []
        for i, (title, forms) in enumerate(sections):
            only = dict(rows)["only: " + title]
            without = dict(rows)["without: " + title]
            if any(is_crash(only[n]) and not is_crash(empty[n]) for n in local) or \
               any(is_crash(full_row[n]) and not is_crash(without[n]) for n in local):
                suspicious.append(i)
        out.append("")
        out.append("== 2. Rules of the suspicious sections")
        if not any(is_crash(full_row[n]) for n in local):
            out.append("No canary crashes under the generated profile; rules not examined.")
        elif not suspicious:
            out.append("No single section explains the crashes (see the table above).")
        rule_rows = []
        local_cans = [c for c in cans if c[1] == "local"]
        for i in suspicious:
            title, forms = sections[i]
            for k, form in enumerate(forms):
                alone = build([(title, [form])])
                without_rule = build([(t, [f for kk, f in enumerate(fs) if not (j == i and kk == k)])
                                      for j, (t, fs) in enumerate(sections)])
                rule_rows.append(("alone:   " + short(form, 60), run_row(runner, local_cans, profile=alone)))
                rule_rows.append(("without: " + short(form, 60), run_row(runner, local_cans, profile=without_rule)))
        if rule_rows:
            table(rule_rows, local_cans, out)
        flush()

        out.append("")
        out.append("== 3. Environment variants (generated profile)")
        real_home = os.path.expanduser("~")
        variants = []
        e = dict(sandbox_env)
        e.pop("CFFIXED_USER_HOME", None)
        variants.append(("without CFFIXED_USER_HOME", e))
        e = dict(sandbox_env)
        e.pop("CFFIXED_USER_HOME", None)
        e["HOME"] = real_home
        variants.append(("real HOME, no CFFIXED_USER_HOME", e))
        e = dict(sandbox_env)
        if os.environ.get("TMPDIR"):
            e["TMPDIR"] = os.environ["TMPDIR"]
        else:
            e.pop("TMPDIR", None)
        variants.append(("system TMPDIR", e))
        e = dict(os.environ)
        variants.append(("this shell's environment", e))
        env_rows = []
        for label, env in variants:
            env_rows.append((label, run_row(runner, cans, profile=profile_text, env=env, local_only=True)))
        env_rows.append(("empty profile, this shell's env", run_row(runner, cans, profile="(version 1)\n(allow default)\n",
                                                                     env=dict(os.environ), local_only=True)))
        table(env_rows, local_cans, out)
        flush()

        out.append("")
        out.append("== 4. Servers inside the sandbox: which connections reach them")
        lan = lan_address()
        out.append("network address of this Mac: %s" % (lan or "none found"))
        server_profiles = [
            ("no network rules", "(version 1)(allow default)"),
            ("inbound: local localhost", '(version 1)(allow default)(deny network-inbound)(allow network-inbound (local ip "localhost:*"))'),
            ("inbound: remote localhost", '(version 1)(allow default)(deny network-inbound)(allow network-inbound (remote ip "localhost:*"))'),
            ("inbound: local *", '(version 1)(allow default)(deny network-inbound)(allow network-inbound (local ip "*:*"))'),
            ("bind: local localhost", '(version 1)(allow default)(deny network-bind)(allow network-bind (local ip "localhost:*"))'),
            ("generated profile", profile_text),
        ]
        server_matrix(runner, sys.executable, server_profiles, lan, out)
        flush()

        out.append("")
        out.append("== 5. Connections to a single allowed port, also from a dual-stack socket")
        outbound_mapped(runner, sys.executable, out)
        flush()

        out.append("")
        out.append("== 6. Programs' first error lines (program, result, line, count)")
        for (prog, code, line), n in sorted(runner.notes.items(), key=lambda kv: -kv[1])[:80]:
            out.append("  %-10s %-5s %4d x  %s" % (prog, code, n, line))
        flush()
    finally:
        web.terminate()

    out.append("")
    out.append("== 7. Crash reports since %s" % datetime.datetime.fromtimestamp(since).strftime("%H:%M:%S"))
    time.sleep(3)   # ReportCrash writes the last reports with a delay
    crash_summaries(since, args.crash_dir, out)
    flush()

    out.append("")
    out.append("== 8. Sandbox refusals since %s" % datetime.datetime.fromtimestamp(since).strftime("%H:%M:%S"))
    sandbox_refusals(since, out)
    out.append("")
    out.append("diagnosis took %d s, %d runs%s" % (time.time() - started, runner.runs,
                                                   "; time budget used up, later runs skipped" if time.time() > runner.deadline else ""))
    flush()
    shutil.rmtree(workdir, ignore_errors=True)
    shutil.rmtree(web_dir, ignore_errors=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
