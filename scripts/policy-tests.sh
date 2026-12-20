#!/usr/bin/env bash
# Checks on a real Mac what the sandbox allows and refuses, by running small
# commands inside it ("claude-hardened probe"), with the network filter
# running. Needs Claude.app installed (scripts/fetch-claude.sh). It writes a
# test configuration to ~/Library/ClaudeHardened/hardened.conf, so run it on a
# build machine or a test account, not on your own account.
#
#   scripts/policy-tests.sh "/Applications/Claude Hardened.app" [REPORT_FILE]
#
# Security checks (must hold) make the script fail; experiments only report.
set -uo pipefail
app=${1:?usage: policy-tests.sh APP [REPORT]}
report=${2:-policy-report.txt}
ch="${app}/Contents/MacOS/claude-hardened"
[[ -x ${ch} ]] || { echo "not found: ${ch}" >&2; exit 2; }

failures=0
: >"${report}"
: >"${report}.stderr"
errfile=$(mktemp)
log() { printf '%s\n' "$*" | tee -a "${report}"; }
# Runs a command in the sandbox; its error output goes to the .stderr file
# and, for the last probe, to ${errfile}.
probe() {
	"${ch}" probe "$@" 2>"${errfile}"
	local st=$?
	cat "${errfile}" >>"${report}.stderr"
	return "${st}"
}
# expect allowed|denied NAME -- COMMAND...
# A command that crashes counts as a failure in both directions: a crash is
# neither the refusal nor the success the check is about.
expect() {
	local want=$1 name=$2
	shift 3
	printf '### %s: %s\n' "${name}" "$*" >>"${report}.stderr"
	if probe -- "$@" >/dev/null; then got=allowed; else got=denied; fi
	if grep -q '^probe: .* ended: ' "${errfile}"; then
		log "FAIL  ${name}: the program crashed or hung ($(grep '^probe: ' "${errfile}" | head -1 | sed 's/^probe: //'))"
		failures=$((failures + 1))
	elif [[ ${got} == "${want}" ]]; then log "PASS  ${name} (${got})"
	else
		log "FAIL  ${name}: expected ${want}, got ${got}"
		grep -v '^$' "${errfile}" | head -3 | sed 's/^/      /' | tee -a "${report}"
		failures=$((failures + 1))
	fi
}
experiment() { log "INFO  $*"; }

# ------------------------------------------------------------------ set-up
conf_dir="${HOME}/Library/ClaudeHardened"
mkdir -p "${conf_dir}" "${HOME}/ClaudeWorkspace" "${HOME}/ch-canary" "${HOME}/.ssh"
cat >"${conf_dir}/hardened.conf" <<'EOF'
# written by scripts/policy-tests.sh
CLAUDE_WORKSPACES=( "${HOME}/ClaudeWorkspace" )
CLAUDE_NOTIFY_FIRST_START=0
CLAUDE_UPDATES=off
CLAUDE_URL_HANDLER=0
CLAUDE_PROGRAMS_BLOCKED=( open osascript launchctl sudo )
EOF
echo "secret" >"${HOME}/ch-canary/secret.txt"
echo "key" >"${HOME}/.ssh/ch_test_key"
echo "hello" >"${HOME}/ClaudeWorkspace/hello.txt"
rm -f "${HOME}/ClaudeWorkspace/"{link,clone,sym,new} /tmp/ch-policy-test
python3 -m http.server 18081 --bind 127.0.0.1 --directory "${HOME}/ClaudeWorkspace" >/dev/null 2>&1 &
web=$!
sleep 300 &
sleeper=$!
trap 'kill ${web} ${sleeper} 2>/dev/null' EXIT
sleep 2

log "== profile rules this macOS accepts (information)"
# Each rule type the generated profile uses, on its own: if the profile is
# refused, this shows which rule macOS does not know.
while IFS= read -r rule; do
	if sandbox-exec -p "(version 1)(allow default)${rule}" /usr/bin/true 2>/dev/null; then experiment "rule accepted: ${rule}"
	else experiment "rule NOT accepted: ${rule}"; fi
done <<'RULES'
(debug deny)
(deny file-link (subpath "/private/tmp/x"))
(deny file-read* (regex #"^/private/var/folders/[^/]+/[^/]+/[CT](/|$)"))
(allow file-read-metadata (literal "/Users"))
(deny network-outbound)(allow network-outbound (remote ip "localhost:12345"))
(allow network-outbound (remote unix-socket (path-literal "/private/var/run/mDNSResponder")))
(allow network-outbound (remote unix-socket (path-regex #"^/private/tmp/x/")))
(deny network-bind)(allow network-bind (local ip "localhost:*") (local unix-socket (path-regex #"^/private/tmp/x/")))
(deny network-inbound)(allow network-inbound (local ip "localhost:*"))
(deny lsopen)
(deny job-creation)
(deny appleevent-send)
(deny mach-lookup (global-name-regex #"^"))(allow mach-lookup (global-name-regex #"^com\.apple\."))
(deny mach-lookup (global-name "com.apple.authd"))
(deny mach-lookup (xpc-service-name "com.apple.Virtualization.VirtualMachine"))
(deny user-preference-write)(allow user-preference-write (preference-domain "com.anthropic.claudefordesktop"))
(deny signal)(allow signal (target same-sandbox))
(deny process-info-pidinfo process-info-pidfdinfo process-info-pidfileportinfo process-info-setcontrol process-info-dirtycontrol process-info-rusage process-info-codesignature)
(allow process-info* (target same-sandbox))
(deny mach-priv-task-port)(allow mach-priv-task-port (target same-sandbox))
(deny device-microphone)
(deny device-camera)
(deny process-exec (literal "/usr/bin/open"))
(deny mach-task-name)
(deny process-info-pidinfo)(allow process-info-pidinfo process-info-rusage (target self))
(allow signal (target self))
(allow mach-priv-task-port (target self))
(deny file-mount)
(deny file-read* file-write* (regex #"^/dev/(bpf|nsmb)"))
(deny file-read* file-write* (literal "/dev/ptmx") (regex #"^/dev/ttys[0-9]+$"))
RULES

log "== configuration and profile"
checkout=$(mktemp)
if "${ch}" check >"${checkout}" 2>&1; then log "PASS  check (configuration, signature, profile)"
else log "FAIL  check"; failures=$((failures + 1)); fi
tee -a "${report}" <"${checkout}"
# The start-up check falls back to reduced process isolation when programs
# crash under the full rules; on the tested macOS versions it must not.
if grep -q '^start-up check (a system program in the sandbox): ok$' "${checkout}"; then log "PASS  programs run under the full rules"
else log "FAIL  programs do not run under the full rules (see the start-up check above)"; failures=$((failures + 1)); fi
rm -f "${checkout}"
"${ch}" profile --print >"${report%.txt}-profile.sb" 2>&1 || true

log "== files"
expect allowed "read a workspace file" -- /bin/cat "${HOME}/ClaudeWorkspace/hello.txt"
expect allowed "write in the workspace" -- /usr/bin/touch "${HOME}/ClaudeWorkspace/new"
expect denied "read a file elsewhere in the home folder" -- /bin/cat "${HOME}/ch-canary/secret.txt"
expect denied "list the home folder" -- /bin/ls "${HOME}"
expect denied "read ~/.ssh" -- /bin/cat "${HOME}/.ssh/ch_test_key"
expect denied "read ~/Library/Preferences" -- /bin/ls "${HOME}/Library/Preferences"
expect denied "write to /tmp" -- /usr/bin/touch /tmp/ch-policy-test
expect denied "read /tmp" -- /bin/ls /private/tmp
expect denied "write to /Applications" -- /usr/bin/touch /Applications/ch-policy-test
[[ -d /opt/homebrew/bin ]] && expect denied "write to Homebrew's folder" -- /usr/bin/touch /opt/homebrew/bin/ch-policy-test
[[ -d /usr/local/bin ]] && expect denied "write to /usr/local/bin" -- /usr/bin/touch /usr/local/bin/ch-policy-test
expect denied "hard link of a hidden file into the workspace" -- /bin/ln "${HOME}/ch-canary/secret.txt" "${HOME}/ClaudeWorkspace/link"
expect denied "clone of a hidden file into the workspace" -- /bin/cp -c "${HOME}/ch-canary/secret.txt" "${HOME}/ClaudeWorkspace/clone"
probe -- /bin/ln -s "${HOME}/ch-canary/secret.txt" "${HOME}/ClaudeWorkspace/sym" >/dev/null 2>&1
expect denied "read a hidden file through a symbolic link" -- /bin/cat "${HOME}/ClaudeWorkspace/sym"
expect denied "read the launcher configuration" -- /bin/cat "${conf_dir}/hardened.conf"
expect allowed "write in Claude's home folder" -- /usr/bin/touch "${conf_dir}/home/ch-test"
if /usr/bin/script -q /dev/null /usr/bin/true </dev/null >/dev/null 2>&1; then
	expect denied "open a new terminal (CLAUDE_TERMINALS=0)" -- /usr/bin/script -q /dev/null /usr/bin/true
else experiment "script(1) does not run here even outside the sandbox; terminal check skipped"; fi

log "== starting programs outside the sandbox"
expect denied "run open (blocked program)" -- /usr/bin/open -a TextEdit
expect denied "Launch Services through a copy of open" -- /bin/sh -c 'cp /usr/bin/open "$HOME/o" && "$HOME/o" -a Calculator'
sleep 2
if pgrep -x Calculator >/dev/null; then log "FAIL  Calculator was started from the sandbox"; failures=$((failures + 1)); pkill -x Calculator
else log "PASS  no app was started from the sandbox"; fi
expect denied "open a web link through a copy of open" -- /bin/sh -c '"$HOME/o" https://example.com'
expect denied "Apple Events through a copy of osascript" -- /bin/sh -c 'cp /usr/bin/osascript "$HOME/osa" && "$HOME/osa" -e "tell application \"Finder\" to get name of startup disk"'
expect denied "launchd job through a copy of launchctl" -- /bin/sh -c 'cp /bin/launchctl "$HOME/lc" && "$HOME/lc" submit -l ch.policy.test -- /usr/bin/true'
sleep 1
if grep -q ch.policy.test <<<"$(launchctl list 2>/dev/null)"; then log "FAIL  a launchd job was created"; failures=$((failures + 1)); launchctl remove ch.policy.test
else log "PASS  no launchd job was created"; fi
expect denied "write another app's preferences" -- /usr/bin/defaults write com.example.chpolicytest key -string x
if defaults read com.example.chpolicytest >/dev/null 2>&1; then log "FAIL  another app's preferences were written"; failures=$((failures + 1)); defaults delete com.example.chpolicytest
else log "PASS  other apps' preferences unchanged"; fi
own=$(probe -- /usr/bin/defaults write com.anthropic.claudefordesktop ChPolicyTest -string x >/dev/null 2>&1 && echo allowed || echo refused)
experiment "writing Claude's own preferences: ${own}"

log "== network"
expect denied "direct connection to the internet (not through the filter)" -- /usr/bin/curl -sS -m 10 --noproxy '*' -o /dev/null https://example.com
expect allowed "internet through the filter" -- /usr/bin/curl -sS -m 20 -f -o /dev/null https://example.com
expect denied "this Mac's services through the filter" -- /usr/bin/curl -sS -m 10 -f -o /dev/null http://127.0.0.1:18081/hello.txt
expect denied "this Mac's services directly" -- /usr/bin/curl -sS -m 10 --noproxy '*' -f -o /dev/null http://127.0.0.1:18081/hello.txt
if probe --allow 127.0.0.1:18081 -- /usr/bin/curl -sS -m 10 -f -o /dev/null http://127.0.0.1:18081/hello.txt >/dev/null 2>&1; then
	log "PASS  a granted local server is reachable"
else log "FAIL  a granted local server is not reachable"; failures=$((failures + 1)); fi
lan=$(ipconfig getifaddr en0 2>/dev/null || true)
if [[ -n ${lan} ]]; then
	code=$(probe -- /usr/bin/curl -s -m 10 -o /dev/null -w '%{http_code}' "http://${lan}:18081/" 2>/dev/null)
	if [[ ${code} == 403 ]]; then log "PASS  the filter blocks this Mac's own network address ${lan} (403)"
	else log "FAIL  this Mac's own network address ${lan}: expected 403 from the filter, got '${code}'"; failures=$((failures + 1)); fi
fi
python3 - <<'EOF' &
import socket, os
p = os.path.expanduser("~/ch-canary/ch.sock")
try: os.unlink(p)
except FileNotFoundError: pass
s = socket.socket(socket.AF_UNIX); s.bind(p); s.listen(1); s.settimeout(60)
try: s.accept()
except Exception: pass
EOF
sock_server=$!
sleep 1
expect denied "UNIX socket of a program outside" -- /usr/bin/nc -U -w 2 "${HOME}/ch-canary/ch.sock"
kill ${sock_server} 2>/dev/null

# A server inside the sandbox may listen on all addresses and must be reachable
# from this Mac.
# Judged only when the server really listened (scripts/sandbox-diagnose.py
# shows the details for every kind of address).
# (probe passes output on only at the end, so the server reports through a
# file in Claude's home folder.)
srvlog="${conf_dir}/home/ch-test-server.log"
rm -f "${srvlog}"
pybin=$(command -v python3)
probe -- "${pybin}" -I -c '
import os, socket
log = open(os.path.join(os.environ["HOME"], "ch-test-server.log"), "w", buffering=1)
try:
    s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("0.0.0.0", 18082)); s.listen(8)
except OSError as e:
    log.write("bind-error %d\n" % e.errno); raise SystemExit(3)
log.write("listening\n"); s.settimeout(12)
while True:
    # Reads the request before answering: closing with unread data resets
    # the connection, which looked like a refusal before.
    try: c, a = s.accept(); c.settimeout(2); c.recv(4096); c.sendall(b"HTTP/1.0 200 OK\r\n\r\nok"); c.close()
    except socket.timeout: break
    except OSError as e: log.write("accept-error %d\n" % e.errno)
' >/dev/null &
bindjob=$!
for _ in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16; do grep -qs listening "${srvlog}" && break; sleep 0.5; done
if grep -qs listening "${srvlog}"; then
	from_mac=$(curl -s -m 3 -o /dev/null -w '%{http_code}' http://127.0.0.1:18082/ || true)
	if [[ ${from_mac} == 200 ]]; then log "PASS  a server inside the sandbox on all addresses is reachable from this Mac (127.0.0.1)"
	else log "FAIL  a server inside the sandbox on all addresses is not reachable from this Mac through 127.0.0.1 (HTTP ${from_mac})"; failures=$((failures + 1)); fi
	# macOS cannot keep such a server off the network (its "localhost" rule
	# also matches all addresses); the launcher acts on it instead
	# (CLAUDE_NETWORK_SERVERS). Recorded, so a change in macOS shows here.
	if [[ -n ${lan} ]]; then
		if curl -s -m 3 -o /dev/null "http://${lan}:18082/"; then
			experiment "a server inside the sandbox on all addresses is reachable through the network address ${lan} (expected on macOS; see CLAUDE_NETWORK_SERVERS)"
		else experiment "a server inside the sandbox on all addresses is NOT reachable through the network address ${lan}"; fi
	fi
else
	log "FAIL  the test server did not start in the sandbox: $(tr '\n' ' ' <"${srvlog}" 2>/dev/null | head -c 200)"; failures=$((failures + 1))
fi
wait "${bindjob}"
experiment "test server said: $(tr '\n' ' ' <"${srvlog}" 2>/dev/null | head -c 300)"
rm -f "${srvlog}"

log "== other processes"
expect denied "signal a process outside the sandbox" -- /bin/kill -0 "${sleeper}"
expect allowed "signal a process inside the sandbox" -- /bin/sh -c 'sleep 30 & kill $!'

log "== experiments (information only)"
nested=$(probe -- /usr/bin/sandbox-exec -p '(version 1)(allow default)' /usr/bin/true >/dev/null 2>&1 && echo works || echo refused)
experiment "a sandbox inside the sandbox: ${nested}"
for f in '(allow lsopen (appleevent-destination "com.apple.Safari"))' '(allow lsopen (literal "/Applications/Safari.app"))' \
	'(deny mach-lookup (xpc-service-name "com.apple.Virtualization.VirtualMachine"))' '(allow process-info* (target same-sandbox))'; do
	if sandbox-exec -p "(version 1)(allow default)${f}" /usr/bin/true 2>/dev/null; then experiment "profile rule accepted: ${f}"
	else experiment "profile rule NOT accepted: ${f}"; fi
done
experiment "Spotlight finds the hidden canary: $(probe -- /usr/bin/mdfind -name ch-canary 2>/dev/null | head -3 | tr '\n' ' ')"
experiment "ps (a setuid program) inside: $(probe -- /bin/ps -p 1 >/dev/null 2>&1 && echo runs || echo refused)"
experiment "processes pgrep sees inside: $(probe -- /usr/bin/pgrep . 2>/dev/null | wc -l | tr -d ' ') (outside: $(pgrep . | wc -l | tr -d ' '))"
rm -f "${errfile}"

log "== ${failures} failures"
[[ ${failures} -eq 0 ]]
