# Synopsis

**Claude Hardened** (from its icon) - starts the official Claude app in a macOS sandbox and shows the shield menu.

**claude-sandbox** **status**|**show**|**allow**|**revoke**|**restart**|**stop**|**config**|**about**|**diagnostics**|**update**|**check** ...

# Description

Claude Hardened starts the official Claude Desktop app for macOS inside a sandbox built from macOS's own sandbox facility (Seatbelt, the mechanism behind Apple's App Sandbox and Claude Code's sandbox on macOS) and a network filter. The Claude app itself is installed by you from claude.ai/download and is never modified or redistributed; the sandbox is built around it every time it starts.

Inside the sandbox the app sees a private home folder, the workspace folders you choose, the read-only system folders and the internet. It does not see the rest of your home folder, your keys, other drives, this Mac's local services, your local network or other programs' data, unless you allow them.

While the app runs, the sandbox manager shows a shield in the menu bar. It asks you when Claude tries to reach a local address, use the microphone or open another app, and lets you grant and withdraw access.

This is the macOS counterpart of the hardened mode of the Gentoo package app-misc/claude-desktop (USE=hardened). The design is the same; the mechanisms are macOS's own, so some protections are stronger, some weaker and some different. The section **How this differs from the Linux version** lists them.

# Why hardened mode exists

The interface of Claude Desktop is not part of the installed app: it is loaded from claude.ai every time the app runs. That interface controls the app's local features, such as Cowork, Claude Code, MCP servers and access to folders and files, through programming interfaces that the app provides to it.

Checking Anthropic's signature, which Claude Hardened does before every start, confirms that the installed program is genuine. It cannot confirm what the remotely loaded interface asks that program to do, nor what a program started by Claude Code does after reading a manipulated web page or file. An unconfined app acts with all the rights of your user account: every file, every key, every service and every device your account can reach.

Hardened mode moves the decision about what the app may reach out of the app and into macOS. The limits apply whoever controls the other end, and the app cannot lift them: a sandbox cannot be widened from inside, and every program Claude starts inherits it.

# How this differs from the Linux version

| Area | Linux (USE=hardened) | macOS (Claude Hardened) |
|------|----------------------|-------------------------|
| Confinement | bubblewrap namespaces, seccomp, Landlock | Seatbelt profile (sandbox-exec) |
| Private home | mounted at your home path | separate folder; Claude sees it as its home (HOME) |
| Workspaces | mounted at their real paths | visible at their real paths; links in Claude's home |
| Network | own network namespace, nftables | filter proxy outside the sandbox; the profile allows only the proxy |
| Servers inside | invisible to the network | reachable from the network when they listen on all addresses; the launcher notices them and offers to stop them |
| Live network grants | kernel firewall, all protocols | in the proxy: HTTP, HTTPS, WebSocket and SOCKS5 clients |
| Microphone | audio broker, granted live | macOS device rule; granting needs a restart of Claude |
| Opening links | link service passes web links only | blocked, or allowed for a session; "Open Link from Clipboard" |
| Desktop services | filtered D-Bus | Mach service allow list; no Apple Events, launchd jobs or Launch Services |
| Keyring | bridge that marks Claude's entries | macOS keychain access control: Claude's own entries only, others need your consent |
| Window system | Wayland security context | macOS isolates windows; screen recording and accessibility need your approval in System Settings |
| Chromium's own sandbox | kept (user namespaces nest) | usually off: macOS does not allow a sandbox inside a sandbox |
| Machine identity | random host name, own machine ID | not hidden |
| Process list | own PID namespace | other processes visible (names), but not signalled or inspected |
| Terminals | own /dev/pts | none by default; with CLAUDE_TERMINALS=1 all, including those of your Terminal windows |
| Updates | Portage, after signature checks | the manager downloads and checks Anthropic's disk image |

# What the app can see

**Private home folder**
:   _~/Library/ClaudeHardened/home_ is Claude's home directory (HOME). Sign-in, settings, MCP servers (_Library/Application Support/Claude/claude_desktop_config.json_), Claude Code and Cowork data are stored there. Data of an earlier, unconfined installation in _~/Library/Application Support/Claude_ is not used, so you sign in once more. Programs Claude starts read the _.zprofile_ in this folder, not yours; Claude Hardened creates it with Homebrew's PATH.

**Workspace folders**
:   The folders in **CLAUDE_WORKSPACES** are visible at their real paths, writable or read-only. Default: _~/ClaudeWorkspace_, created on the first start. Workspaces below your home folder also appear at the same place inside Claude's home folder, so _~/ClaudeWorkspace_ means the same folder inside and outside. Your whole home folder, your Library folder, the launcher's folder _~/Library/ClaudeHardened_ and folders where other programs keep their sockets (_/private/var/run_, _/private/var/folders_, _/dev_, and _/tmp_ as a whole) are refused as workspaces. A workspace in Documents, Desktop or Downloads makes macOS ask once whether Claude Hardened may use that folder.

**Read-only parts of your home**
:   Fonts, keyboard layouts, input methods and your git identity (**CLAUDE_RO_HOME_PATHS**), each also linked into Claude's home folder.

**System folders, read-only**
:   _/System_, _/Library_, _/Applications_, _/usr_, _/opt_ and the other system folders stay readable, as the app and the tools Claude Code runs need them. Nothing outside Claude's home folder and the writable workspaces can be written: not _/Applications_, not Homebrew's folders, not _/usr/local_. Programs you install with Homebrew therefore cannot be replaced from inside the sandbox.

**Not visible at all**
:   The rest of your home folder (SSH and GPG keys, browser profiles, mail, other projects, other apps' data in ~/Library), other users' folders, other drives in _/Volumes_, the shared temporary folders _/tmp_ and _/var/tmp_, and the cache and temporary folders of other programs.

# Network

**internet** (default)
:   Connections to the internet work. Blocked: this Mac's own services, on any of its addresses (including VPN addresses; an address that appears while Claude runs is blocked as soon as it is noticed), private address ranges (10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 100.64.0.0/10, fc00::/7), link-local, multicast and reserved ranges, and every subnet this Mac is directly connected to.

**lan**
:   As **internet**, but the local network is reachable. This Mac's own services stay blocked.

**host**
:   No network isolation.

**none**
:   No network at all. The app cannot reach Anthropic in this mode.

The mode is set with **CLAUDE_NETWORK**. To allow the local network for one session, choose **Restart with Local Network Access** in the shield menu; **Restart with the Configured Network** returns to your setting.

How it works: the sandbox profile lets programs inside connect to exactly one address, the filter proxy that Claude Hardened runs on 127.0.0.1, plus the name resolver. Claude is started with this proxy as its proxy server, and the programs it starts get the usual proxy variables (HTTPS_PROXY, HTTP_PROXY, ALL_PROXY). The proxy resolves names on this Mac, checks every address against the mode and your permissions, and connects to the address it checked, so a name that changes its answer in between cannot slip through. A program that ignores the proxy variables cannot reach the network at all; the sandbox refuses its connections.

Servers that programs inside the sandbox start (development servers of Claude Code) may listen on any address. They are reachable from inside through the filter, and from Claude's browser pane. A server that listens on 127.0.0.1 (or ::1) is reachable from this Mac only. macOS's sandbox cannot restrict the address a server listens on, so a server that listens on all addresses (0.0.0.0 or ::, the default of many development servers and of Node.js) can be reached by other computers on your network too. Claude Hardened looks at the servers in the sandbox every few seconds and acts on such servers as **CLAUDE_NETWORK_SERVERS** says: **ask** (default) shows a notice that offers to stop the server, **stop** stops it at once, **allow** only records it in _sandbox.log_. The status window lists them under "Servers reachable from the network". The macOS firewall (System Settings > Network > Firewall) adds a second barrier: it asks before a program accepts connections from the network.

Programs that connect directly to a server in the sandbox and ignore the proxy variables (some test runners, database clients, older Node.js versions) need its port in **CLAUDE_SANDBOX_PORTS**; those ports are shared with this Mac, so a server you run outside on such a port is reachable from the sandbox too. **CLAUDE_SANDBOX_PORTS=( "\*" )** opens every port of this Mac, including this Mac's own services; use it only when needed.

Single devices or services on the local network can be allowed while the app runs, see the next section, or permanently with **CLAUDE_LAN_ALLOW**, for example a corporate proxy or a printer. Entries are addresses, networks or host names, each with an optional port.

macOS may ask once whether Claude Hardened may find devices on your local network; this is needed for the local servers you allow.

# Live permissions: the shield menu

**Shield**
:   Green with the defaults, yellow while something extra is allowed (a local server for a limited time, the microphone, links, or a network mode other than internet). The menu shows the network mode, allowed local servers with the time left (each can be revoked), recently blocked attempts (choose one to allow it), the microphone and links, and the actions: Allow a Local Server, Share Files with Claude, Add a Workspace Folder, Sandbox Permissions, Open Claude's Home Folder, Open My Configuration, Check for Claude Updates, Collect Diagnostics, About Hardened Mode, Start Claude Hardened at Login, Restart Claude and Stop Claude Now.

**Network prompts**
:   When Claude tries to reach a blocked local address, a small panel at the top right names the address, the port and, when known, its host name, with **Review...** and **Deny**. **Review...** opens a window where you choose 15 minutes, 1 hour, 8 hours, until Claude quits, or always. A grant covers that address and port only. After **Deny** the same address does not ask again for five minutes; an unanswered panel counts as no for one minute. At most three panels are open at a time; further attempts are listed under Recently blocked. Only Claude Hardened can press its panels' buttons.

**Always**
:   An **Always** decision is written to _~/Library/ClaudeHardened/hardened.conf_ (for example **CLAUDE_LAN_ALLOW+=( "nas.local:8080" )**), where you can see and remove it.

**Log**
:   Every request, grant, denial and revocation is written to _~/Library/ClaudeHardened/state/sandbox.log_ and to the macOS log: **log show --predicate 'subsystem == "io.github.eugeniusz-gienek.claudehardened"'**.

Timed grants end on time; revoking or expiry also cuts connections that are already open.

# Microphone, camera, links and other apps

**Microphone**
:   Off by default (**CLAUDE_MIC=ask**). Allow it from the shield menu, for the session or always. macOS applies a sandbox when a program starts, so Claude restarts to get the microphone, and again when you turn it off. macOS then asks once whether Claude Hardened may use the microphone, and shows its microphone indicator in the menu bar while Claude records. When Claude tries to record while the microphone is off, a panel asks you (on administrator accounts, see Known limitations).

**Camera**
:   Denied unless **CLAUDE_CAMERA=1**.

**Links, files and other apps**
:   Blocked by default (**CLAUDE_OPEN=ask**). Whatever macOS opens on the app's behalf, a web link in your browser or a file in another app, runs outside the sandbox; a program inside could, for example, have Terminal run a script it wrote. Two ways to open what Claude shows you: copy the link in Claude and choose **Open Link from Clipboard** in the shield menu (web and mail links only, after you confirm), or allow opening for the session from the shield menu (Claude restarts). Sign-in pages that Claude opens in your browser need one of the two.

**Apple Events**
:   Claude cannot send Apple Events to other apps ("tell application Terminal to ..."), unless **CLAUDE_APPLE_EVENTS=1**.

**SSH agent**
:   Off. **CLAUDE_SSH_AGENT=1** passes your agent in; only sensible with keys that require a touch or a confirmation for every use.

**Screen recording, accessibility, input monitoring**
:   These need your explicit approval in System Settings > Privacy & Security. macOS attributes Claude's requests to Claude Hardened. Do not grant them to Claude Hardened: they give access to the screen, to keyboard and mouse, or to other apps' windows.

# Restarting Claude

**Restart Claude in Claude's own menu**
:   Restarts only the app. The sandbox, the manager and all permissions granted for this session stay: the new Claude process starts inside the same sandbox, and the manager adopts it.

**Restart Claude in the shield menu**
:   Restarts the app and its sandbox and reads your configuration again; use it after changing a setting. Permissions granted for the session end; **Always** permissions stay. If Claude is still working, it may ask before it quits; if you cancel, the restart is dropped after five minutes. Also available as **claude-sandbox restart**.

**Stop Claude Now in the shield menu**
:   Ends Claude and everything in its sandbox at once, from outside and without asking the app; work the app has not saved is lost. Use it if Claude does not react or does something you did not ask for. Also available as **claude-sandbox stop**, which works even when the manager is gone.

# Keychain

Claude keeps its sign-in encrypted with a key in your login keychain. macOS's keychain access control does on macOS what the keyring bridge does on Linux: the app can use the entries it created itself without asking; for any other entry macOS shows a dialog that names the app, which you should decline unless you expect it. **CLAUDE_KEYCHAIN=0** gives Claude no keychain; you then sign in at every start.

# Start at login and the Claude icon

Start Claude from **Claude Hardened** from now on. The normal Claude icon in Applications, the Dock or Spotlight starts the app without the sandbox and with its own, separate data. Remove Claude from the Dock and keep Claude Hardened there instead. If a second, unconfined Claude appears while the sandboxed one runs, the manager offers to quit it.

Claude's own **Launch at login** setting has no effect inside the sandbox (login items are refused). Use **Start Claude Hardened at Login** in the shield menu instead, and turn off Claude's own login item in System Settings > General > Login Items if it was set earlier.

Claude Hardened asks macOS once to open **claude://** links with Claude Hardened, so such links start Claude in the sandbox (**CLAUDE_URL_HANDLER**).

# Programs

Programs that Claude Code may run from the standard folders (_/bin_, _/usr/bin_, _/usr/sbin_, _/sbin_ and Homebrew's) can be limited.

**CLAUDE_PROGRAMS=all**
:   All programs (default), except those in **CLAUDE_PROGRAMS_BLOCKED**: programs whose purpose is to make macOS act outside the sandbox (open, osascript, launchctl, crontab, sudo and similar). The sandbox refuses what they do anyway; blocking them gives clearer errors.

**CLAUDE_PROGRAMS=allow**
:   Only a profile plus your list: **CLAUDE_PROGRAMS_PROFILE=basic**, **developer** (basic plus git, compilers, Python, Node.js, Homebrew's tools and Apple's developer tools) or **none**, extended with **CLAUDE_PROGRAMS_ALLOW**.

**CLAUDE_PROGRAMS=deny**
:   All programs except those in **CLAUDE_PROGRAMS_DENY**.

Programs that run with administrator rights through the setuid bit, such as _ps_, _top_ and _sudo_, do not start inside the sandbox: macOS refuses them in every sandbox. _pgrep_ and _pkill_ work for the processes inside.

The lists apply when Claude starts. Program lists are a convenience, not a security boundary: Claude Desktop contains a complete Node.js runtime, and programs can be copied or built inside the sandbox. The boundaries that hold are the files, network, services and devices described here.

# Services of other programs, preferences and processes

**Mach services**
:   macOS programs offer services to each other by name. The app may use only Apple's system services, Claude's own and those in **CLAUDE_MACH_ALLOW**. Third-party services, such as password manager helpers, other apps' agents or VPN helpers, are refused. Some Apple services that act outside the sandbox are refused too: login items and background agents, Shortcuts, package installation and administrator password dialogs. A third-party input method needs its service name in **CLAUDE_MACH_ALLOW**.

**UNIX sockets**
:   Programs inside can connect only to sockets in Claude's home folder and the workspaces (and the system's name resolver). Sockets of programs outside, such as ssh-agent, gpg-agent or Docker, are refused unless listed in **CLAUDE_UNIX_SOCKETS_ALLOW**.

**Preferences**
:   The app may change only its own preferences. It cannot change other apps' settings, for example to make Terminal run a command when you next open it.

**Processes**
:   Programs inside cannot signal, inspect or take control of processes outside the sandbox (**CLAUDE_PROCESS_ISOLATION**). They can still see the names of other processes.

**Terminals**
:   Programs that need a pseudo-terminal (_script_, _expect_, terminal emulators) get none by default. macOS gives the terminals of your Terminal windows the same kind of device, so allowing new terminals (**CLAUDE_TERMINALS=1**) also lets programs in the sandbox open those and read what you type there, passwords included. Most tools, including Claude Code and MCP servers, use pipes and do not need a terminal. When a program asks for one, the shield shows a notice.

**Mounting and network devices**
:   Programs inside cannot mount anything: a network share mounted from inside would bypass the network filter, and every mount appears outside the sandbox too. The devices of packet capture (which Wireshark's helper opens to your user) and of the system's SMB client are not available.

# Cowork

Cowork runs its agent in a Linux virtual machine through Apple's Virtualization framework. The virtual machine itself runs in a macOS system service outside this sandbox. Its network does not go through the filter; Cowork's own controls apply there. The folders you give Cowork can only be chosen from what the app can see, and file dialogs inside the sandbox reach the workspaces only. Set **CLAUDE_COWORK=0** if you do not use Cowork; the app then cannot start the virtual machine.

# Updates

Inside the sandbox Claude cannot update itself: its updater runs as a launchd job and writes to _/Applications_, both of which the sandbox refuses. Claude Hardened checks once a day whether a newer Claude is available (**CLAUDE_UPDATES**), using Anthropic's release feed for macOS (the feed Claude's own updater uses), and shows **Update Claude** in the shield menu. The update is downloaded from Anthropic's download server, checked (Anthropic's Developer ID, notarized by Apple, a newer version), and installed while Claude is not running; then Claude starts again in the sandbox. If macOS does not let Claude Hardened replace the app (System Settings > Privacy & Security > App Management), the checked app is shown in Finder for you to drag to Applications. An app installed by your IT department may be updated by them instead.

Before every start, Claude Hardened checks Anthropic's signature on the installed app. It also compares the parts of the app that macOS can start outside the sandbox (URL schemes, document types, login items, extensions, helper programs, entitlements) with builds reviewed before; when they changed, it shows the differences and starts Claude only after you accept them.

# Configuration

System defaults are built into the app; a system-wide file can be placed at _/Library/Application Support/ClaudeHardened/hardened.conf_ (for example by your IT department); your settings are in _~/Library/ClaudeHardened/hardened.conf_. **Open My Configuration** in the shield menu (or **claude-sandbox config**) completes your file with all settings, commented out with their defaults and explanations, above a section with your own settings. Your own lines are kept unchanged (a copy of the file as it was is saved once as _hardened.conf.orig_), and **Always** answers are added at the end. The files use bash syntax and must belong to root or to you. The app never sees the configuration, so it cannot widen its own access. Changes apply at the next start: choose **Restart Claude** in the shield menu.

| Variable | Default | Meaning |
|---------------------------|------------------------|-------------------------|
| CLAUDE_APP | /Applications/Claude.app | The official Claude app |
| CLAUDE_TEAM_ID | Q6L2SF6YDW | Apple team the app must be signed by (Anthropic) |
| CLAUDE_UPDATES | check | Daily check for Claude updates: check or off |
| CLAUDE_WORKSPACES | ( ~/ClaudeWorkspace ) | Folders the app can see; append :ro for read-only |
| CLAUDE_HOME_DIR | ~/Library/ClaudeHardened/home | The app's private home folder |
| CLAUDE_RO_HOME_PATHS | fonts, keyboard layouts, input methods, git identity | Paths of your home shared read-only |
| CLAUDE_EXTRA_RO_PATHS | ( ) | Other paths shared read-only |
| CLAUDE_PATH | Homebrew and system folders | PATH for Claude and its programs |
| CLAUDE_NETWORK | internet | internet, lan, host or none |
| CLAUDE_LAN_ALLOW | ( ) | Local addresses or names allowed: ADDRESS[/PREFIX][:PORT] or NAME[:PORT] |
| CLAUDE_SANDBOX_PORTS | ( ) | Ports on this Mac the sandbox may connect to directly (shared with this Mac); "*" for all |
| CLAUDE_NETWORK_SERVERS | ask | Servers in the sandbox reachable from the network: ask, stop or allow |
| CLAUDE_PROXY_PORT | chosen once | Port of the network filter on 127.0.0.1 |
| CLAUDE_MIC | ask | Microphone: ask, allow or deny |
| CLAUDE_CAMERA | 0 | Camera |
| CLAUDE_OPEN | ask | Opening links, files and apps: ask, allow or deny |
| CLAUDE_APPLE_EVENTS | 0 | Apple Events to other apps |
| CLAUDE_KEYCHAIN | 1 | The login keychain for the sign-in |
| CLAUDE_COWORK | 1 | Cowork's virtual machine |
| CLAUDE_PRINTING | 0 | The system's print service |
| CLAUDE_SSH_AGENT | 0 | Your SSH agent |
| CLAUDE_TERMINALS | 0 | Pseudo-terminals (see "Terminals") |
| CLAUDE_PROGRAMS | all | Programs: all, allow or deny |
| CLAUDE_PROGRAMS_PROFILE | basic | Base list for allow mode: basic, developer or none |
| CLAUDE_PROGRAMS_ALLOW, CLAUDE_PROGRAMS_DENY | ( ) | Additional allowed or blocked program names |
| CLAUDE_PROGRAMS_BLOCKED | open, osascript, launchctl, sudo, ... | Programs blocked in every mode |
| CLAUDE_MACH_FILTER | 1 | Only Apple's, Claude's and listed services |
| CLAUDE_MACH_ALLOW | ( ) | Additional service names, or prefixes ending in * |
| CLAUDE_UNIX_SOCKETS_ALLOW | ( ) | Sockets of programs outside that the app may use |
| CLAUDE_PREFERENCES_FILTER | 1 | The app changes only its own preferences |
| CLAUDE_PROCESS_ISOLATION | 1 | No signals or inspection of processes outside |
| CLAUDE_CHROMIUM_SANDBOX | auto | Chromium's own sandbox: auto, on or off |
| CLAUDE_URL_HANDLER | 1 | claude:// links start Claude in the sandbox |
| CLAUDE_NOTIFY_FIRST_START | 1 | Explanation at the first start |
| CLAUDE_PASS_ENV | ( ) | Environment variables passed in |
| CLAUDE_APP_ARGS, CLAUDE_PROFILE_EXTRA | ( ) | Extra arguments for the app and extra profile lines |

Example: a project folder, read-only specifications and a corporate proxy on the local network.

    CLAUDE_WORKSPACES=( "${HOME}/ClaudeWorkspace" "${HOME}/projects/website"
                        "${HOME}/Documents/specs:ro" )
    CLAUDE_LAN_ALLOW=( "10.20.0.5:3128" )

# Sharing single files

**Share Files with Claude** in the shield menu (or **claude-sandbox share** _FILE_|_FOLDER_...) copies files or folders into the _Inbox_ folder of the first writable workspace. The app gets a copy; the folder the original lives in stays hidden. Existing files of the same name are kept, and the copy gets a name ending in _.~1~_ and so on.

# The claude-sandbox command

The command line is the app's own program. To use it as **claude-sandbox**, link it once:

    sudo mkdir -p /usr/local/bin
    sudo ln -sf "/Applications/Claude Hardened.app/Contents/MacOS/claude-hardened" /usr/local/bin/claude-sandbox

**claude-sandbox status** [**\-\-json**]
:   What Claude may access now.

**claude-sandbox show**
:   Open the status window.

**claude-sandbox allow host** _NAME_|_ADDRESS_[:_PORT_] [**\-\-for** _DURATION_ | **\-\-until-quit** | **\-\-always**]
:   Allow a local server, by default for one hour. Durations such as 15m, 1h or 8h.

**claude-sandbox allow mic**|**open** [**\-\-always**]
:   Allow the microphone, or opening links and files; Claude restarts.

**claude-sandbox revoke** **mic**|**open**|**all**|_ID_|_DESTINATION_
:   Withdraw a permission at once; IDs are shown by **status**.

**claude-sandbox share** _FILE_|_FOLDER_...
:   Copy files into the Inbox folder of the first writable workspace.

**claude-sandbox restart**, **stop**, **config**, **about**, **diagnostics**, **update**
:   As in the shield menu.

**claude-sandbox check**
:   Check the configuration, Claude's signature and review, and whether macOS accepts the sandbox profile, without starting Claude.

**claude-sandbox profile** [**\-\-print**]
:   Write the sandbox profile your configuration produces, without starting Claude.

# Known limitations

- macOS does not allow a sandbox inside a sandbox, so Chromium's own renderer sandbox is usually turned off inside this one (**CLAUDE_CHROMIUM_SANDBOX**). The whole app is confined, but a flaw in the part that displays web content gets the rights of this sandbox rather than the much tighter renderer sandbox. Claude Code's own sandbox setting cannot work inside either; this sandbox takes its place.
- Apple has deprecated the sandbox-exec tool and does not support custom profiles. It works on current macOS and is widely used (Claude Code, Codex, Bazel), but a macOS update can change its behavior. The GitHub workflow of this project tests every build on several macOS versions.
- Prompts for the microphone and for links come from macOS's log of refused operations, which only administrator accounts can follow. On other accounts, use the shield menu; the status window says when prompts are not available.
- Live network grants work for programs that use the proxy settings (browsers, curl, git over HTTPS, Node.js with NODE_USE_ENV_PROXY, Python, most command-line tools). Other protocols to a local address, for example SSH to a server on your network, need a SOCKS-capable client or **CLAUDE_NETWORK=lan**.
- A server in the sandbox that listens on all addresses can be reached from your network until it is stopped (see Network). The launcher notices it within a few seconds; servers that run only briefly, such as those of test suites, may not be noticed.
- UDP is not available inside the sandbox apart from name resolution; WebRTC uses the proxy.
- Java ignores the proxy variables; Claude Hardened passes the proxy to Java programs through JAVA_TOOL_OPTIONS, which makes every Java program print a line "Picked up JAVA_TOOL_OPTIONS" when it starts.
- File dialogs and drag and drop only reach the workspace folders.
- The clipboard is shared, as with every Mac app: the app can read what you copy while it runs.
- The names of other processes and this Mac's hardware and computer name are visible.
- Files in Claude's home folder and the workspaces were written by the app. Anything it writes, such as scripts, Makefiles or git hooks, runs without the sandbox when you execute it yourself. Review it first. Opening such a folder in Finder lets Quick Look and Spotlight read the files outside the sandbox.
- Cowork's virtual machine runs outside the sandbox (see Cowork).
- macOS attributes Claude's requests for Accessibility and Screen Recording (needed for computer use) to Claude Hardened. Granting them lets programs in the sandbox see and control everything on your screen, Terminal included, which removes the sandbox in practice. Grant them only when you need computer use, and remove them in System Settings afterwards.
- Features of Claude that act outside the app are expected not to work in the sandbox, for example Claude in Chrome (which connects Claude to your own Chrome with your sign-ins) and installing artifacts as Mac apps. If one of them works, please report it: it would be a way out of the sandbox.
- The unconfined app can still be started from its own icon (see Start at login and the Claude icon).
- Claude Hardened is signed ad-hoc unless built with a Developer ID; macOS then asks once before the first start, and permissions granted in System Settings may need to be granted again after an update of Claude Hardened.

# Recommended additional measures

**Hardware tokens**
:   Keep SSH and GPG keys on a hardware token such as a YubiKey, or use the Secure Enclave. A compromised program can then use a key only with your touch, and can never copy it.

**Canary file**
:   Place a canary token, for example an AWS key from canarytokens.org, at _~/Library/ClaudeHardened/home/.aws/credentials_. The app has no reason to use it, and any use triggers an alert.

**macOS firewall**
:   Turn on the firewall in System Settings > Network > Firewall. macOS then asks before a program accepts connections from the network, which also covers servers in the sandbox that listen on all addresses.

**Application firewall**
:   Little Snitch, LuLu and similar tools show and limit where programs connect. With Claude Hardened, all of Claude's internet traffic leaves through Claude Hardened itself, so such a tool sees it under that name.

# Troubleshooting

**macOS says the app cannot be opened or its developer cannot be verified**
:   Builds without a Developer ID are not notarized by Apple. Open System Settings > Privacy & Security, scroll down and choose **Open Anyway** next to Claude Hardened, once. On a Mac managed by your organization this may be blocked; ask your IT department.

**"Claude is already running"**
:   Claude runs outside the sandbox (started from its own icon). Let Claude Hardened quit it, or quit it yourself.

**"This version of Claude has changed parts that can run outside the sandbox"**
:   The installed Claude differs from the builds reviewed before in parts macOS can start outside the sandbox. The window lists the differences. Start Claude only if you trust the change.

**"macOS does not accept the sandbox profile"**
:   The profile uses a rule this macOS version does not know. Collect Diagnostics and send the report to the maintainer; in the meantime the setting named in the error (for example **CLAUDE_PROCESS_ISOLATION=0** or **CLAUDE_PREFERENCES_FILTER=0**) can be turned off.

**Claude starts, but its window stays empty or Claude ends at once**
:   Collect Diagnostics: _sandbox-denials.txt_ lists what the sandbox refused. **CLAUDE_CHROMIUM_SANDBOX=off** helps when Chromium's own sandbox fails to start.

**A link in Claude does nothing**
:   Opening links is blocked (see Links, files and other apps). Copy the link and choose **Open Link from Clipboard**, or allow opening for the session.

**A file or folder is not visible**
:   Add the folder with **Add a Workspace Folder**, or copy the file in with **Share Files with Claude**.

**A tool installed in my home folder is not found**
:   Claude's home folder is not yours. Share the tool's folder with **CLAUDE_EXTRA_RO_PATHS** and add it to **CLAUDE_PATH**, or install the tool with Homebrew.

**An MCP server cannot reach the internet**
:   It must use the proxy settings. For Node.js servers, NODE_USE_ENV_PROXY=1 is set (Node.js 24 or newer); older Node.js versions need a proxy-aware HTTP client.

**Sign-in is requested again**
:   Expected once after switching to Claude Hardened: the app uses its own home folder.

**Where are the logs?**
:   _~/Library/ClaudeHardened/state_: _launcher.log_ (why the launcher did or refused something), _sandbox.log_ (every permission decision) and _app.log_ (Claude's own output). **Collect Diagnostics** puts them together with the refusals macOS logged.

# Files

_/Applications/Claude Hardened.app_
:   The launcher and sandbox manager; _Contents/MacOS/claude-hardened_ is also the command line.

_/Applications/Claude.app_
:   The official, unmodified Claude app.

_~/Library/ClaudeHardened/hardened.conf_
:   Your configuration; never visible inside the sandbox.

_/Library/Application Support/ClaudeHardened/hardened.conf_
:   Optional system-wide configuration.

_~/Library/ClaudeHardened/home_
:   Claude's private home folder.

_~/Library/ClaudeHardened/state_
:   Launcher state: the generated profile (_profile.sb_), logs, the proxy port, the accepted review of Claude.

_~/Library/ClaudeHardened/diagnostics_
:   Reports made by Collect Diagnostics.
