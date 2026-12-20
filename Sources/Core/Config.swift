// Claude Hardened - configuration.
// SPDX-License-Identifier: GPL-2.0-or-later
//
// The configuration files use bash syntax, as on Linux (app-misc/claude-desktop
// USE=hardened): /bin/bash reads the defaults, then the system file, then your
// file, and prints every setting back, separated by NUL bytes. The app never
// sees these files, so it cannot widen its own access.

import Foundation
#if canImport(Darwin)
import Darwin
#else
import Glibc
#endif

/// One setting with its default, written as the right-hand side of a bash
/// assignment. `${HOME}` is your real home directory.
struct SettingSpec {
    let name: String
    let isArray: Bool
    let defaultValue: String
}

enum SettingsSchema {
    static let specs: [SettingSpec] = [
        // Files
        SettingSpec(name: "CLAUDE_APP", isArray: false, defaultValue: "\"/Applications/Claude.app\""),
        SettingSpec(name: "CLAUDE_TEAM_ID", isArray: false, defaultValue: "Q6L2SF6YDW"),
        SettingSpec(name: "CLAUDE_WORKSPACES", isArray: true, defaultValue: "( \"${HOME}/ClaudeWorkspace\" )"),
        SettingSpec(name: "CLAUDE_HOME_DIR", isArray: false, defaultValue: "\"${HOME}/Library/ClaudeHardened/home\""),
        SettingSpec(name: "CLAUDE_RO_HOME_PATHS", isArray: true,
                    defaultValue: "( Library/Fonts \"Library/Keyboard Layouts\" \"Library/Input Methods\" .gitconfig .config/git/config )"),
        SettingSpec(name: "CLAUDE_EXTRA_RO_PATHS", isArray: true, defaultValue: "( )"),
        SettingSpec(name: "CLAUDE_PATH", isArray: true,
                    defaultValue: "( /opt/homebrew/bin /opt/homebrew/sbin /usr/local/bin /usr/bin /bin /usr/sbin /sbin )"),
        // Network
        SettingSpec(name: "CLAUDE_NETWORK", isArray: false, defaultValue: "internet"),
        SettingSpec(name: "CLAUDE_LAN_ALLOW", isArray: true, defaultValue: "( )"),
        SettingSpec(name: "CLAUDE_SANDBOX_PORTS", isArray: true, defaultValue: "( )"),
        SettingSpec(name: "CLAUDE_NETWORK_SERVERS", isArray: false, defaultValue: "ask"),
        SettingSpec(name: "CLAUDE_PROXY_PORT", isArray: false, defaultValue: "\"\""),
        // Devices and live permissions
        SettingSpec(name: "CLAUDE_MIC", isArray: false, defaultValue: "ask"),
        SettingSpec(name: "CLAUDE_CAMERA", isArray: false, defaultValue: "0"),
        SettingSpec(name: "CLAUDE_OPEN", isArray: false, defaultValue: "ask"),
        SettingSpec(name: "CLAUDE_APPLE_EVENTS", isArray: false, defaultValue: "0"),
        SettingSpec(name: "CLAUDE_KEYCHAIN", isArray: false, defaultValue: "1"),
        SettingSpec(name: "CLAUDE_COWORK", isArray: false, defaultValue: "1"),
        SettingSpec(name: "CLAUDE_PRINTING", isArray: false, defaultValue: "0"),
        SettingSpec(name: "CLAUDE_SSH_AGENT", isArray: false, defaultValue: "0"),
        SettingSpec(name: "CLAUDE_TERMINALS", isArray: false, defaultValue: "0"),
        // Programs
        SettingSpec(name: "CLAUDE_PROGRAMS", isArray: false, defaultValue: "all"),
        SettingSpec(name: "CLAUDE_PROGRAMS_PROFILE", isArray: false, defaultValue: "basic"),
        SettingSpec(name: "CLAUDE_PROGRAMS_ALLOW", isArray: true, defaultValue: "( )"),
        SettingSpec(name: "CLAUDE_PROGRAMS_DENY", isArray: true, defaultValue: "( )"),
        SettingSpec(name: "CLAUDE_PROGRAMS_BLOCKED", isArray: true,
                    defaultValue: "( open osascript osacompile automator shortcuts launchctl crontab at batch sudo su login )"),
        // System services
        SettingSpec(name: "CLAUDE_MACH_FILTER", isArray: false, defaultValue: "1"),
        SettingSpec(name: "CLAUDE_MACH_ALLOW", isArray: true, defaultValue: "( )"),
        SettingSpec(name: "CLAUDE_UNIX_SOCKETS_ALLOW", isArray: true, defaultValue: "( )"),
        SettingSpec(name: "CLAUDE_PREFERENCES_FILTER", isArray: false, defaultValue: "1"),
        SettingSpec(name: "CLAUDE_PROCESS_ISOLATION", isArray: false, defaultValue: "1"),
        // App
        SettingSpec(name: "CLAUDE_CHROMIUM_SANDBOX", isArray: false, defaultValue: "auto"),
        SettingSpec(name: "CLAUDE_UPDATES", isArray: false, defaultValue: "check"),
        SettingSpec(name: "CLAUDE_URL_HANDLER", isArray: false, defaultValue: "1"),
        SettingSpec(name: "CLAUDE_NOTIFY_FIRST_START", isArray: false, defaultValue: "1"),
        SettingSpec(name: "CLAUDE_PASS_ENV", isArray: true, defaultValue: "( )"),
        SettingSpec(name: "CLAUDE_APP_ARGS", isArray: true, defaultValue: "( )"),
        SettingSpec(name: "CLAUDE_PROFILE_EXTRA", isArray: true, defaultValue: "( )"),
    ]

    static var names: [String] { specs.map { $0.name } }
}

enum NetworkMode: String, CaseIterable { case internet, lan, host, none }
enum AskMode: String { case ask, allow, deny }
enum ProgramsMode: String { case all, allow, deny }
enum ChromiumSandboxMode: String { case auto, on, off }
enum UpdatesMode: String { case check, off }
/// Servers in the sandbox that other computers could reach.
enum NetworkServersMode: String { case ask, stop, allow }

struct Workspace: Equatable {
    var path: String
    var readOnly: Bool
}

/// The effective settings, checked.
struct Settings {
    var app: String
    var teamID: String
    var workspaces: [Workspace]
    var homeDir: String
    var roHomePaths: [String]
    var extraROPaths: [String]
    var path: [String]
    var network: NetworkMode
    var lanAllow: [String]
    var sandboxPorts: [Int]
    /// CLAUDE_SANDBOX_PORTS=( "*" ): every port of this Mac.
    var sandboxAllPorts: Bool
    /// What to do about servers in the sandbox that listen on network addresses.
    var networkServers: NetworkServersMode
    var proxyPort: Int?
    var mic: AskMode
    var camera: Bool
    var open: AskMode
    var appleEvents: Bool
    var keychain: Bool
    var cowork: Bool
    var printing: Bool
    var sshAgent: Bool
    /// Pseudo-terminals (/dev/ptmx, /dev/ttys*); also opens your terminal windows' devices.
    var terminals: Bool
    var programs: ProgramsMode
    var programsProfile: String
    var programsAllow: [String]
    var programsDeny: [String]
    var programsBlocked: [String]
    var machFilter: Bool
    var machAllow: [String]
    var unixSocketsAllow: [String]
    var preferencesFilter: Bool
    var processIsolation: Bool
    var chromiumSandbox: ChromiumSandboxMode
    var updates: UpdatesMode
    var urlHandler: Bool
    var notifyFirstStart: Bool
    var passEnv: [String]
    var appArgs: [String]
    var profileExtra: [String]
    /// The raw values as bash printed them, for diagnostics.
    var raw: [String: [String]]
}

enum ConfigLoader {
    /// The bash program that applies defaults and configuration files and
    /// prints each setting as NAME NUL COUNT NUL VALUE NUL ... . $1 and $2 are
    /// the system and the user file.
    static func loaderScript() -> String {
        var s = "# Claude Hardened configuration reader\n"
        s += "export LC_ALL=C\n"
        for spec in SettingsSchema.specs {
            s += "\(spec.name)=\(spec.defaultValue)\n"
        }
        s += """
        for __ch_conf in "$1" "$2"; do
            [ -n "$__ch_conf" ] && [ -f "$__ch_conf" ] || continue
            . "$__ch_conf" || { echo "claude-hardened: error in $__ch_conf" >&2; exit 3; }
        done
        for __ch_v in \(SettingsSchema.names.joined(separator: " ")); do
            eval "__ch_n=\\${#${__ch_v}[@]}"
            printf '%s\\0%s\\0' "$__ch_v" "$__ch_n"
            eval "for __ch_x in \\"\\${${__ch_v}[@]}\\"; do printf '%s\\\\0' \\"\\$__ch_x\\"; done"
        done

        """
        return s
    }

    /// A configuration file must belong to root or to you and must not be
    /// writable by others; otherwise someone else could change your sandbox.
    static func checkOwnership(_ path: String) throws {
        var st = stat()
        guard lstat(path, &st) == 0 else { return }
        if (st.st_mode & S_IFMT) == S_IFLNK {
            throw HardenedError("\(path) is a symbolic link; use a regular file")
        }
        if st.st_uid != 0 && st.st_uid != getuid() {
            throw HardenedError("\(path) is not owned by root or by you")
        }
        if (st.st_mode & S_IWOTH) != 0 {
            throw HardenedError("\(path) is writable by every user")
        }
    }

    /// Reads defaults, the system file and your file.
    static func load(paths: Paths, bash: String = "/bin/bash") throws -> Settings {
        for f in [paths.systemConfig, paths.userConfig] { try checkOwnership(f) }
        var env: [String: String] = [
            "HOME": paths.realHome,
            "PATH": "/usr/bin:/bin:/usr/sbin:/sbin",
        ]
        let pe = ProcessInfo.processInfo.environment
        for k in ["USER", "LOGNAME", "TMPDIR"] { if let v = pe[k] { env[k] = v } }
        let r = Shell.run(bash, ["--noprofile", "--norc", "-c", loaderScript(), "claude-hardened-config",
                                 paths.systemConfig, paths.userConfig],
                          environment: env, timeout: 30)
        guard r.ok else {
            let msg = r.stderr.trimmingCharacters(in: .whitespacesAndNewlines)
            throw HardenedError("cannot read the configuration: \(msg.isEmpty ? "bash exited with \(r.status)" : msg)")
        }
        let raw = try parseDump(r.stdout)
        return try validate(raw: raw, paths: paths)
    }

    static func parseDump(_ data: Data) throws -> [String: [String]] {
        let parts = data.split(separator: 0, omittingEmptySubsequences: false).map { String(decoding: $0, as: UTF8.self) }
        var i = 0
        var result: [String: [String]] = [:]
        while i + 1 < parts.count {
            let name = parts[i]
            guard let n = Int(parts[i + 1]), n >= 0 else { throw HardenedError("cannot read the configuration (bad count for \(name))") }
            i += 2
            guard i + n <= parts.count else { throw HardenedError("cannot read the configuration (truncated at \(name))") }
            result[name] = Array(parts[i..<(i + n)])
            i += n
            if name == SettingsSchema.names.last { break }
        }
        for n in SettingsSchema.names where result[n] == nil {
            throw HardenedError("cannot read the configuration (\(n) missing)")
        }
        return result
    }

    static func validate(raw: [String: [String]], paths: Paths) throws -> Settings {
        func scalar(_ n: String) -> String { raw[n]?.first ?? "" }
        func array(_ n: String) -> [String] { (raw[n] ?? []).filter { !$0.isEmpty } }
        func bool(_ n: String) throws -> Bool {
            switch scalar(n).lowercased() {
            case "1", "yes", "true", "on": return true
            case "0", "no", "false", "off", "": return false
            default: throw HardenedError("\(n) must be 0 or 1, not '\(scalar(n))'")
            }
        }
        func choice<T: RawRepresentable>(_ n: String, _ type: T.Type, _ allowed: String) throws -> T where T.RawValue == String {
            guard let v = T(rawValue: scalar(n)) else { throw HardenedError("\(n) must be \(allowed), not '\(scalar(n))'") }
            return v
        }
        func absolute(_ n: String, _ p: String) throws -> String {
            guard p.hasPrefix("/") else { throw HardenedError("\(n): '\(p)' is not an absolute path") }
            return p
        }

        let app = try absolute("CLAUDE_APP", scalar("CLAUDE_APP"))
        guard app.hasSuffix(".app") else { throw HardenedError("CLAUDE_APP must name an app bundle (…/Claude.app)") }
        let team = scalar("CLAUDE_TEAM_ID")
        if !team.isEmpty && !(team.count == 10 && team.allSatisfy({ $0.isASCII && ($0.isUppercase || $0.isNumber) })) {
            throw HardenedError("CLAUDE_TEAM_ID must be a 10-character Apple team identifier, not '\(team)'")
        }
        var workspaces: [Workspace] = []
        for entry in array("CLAUDE_WORKSPACES") {
            var p = entry, ro = false
            if p.hasSuffix(":ro") { ro = true; p = String(p.dropLast(3)) }
            else if p.hasSuffix(":rw") { p = String(p.dropLast(3)) }
            workspaces.append(Workspace(path: try absolute("CLAUDE_WORKSPACES", p), readOnly: ro))
        }
        let home = try absolute("CLAUDE_HOME_DIR", scalar("CLAUDE_HOME_DIR"))
        for p in array("CLAUDE_RO_HOME_PATHS") where p.hasPrefix("/") || p.split(separator: "/").contains("..") {
            throw HardenedError("CLAUDE_RO_HOME_PATHS: '\(p)' must be relative to your home directory, without '..'")
        }
        let extra = try array("CLAUDE_EXTRA_RO_PATHS").map { try absolute("CLAUDE_EXTRA_RO_PATHS", $0) }
        let pathDirs = try array("CLAUDE_PATH").map { try absolute("CLAUDE_PATH", $0) }
        var ports: [Int] = []
        var allPorts = false
        for p in array("CLAUDE_SANDBOX_PORTS") {
            if p == "*" { allPorts = true; continue }
            guard let v = Int(p), (1...65535).contains(v) else { throw HardenedError("CLAUDE_SANDBOX_PORTS: '\(p)' is not a port number or *") }
            ports.append(v)
        }
        var proxyPort: Int? = nil
        let pp = scalar("CLAUDE_PROXY_PORT")
        if !pp.isEmpty {
            guard let v = Int(pp), (1024...65535).contains(v) else { throw HardenedError("CLAUDE_PROXY_PORT must be empty or a port from 1024 to 65535") }
            proxyPort = v
        }
        for e in array("CLAUDE_LAN_ALLOW") {
            do { _ = try NetTarget.parse(e) } catch { throw HardenedError("CLAUDE_LAN_ALLOW: \(error)") }
        }
        let profile = scalar("CLAUDE_PROGRAMS_PROFILE")
        guard ["basic", "developer", "none"].contains(profile) else {
            throw HardenedError("CLAUDE_PROGRAMS_PROFILE must be basic, developer or none, not '\(profile)'")
        }
        for n in ["CLAUDE_PROGRAMS_ALLOW", "CLAUDE_PROGRAMS_DENY", "CLAUDE_PROGRAMS_BLOCKED"] {
            for p in array(n) where p.contains("/") && !p.hasPrefix("/") {
                throw HardenedError("\(n): '\(p)' must be a program name or an absolute path")
            }
        }
        let machNameOK: (String) -> Bool = { $0.allSatisfy { $0.isLetter || $0.isNumber || "._-*".contains($0) } }
        for m in array("CLAUDE_MACH_ALLOW") where !machNameOK(m) {
            throw HardenedError("CLAUDE_MACH_ALLOW: '\(m)' is not a service name (letters, digits, '.', '-', '_', and '*' at the end)")
        }
        let sockets = try array("CLAUDE_UNIX_SOCKETS_ALLOW").map { try absolute("CLAUDE_UNIX_SOCKETS_ALLOW", $0) }
        for e in array("CLAUDE_PASS_ENV") where !e.allSatisfy({ $0.isLetter || $0.isNumber || $0 == "_" }) {
            throw HardenedError("CLAUDE_PASS_ENV: '\(e)' is not a variable name")
        }

        return Settings(
            app: app, teamID: team, workspaces: workspaces, homeDir: home,
            roHomePaths: array("CLAUDE_RO_HOME_PATHS"), extraROPaths: extra, path: pathDirs,
            network: try choice("CLAUDE_NETWORK", NetworkMode.self, "internet, lan, host or none"),
            lanAllow: array("CLAUDE_LAN_ALLOW"), sandboxPorts: ports, sandboxAllPorts: allPorts,
            networkServers: try choice("CLAUDE_NETWORK_SERVERS", NetworkServersMode.self, "ask, stop or allow"),
            proxyPort: proxyPort,
            mic: try choice("CLAUDE_MIC", AskMode.self, "ask, allow or deny"),
            camera: try bool("CLAUDE_CAMERA"),
            open: try choice("CLAUDE_OPEN", AskMode.self, "ask, allow or deny"),
            appleEvents: try bool("CLAUDE_APPLE_EVENTS"),
            keychain: try bool("CLAUDE_KEYCHAIN"), cowork: try bool("CLAUDE_COWORK"),
            printing: try bool("CLAUDE_PRINTING"), sshAgent: try bool("CLAUDE_SSH_AGENT"),
            terminals: try bool("CLAUDE_TERMINALS"),
            programs: try choice("CLAUDE_PROGRAMS", ProgramsMode.self, "all, allow or deny"),
            programsProfile: profile,
            programsAllow: array("CLAUDE_PROGRAMS_ALLOW"), programsDeny: array("CLAUDE_PROGRAMS_DENY"),
            programsBlocked: array("CLAUDE_PROGRAMS_BLOCKED"),
            machFilter: try bool("CLAUDE_MACH_FILTER"), machAllow: array("CLAUDE_MACH_ALLOW"),
            unixSocketsAllow: sockets,
            preferencesFilter: try bool("CLAUDE_PREFERENCES_FILTER"),
            processIsolation: try bool("CLAUDE_PROCESS_ISOLATION"),
            chromiumSandbox: try choice("CLAUDE_CHROMIUM_SANDBOX", ChromiumSandboxMode.self, "auto, on or off"),
            updates: try choice("CLAUDE_UPDATES", UpdatesMode.self, "check or off"),
            urlHandler: try bool("CLAUDE_URL_HANDLER"),
            notifyFirstStart: try bool("CLAUDE_NOTIFY_FIRST_START"),
            passEnv: array("CLAUDE_PASS_ENV"), appArgs: array("CLAUDE_APP_ARGS"),
            profileExtra: array("CLAUDE_PROFILE_EXTRA"), raw: raw)
    }
}

/// Changes to your configuration file made by the launcher: "Always"
/// decisions and the completed list of settings.
enum ConfigWriter {
    static let ownSettingsMarker = "# ======================== Your own settings (kept as you wrote them) ========================"

    /// Quotes a value for bash.
    static func bashQuote(_ s: String) -> String {
        return "\"" + s.replacingOccurrences(of: "\\", with: "\\\\")
            .replacingOccurrences(of: "\"", with: "\\\"")
            .replacingOccurrences(of: "$", with: "\\$")
            .replacingOccurrences(of: "`", with: "\\`") + "\""
    }

    /// Appends a line such as CLAUDE_LAN_ALLOW+=( "nas.lan:8080" ), with a
    /// comment that says when and why.
    static func appendAlways(paths: Paths, line: String, reason: String) throws {
        try FileSystem.makePrivateDirectory(paths.base)
        let stamp = ISO8601DateFormatter().string(from: Date())
        var text = ""
        if let existing = FileSystem.readString(paths.userConfig), !existing.isEmpty, !existing.hasSuffix("\n") {
            text += "\n"
        }
        text += "# \(stamp): \(reason) (added by Claude Hardened)\n\(line)\n"
        FileSystem.append(text, to: paths.userConfig)
        _ = chmod(paths.userConfig, 0o600)
    }

    /// Your file, completed with every setting (commented out, with its
    /// default and explanation) above your own lines. The commented part is
    /// written again from the current defaults each time, so settings added by
    /// later versions appear too; your own lines are never changed. A copy of
    /// the file as it was before the first completion is kept as .orig.
    static func complete(paths: Paths, template: String) throws {
        try FileSystem.makePrivateDirectory(paths.base)
        let existing = FileSystem.readString(paths.userConfig) ?? ""
        var own: String
        if let r = existing.range(of: ownSettingsMarker + "\n") {
            own = String(existing[r.upperBound...])
        } else if let r = existing.range(of: ownSettingsMarker) {
            own = String(existing[r.upperBound...])
        } else {
            own = existing
            if !existing.isEmpty && !FileSystem.exists(paths.userConfig + ".orig") {
                try FileSystem.writeString(existing, to: paths.userConfig + ".orig")
            }
        }
        if own.hasPrefix("\n") { own.removeFirst() }
        var head = ""
        for line in template.split(separator: "\n", omittingEmptySubsequences: false) {
            if line.isEmpty || line.hasPrefix("#") { head += line + "\n" }
            else { head += "#" + line + "\n" }
        }
        while head.hasSuffix("\n\n") { head.removeLast() }
        let text = head + "\n" + ownSettingsMarker + "\n" + own
        try FileSystem.writeString(text, to: paths.userConfig)
    }
}
