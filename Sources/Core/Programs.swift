// Claude Hardened - program lists.
// SPDX-License-Identifier: GPL-2.0-or-later
//
// Program lists are a convenience, not a security boundary (see "Programs" in
// the documentation): Claude Desktop contains a complete Node.js runtime, and
// programs can be copied or built inside the sandbox. The boundaries that hold
// are the file, network and service rules of the profile.

import Foundation

enum Programs {
    /// The standard program folders that the lists apply to.
    static let standardDirs = ["/bin", "/usr/bin", "/usr/sbin", "/sbin",
                               "/opt/homebrew/bin", "/opt/homebrew/sbin", "/usr/local/bin", "/usr/local/sbin"]

    /// Folders denied as a whole in allow mode. Homebrew's commands are links
    /// into its Cellar, and the sandbox checks the file a link leads to, so
    /// the whole prefix is closed and allowed programs are opened one by one.
    static let allowModeClosedDirs = ["/bin", "/usr/bin", "/usr/sbin", "/sbin",
                                      "/opt/homebrew", "/usr/local", "/opt/local"]

    static let basic: [String] = [
        "sh", "bash", "zsh", "dash", "env", "ls", "cat", "cp", "mv", "rm", "mkdir", "rmdir", "ln", "chmod",
        "touch", "head", "tail", "wc", "sort", "uniq", "cut", "tr", "tee", "date", "echo", "printf", "pwd",
        "basename", "dirname", "realpath", "readlink", "stat", "test", "[", "true", "false", "sleep", "seq",
        "yes", "id", "whoami", "uname", "du", "df", "mktemp", "od", "md5", "shasum", "base64", "expr",
        "paste", "join", "comm", "split", "fold", "fmt", "nl", "tail", "timeout", "install", "find", "xargs",
        "grep", "egrep", "fgrep", "sed", "awk", "diff", "cmp", "diff3", "sdiff", "patch", "tar", "bsdtar",
        "gzip", "gunzip", "zcat", "xz", "unxz", "xzcat", "bzip2", "bunzip2", "bzcat", "zstd", "less", "more",
        "file", "which", "ps", "kill", "locale", "sw_vers", "getconf", "ditto", "plutil", "mdls", "sysctl",
        "hostname", "tput", "stty", "column", "rev", "iconv", "unzip", "zip",
    ]

    static let developer: [String] = basic + [
        "git", "make", "cmake", "ninja", "meson", "gcc", "g++", "cc", "c++", "cpp", "clang", "clang++", "ld",
        "as", "ar", "nm", "objdump", "otool", "strip", "lipo", "codesign", "pkg-config", "pkgconf", "python3",
        "python", "pip3", "pip", "perl", "ruby", "node", "npm", "npx", "corepack", "pnpm", "yarn", "bun",
        "deno", "uv", "uvx", "rg", "fd", "jq", "yq", "curl", "wget", "go", "cargo", "rustc", "rustup", "java",
        "javac", "swift", "swiftc", "xcrun", "xcodebuild", "xcode-select", "brew", "gh", "docker",
    ]

    /// Folders of Apple's developer tools; the /usr/bin commands git, clang,
    /// python3 and others are small launchers that run programs from there.
    static let developerToolDirs = ["/Library/Developer/CommandLineTools",
                                    "/Applications/Xcode.app/Contents/Developer"]

    /// Every existing file a program name leads to in the standard folders:
    /// the path itself and, for links, the file it finally leads to.
    static func resolve(_ name: String, extraDirs: [String] = []) -> [String] {
        var out: [String] = []
        let candidates = name.hasPrefix("/") ? [name] : (standardDirs + extraDirs).map { $0 + "/" + name }
        for c in candidates where FileSystem.exists(c) {
            if !out.contains(c) { out.append(c) }
            if let r = FileSystem.canonicalPath(c), !out.contains(r) { out.append(r) }
        }
        return out
    }

    static func profileList(_ profile: String) -> [String] {
        switch profile {
        case "developer": return developer
        case "basic": return basic
        default: return []
        }
    }
}
