// Claude Hardened - start the official Claude Desktop app in a macOS sandbox.
// SPDX-License-Identifier: GPL-2.0-or-later
//
// Started from its icon, the app is the sandbox manager (menu bar shield).
// Started with a command (also through the claude-sandbox link), it is the
// command line that talks to the running manager.

import AppKit

let arguments = CommandLine.arguments
if arguments.count > 1, CLI.commands.contains(arguments[1]) {
    exit(CLI.run(Array(arguments.dropFirst())))
}
if (arguments.first.map { ($0 as NSString).lastPathComponent }) == "claude-sandbox" {
    print(CLI.usage)
    exit(0)
}

let application = NSApplication.shared
let manager = Manager()
application.delegate = manager
application.setActivationPolicy(.accessory)
application.run()
