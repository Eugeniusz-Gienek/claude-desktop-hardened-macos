# Testing Claude Hardened on a Mac

Thank you for testing. This guide takes about 30 to 45 minutes. Please use your **personal Mac** for the first round, not a Mac managed by your organization: an unsigned test build may be blocked there, and installing it may require approval from your IT department.

You need macOS 13 or newer and an administrator account (the default for the first account on a personal Mac).

## What to send back

For each step, note **OK** or what happened instead. At the end, and whenever something does not work, choose **Collect Diagnostics** in the shield menu and send the `.zip` file it shows in Finder. The report contains settings, folder names, logs and the names of servers Claude reached, but no conversations; please look through it before sending.

## 1. Installation

1. If Claude is not installed: install it from claude.ai/download into Applications.
2. Open the `ClaudeHardened-….dmg` file and drag **Claude Hardened** onto **Applications**.
3. Quit Claude if it is running (Claude > Quit Claude).
4. Open **Claude Hardened** from Applications.
   - Expected: macOS refuses ("cannot be opened" or "Apple could not verify"). Open **System Settings > Privacy & Security**, scroll down, choose **Open Anyway** next to Claude Hardened, and confirm.
5. Expected: a green shield appears in the menu bar, Claude opens, and a window explains the sandbox. You may be asked whether Claude Hardened may open **claude://** links; choose to allow it.
6. Sign in to Claude (once more; the sandbox keeps its own sign-in).

Please note the macOS version (Apple menu > About This Mac) and whether the Mac has Apple silicon or Intel.

## 2. Chat

1. Start a chat and send a few messages. Expected: works as usual.
2. Ask Claude to search the web for something current. Expected: works.
3. Click a link in an answer. Expected: nothing opens (links are blocked by default).
4. Right-click the link (or select it) and copy it, then choose **Open Link from Clipboard** in the shield menu. Expected: after you confirm, the link opens in your browser.
5. In the shield menu choose **Links and files: blocked - Allow…** > **Allow Until Claude Quits**. Expected: Claude restarts; links now open directly; the shield turns yellow. Then choose **Links and files: allowed - Block Again**. Expected: Claude restarts; the shield is green again.

## 3. Files

1. In Finder, open your home folder: there is a new folder **ClaudeWorkspace**. Put a small text file into it.
2. Ask Claude Code (Code tab) to read that file and to create a new file next to it. Expected: works.
3. Ask Claude Code to list your home folder or read a file in your Documents folder. Expected: refused ("Operation not permitted").
4. Ask Claude Code to read `~/.ssh` or `~/Library/Preferences`. Expected: refused.
5. Choose **Share Files with Claude…** in the shield menu and pick any file. Expected: a copy appears in `ClaudeWorkspace/Inbox`, and Claude can read it.
6. Choose **Add a Workspace Folder…**, pick a project folder, and let Claude restart. Expected: Claude can now work in that folder.

## 4. Claude Code and MCP servers

1. In the Code tab, run a small task that uses the terminal (for example: create a Python or Node.js script and run it). Expected: works.
2. Ask Claude Code to install a package (`npm install`, `pip install --user`). Expected: works through the network filter.
3. If you use MCP servers: add one as usual (Settings > Developer, or the configuration file). Note that the configuration now lives in Claude's own home folder (**Open Claude's Home Folder** in the shield menu). Expected: the server starts; servers that need the internet reach it.
4. Ask Claude Code to start a small web server in the workspace and fetch a page from it (for example `python3 -m http.server 8765 --bind 127.0.0.1` in the background, then `curl http://127.0.0.1:8765/`). Expected: works, and no notice appears. If your projects have tests that start servers, run one.
5. Ask Claude Code to start the same server without `--bind 127.0.0.1` (it then listens on all addresses). Expected: within a few seconds a notice says the server is reachable from your network; **Stop It** ends the server.
6. Ask Claude Code to run `open -a Calculator`. Expected: refused; Calculator does not start.
7. Note any message "A program wanted a terminal" from the shield, with what you were doing at the time. Pseudo-terminals are off by default (see "Terminals" in the documentation); this shows whether your work needs them.
8. If you use Claude in Chrome or install artifacts as Mac apps: try them once and note whether they work. They are expected not to work in the sandbox; if one does, please report it.

## 5. Cowork

1. Start a Cowork task that writes a file into a workspace folder. Expected: works.
2. Note anything Cowork cannot do that works without the sandbox.

## 6. Local network and this Mac

1. If you have a device on your network with a web page (a router, printer or NAS), ask Claude Code to fetch it with `curl http://ADDRESS/`. Expected: a panel at the top right says that Claude tried to reach a device on your local network.
2. Choose **Review…**, keep **1 hour** and choose **Allow**. Expected: the shield turns yellow; the same request now works; the address is listed in the shield menu with the time left.
3. In the shield menu, choose the address > **Revoke**. Expected: the request is refused again.

## 7. Microphone

1. If you use voice input in Claude, try it. Expected: it does not work yet. With an administrator account, a panel may say that Claude tried to use the microphone.
2. Choose **Microphone: off - Allow…** > **Allow Until Claude Quits**. Expected: Claude restarts; macOS asks whether Claude Hardened may use the microphone; voice input then works and macOS shows its microphone indicator.

## 8. Restart, stop, update, login

1. In Claude's own menu choose restart (if available) or quit and reopen Claude Hardened. Expected: Claude comes back in the sandbox (green shield).
2. Shield menu > **Restart Claude**. Expected: Claude restarts.
3. Shield menu > **Stop Claude Now**. Expected: after a confirmation, Claude ends at once and the shield disappears.
4. Open Claude Hardened again, then shield menu > **Check for Claude Updates…**. Note what it says.
5. Open the normal **Claude** app from Applications while Claude Hardened runs. Expected: within about 20 seconds a panel offers to quit the second, unconfined Claude.

## 9. Your impressions

- Anything that was confusing, slow or worded unclearly.
- Anything you use daily in Claude that did not work.
- Whether you would use it day to day.

Finally, choose **Collect Diagnostics** and send the report. Thank you.
