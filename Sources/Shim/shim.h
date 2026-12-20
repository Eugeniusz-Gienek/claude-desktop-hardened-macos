// Claude Hardened - small C helpers for things Swift cannot call directly.
// SPDX-License-Identifier: GPL-2.0-or-later
#ifndef CLAUDE_HARDENED_SHIM_H
#define CLAUDE_HARDENED_SHIM_H

#include <sys/types.h>

/// 1 if the process may not read `path` under its sandbox (it is in a
/// sandbox that denies it), 0 if it may, -1 if macOS could not tell.
/// The check is not reported as a violation in the system log.
int ch_sandbox_denies_read(pid_t pid, const char *path);

/// As ch_sandbox_denies_read, and describes into `buf` how macOS answered
/// (for the smoke test and diagnostics).
int ch_sandbox_debug(pid_t pid, const char *path, char *buf, int size);

/// 1 if the process runs in any sandbox, 0 if not, -1 on error.
int ch_is_sandboxed(pid_t pid);

/// Fills `pids` with the process IDs of this user; returns the count.
int ch_list_user_pids(pid_t *pids, int max);

/// The parent process ID, or -1.
pid_t ch_parent_pid(pid_t pid);

/// The executable path of a process into `buf`; returns its length or -1.
int ch_process_path(pid_t pid, char *buf, int size);

/// TCP ports the process listens on (IPv4 and IPv6); returns the count.
int ch_listening_ports(pid_t pid, int *ports, int max);

/// A TCP socket a process listens on: its port and local address
/// (family 4 with 4 bytes, or family 6 with 16 bytes).
struct ch_listener {
    int port;
    int family;
    unsigned char addr[16];
};

/// The TCP sockets the process listens on; returns the count.
int ch_listeners(pid_t pid, struct ch_listener *out, int max);

#endif
