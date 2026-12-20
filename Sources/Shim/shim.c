// Claude Hardened - small C helpers for things Swift cannot call directly.
// SPDX-License-Identifier: GPL-2.0-or-later
//
// sandbox_check() is variadic, and on Apple silicon variadic arguments are
// passed differently from fixed ones, so Swift must not call it through a
// plain function pointer. It is looked up at run time (it is not in the public
// SDK headers) and called through a variadic C function pointer, as WebKit
// and Chromium declare it.

#include "shim.h"

#ifdef __APPLE__
#include <dlfcn.h>
#include <errno.h>
#include <libproc.h>
#include <string.h>
#include <sys/proc_info.h>
#include <sys/sysctl.h>
#include <unistd.h>
#include <netinet/in.h>
#include <stdio.h>
#include <mach/mach.h>
#include <mach/mach_traps.h>

#define CH_SANDBOX_FILTER_NONE 0
#define CH_SANDBOX_FILTER_PATH 1
typedef int (*ch_sandbox_check_fn)(pid_t pid, const char *operation, int type, ...);

static ch_sandbox_check_fn ch_sandbox_check(void) {
    static ch_sandbox_check_fn fn = NULL;
    static int looked = 0;
    if (!looked) {
        fn = (ch_sandbox_check_fn)dlsym(RTLD_DEFAULT, "sandbox_check");
        looked = 1;
    }
    return fn;
}

static int ch_no_report_flag(void) {
    const int *flag = (const int *)dlsym(RTLD_DEFAULT, "SANDBOX_CHECK_NO_REPORT");
    return flag ? *flag : 0;
}

typedef int (*ch_sandbox_check_token_fn)(audit_token_t token, const char *operation, int type, ...);

static ch_sandbox_check_token_fn ch_sandbox_check_by_token(void) {
    static ch_sandbox_check_token_fn fn = NULL;
    static int looked = 0;
    if (!looked) {
        fn = (ch_sandbox_check_token_fn)dlsym(RTLD_DEFAULT, "sandbox_check_by_audit_token");
        looked = 1;
    }
    return fn;
}

static int ch_audit_token(pid_t pid, audit_token_t *token) {
    mach_port_t name = MACH_PORT_NULL;
    if (task_name_for_pid(mach_task_self(), pid, &name) != KERN_SUCCESS) return -1;
    mach_msg_type_number_t count = TASK_AUDIT_TOKEN_COUNT;
    kern_return_t kr = task_info(name, TASK_AUDIT_TOKEN, (task_info_t)token, &count);
    mach_port_deallocate(mach_task_self(), name);
    return kr == KERN_SUCCESS ? 0 : -1;
}

/// Asks macOS whether the process may read `path`, in three ways: by process
/// ID without a log entry, by process ID, and by audit token. `how` tells
/// which way answered (1, 2, 3; 0: none), `err` the last error.
static int ch_check_read(pid_t pid, const char *path, int *how, int *err) {
    ch_sandbox_check_fn check = ch_sandbox_check();
    int flag = ch_no_report_flag();
    *how = 0;
    *err = 0;
    if (check) {
        errno = 0;
        int r = check(pid, "file-read-data", CH_SANDBOX_FILTER_PATH | flag, path);
        if (r >= 0) { *how = 1; return r ? 1 : 0; }
        *err = errno;
        if (flag) {
            errno = 0;
            r = check(pid, "file-read-data", CH_SANDBOX_FILTER_PATH, path);
            if (r >= 0) { *how = 2; return r ? 1 : 0; }
            *err = errno;
        }
    }
    ch_sandbox_check_token_fn bytoken = ch_sandbox_check_by_token();
    audit_token_t token;
    if (bytoken && ch_audit_token(pid, &token) == 0) {
        errno = 0;
        int r = bytoken(token, "file-read-data", CH_SANDBOX_FILTER_PATH | flag, path);
        if (r >= 0) { *how = 3; return r ? 1 : 0; }
        *err = errno;
    }
    return -1;
}

int ch_sandbox_denies_read(pid_t pid, const char *path) {
    int how, err;
    return ch_check_read(pid, path, &how, &err);
}

int ch_sandbox_debug(pid_t pid, const char *path, char *buf, int size) {
    int how, err;
    int r = ch_check_read(pid, path, &how, &err);
    static const char *ways[] = { "none", "process ID without log entry", "process ID", "audit token" };
    snprintf(buf, (size_t)size, "answer %d by %s (last error %d); sandbox_check %s, no-report flag 0x%x, "
             "sandbox_check_by_audit_token %s; process sandboxed: %d",
             r, ways[how], err, ch_sandbox_check() ? "found" : "missing", (unsigned)ch_no_report_flag(),
             ch_sandbox_check_by_token() ? "found" : "missing", ch_is_sandboxed(pid));
    return r;
}

int ch_is_sandboxed(pid_t pid) {
    ch_sandbox_check_fn check = ch_sandbox_check();
    if (!check) return -1;
    int r = check(pid, NULL, CH_SANDBOX_FILTER_NONE);
    if (r < 0) return -1;
    return r ? 1 : 0;
}

int ch_list_user_pids(pid_t *pids, int max) {
    int n = proc_listpids(PROC_UID_ONLY, (uint32_t)getuid(), pids, max * (int)sizeof(pid_t));
    if (n <= 0) return 0;
    int count = n / (int)sizeof(pid_t);
    int out = 0;
    for (int i = 0; i < count; i++) {
        if (pids[i] > 0) pids[out++] = pids[i];
    }
    return out;
}

pid_t ch_parent_pid(pid_t pid) {
    struct proc_bsdshortinfo info;
    int n = proc_pidinfo(pid, PROC_PIDT_SHORTBSDINFO, 0, &info, sizeof(info));
    if (n != (int)sizeof(info)) return -1;
    return (pid_t)info.pbsi_ppid;
}

int ch_process_path(pid_t pid, char *buf, int size) {
    int n = proc_pidpath(pid, buf, (uint32_t)size);
    return n > 0 ? n : -1;
}

int ch_listeners(pid_t pid, struct ch_listener *out, int max) {
    int bytes = proc_pidinfo(pid, PROC_PIDLISTFDS, 0, NULL, 0);
    if (bytes <= 0) return 0;
    struct proc_fdinfo fds[1024];
    if (bytes > (int)sizeof(fds)) bytes = (int)sizeof(fds);
    bytes = proc_pidinfo(pid, PROC_PIDLISTFDS, 0, fds, bytes);
    if (bytes <= 0) return 0;
    int nfds = bytes / (int)sizeof(struct proc_fdinfo);
    int n = 0;
    for (int i = 0; i < nfds && n < max; i++) {
        if (fds[i].proc_fdtype != PROX_FDTYPE_SOCKET) continue;
        struct socket_fdinfo si;
        int r = proc_pidfdinfo(pid, fds[i].proc_fd, PROC_PIDFDSOCKETINFO, &si, sizeof(si));
        if (r != (int)sizeof(si)) continue;
        if (si.psi.soi_kind != SOCKINFO_TCP) continue;
        if (si.psi.soi_proto.pri_tcp.tcpsi_state != TSI_S_LISTEN) continue;
        const struct in_sockinfo *ini = &si.psi.soi_proto.pri_tcp.tcpsi_ini;
        memset(&out[n], 0, sizeof(out[n]));
        out[n].port = ntohs((uint16_t)ini->insi_lport);
        if (ini->insi_vflag & INI_IPV6) {
            out[n].family = 6;
            memcpy(out[n].addr, &ini->insi_laddr.ina_6, 16);
        } else {
            out[n].family = 4;
            memcpy(out[n].addr, &ini->insi_laddr.ina_46.i46a_addr4, 4);
        }
        n++;
    }
    return n;
}

int ch_listening_ports(pid_t pid, int *ports, int max) {
    struct ch_listener l[256];
    int n = ch_listeners(pid, l, max < 256 ? max : 256);
    for (int i = 0; i < n; i++) ports[i] = l[i].port;
    return n;
}

#else
// The Linux build of the core tests does not use these.
int ch_sandbox_denies_read(pid_t pid, const char *path) { (void)pid; (void)path; return -1; }
int ch_is_sandboxed(pid_t pid) { (void)pid; return -1; }
int ch_list_user_pids(pid_t *pids, int max) { (void)pids; (void)max; return 0; }
pid_t ch_parent_pid(pid_t pid) { (void)pid; return -1; }
int ch_process_path(pid_t pid, char *buf, int size) { (void)pid; (void)buf; (void)size; return -1; }
int ch_listening_ports(pid_t pid, int *ports, int max) { (void)pid; (void)ports; (void)max; return 0; }
int ch_listeners(pid_t pid, struct ch_listener *out, int max) { (void)pid; (void)out; (void)max; return 0; }
int ch_sandbox_debug(pid_t pid, const char *path, char *buf, int size) { (void)pid; (void)path; if (size > 0) buf[0] = 0; return -1; }
#endif
