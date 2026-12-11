// SPDX-License-Identifier: GPL-2.0-only OR MIT
// Aegis Stage 3.5 CO-RE eBPF Sensor Suite

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>

char LICENSE[] SEC("license") = "Dual MIT/GPL";

#define MAX_PATH_LEN 256
#define MAX_COMM_LEN 16
#define MAX_AUX_STR_LEN 64

#define FMODE_WRITE 0x2

#define AF_UNIX  1
#define AF_INET  2
#define AF_INET6 10

#define PROT_WRITE 0x2
#define PROT_EXEC  0x4

#define S_IXUSR 00100
#define S_IXGRP 00010
#define S_IXOTH 00001
#define S_IXALL (S_IXUSR | S_IXGRP | S_IXOTH)

#define S_IFMT   0170000
#define S_IFSOCK 0140000

enum ebpf_event_kind {
    EVT_EXEC                   = 1,
    EVT_OPEN_SENSITIVE         = 2,
    EVT_PTRACE                 = 3,
    EVT_MEMFD_CREATE           = 4,
    EVT_MPROTECT_EXEC          = 5,
    EVT_MMAP_EXEC              = 6,
    EVT_CHMOD_EXEC             = 7,
    EVT_OPEN_PERSISTENCE_WRITE = 8,
    EVT_NET_CONNECT            = 9,
    EVT_DUP_STDIO              = 10,
    EVT_FORK                   = 11,
    EVT_EXIT                   = 12,
};

#define EVT_KIND_MAX 16

struct path_scratch {
    char buf[MAX_PATH_LEN];
};

struct bpf_aegis_event {
    __u64 ts_ns;
    __u64 start_time_ns;
    __u64 parent_start_time_ns;
    __u32 kind;
    __u32 pid;
    __u32 tgid;
    __u32 ppid;
    __u32 uid;
    __u32 gid;
    __u32 target_pid;
    __u32 flags_or_mode;
    __u64 aux_value;
    __u16 net_family;
    __u16 net_port;
    __u8  net_addr[16];
    char comm[MAX_COMM_LEN];
    char parent_comm[MAX_COMM_LEN];
    char aux_str[MAX_AUX_STR_LEN];
    char path[MAX_PATH_LEN];
    __u8  fd_is_socket;
    __u8  _pad;
    __u16 fd_socket_family;
};

// Map of PIDs ignored in-kernel (aegisd, aegis-scand, PID 1, PID 2)
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 64);
    __type(key, __u32);
    __type(value, __u8);
} ignored_pids SEC(".maps");

// Per-CPU scratch buffer so path resolution never overflows the 512-byte BPF stack
struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct path_scratch);
} scratch_map SEC(".maps");

// Ring buffer for streaming security events to userspace (default 4 MiB; resized before load from config.toml)
struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 4 * 1024 * 1024);
} events_rb SEC(".maps");

// Index 0: dropped ringbuffer events counter
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 4);
    __type(key, __u32);
    __type(value, __u64);
} stats_map SEC(".maps");

// Per-event-kind ringbuffer reserve failure counters (indexed by enum ebpf_event_kind)
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, EVT_KIND_MAX);
    __type(key, __u32);
    __type(value, __u64);
} drop_counts_by_kind SEC(".maps");

static __always_inline bool is_ignored_tgid(__u32 tgid)
{
    if (tgid <= 2)
        return true;
    __u8 *val = bpf_map_lookup_elem(&ignored_pids, &tgid);
    return val != NULL;
}

static __always_inline void record_drop(__u32 kind)
{
    __u32 key = 0;
    __u64 *cnt = bpf_map_lookup_elem(&stats_map, &key);
    if (cnt)
        __sync_fetch_and_add(cnt, 1);

    if (kind < EVT_KIND_MAX) {
        __u32 kind_key = kind;
        __u64 *kind_cnt = bpf_map_lookup_elem(&drop_counts_by_kind, &kind_key);
        if (kind_cnt)
            __sync_fetch_and_add(kind_cnt, 1);
    }
}

static __always_inline __u64 read_task_leader_start_ns(struct task_struct *t)
{
    if (!t)
        return 0;
    struct task_struct *leader = BPF_CORE_READ(t, group_leader);
    if (leader)
        return BPF_CORE_READ(leader, start_time);
    return BPF_CORE_READ(t, start_time);
}

static __always_inline void fill_common_task_fields(struct bpf_aegis_event *ev)
{
    __u64 pid_tgid = bpf_get_current_pid_tgid();
    __u64 uid_gid = bpf_get_current_uid_gid();
    struct task_struct *task = (struct task_struct *)bpf_get_current_task_btf();

    ev->ts_ns = bpf_ktime_get_ns();
    ev->pid = (__u32)pid_tgid;
    ev->tgid = (__u32)(pid_tgid >> 32);
    ev->uid = (__u32)uid_gid;
    ev->gid = (__u32)(uid_gid >> 32);
    ev->start_time_ns = read_task_leader_start_ns(task);
    bpf_get_current_comm(&ev->comm, sizeof(ev->comm));

    struct task_struct *parent = BPF_CORE_READ(task, real_parent);
    if (parent) {
        ev->ppid = BPF_CORE_READ(parent, tgid);
        ev->parent_start_time_ns = read_task_leader_start_ns(parent);
        BPF_CORE_READ_STR_INTO(&ev->parent_comm, parent, comm);
    }
}

static __always_inline bool has_prefix_at(const char *buf, __u32 off, const char *prefix, int len)
{
    #pragma unroll
    for (int i = 0; i < 24; i++) {
        if (i >= len)
            break;
        __u32 idx = (off + i) & 0xFF;
        if (buf[idx] != prefix[i])
            return false;
    }
    return true;
}

static __always_inline __u32 find_home_user_slash(const char *buf)
{
    #pragma unroll
    for (__u32 i = 6; i < 46; i++) {
        char c = buf[i];
        if (c == '\0')
            break;
        if (c == '/')
            return i;
    }
    return 0;
}

static __always_inline bool is_sensitive_subpath(const char *buf, __u32 slash_off)
{
    if (has_prefix_at(buf, slash_off, "/.ssh/", 6) ||
        has_prefix_at(buf, slash_off, "/.ssh\0", 6))
        return true;
    if (has_prefix_at(buf, slash_off, "/.gnupg/", 8) ||
        has_prefix_at(buf, slash_off, "/.gnupg\0", 8))
        return true;
    if (has_prefix_at(buf, slash_off, "/.mozilla/firefox/", 18))
        return true;
    if (has_prefix_at(buf, slash_off, "/.config/google-chrome/", 23))
        return true;
    if (has_prefix_at(buf, slash_off, "/.config/chromium/", 18))
        return true;
    if (has_prefix_at(buf, slash_off, "/.config/BraveSoftware/", 23))
        return true;
    return false;
}

static __always_inline bool is_sensitive_path(const char *buf)
{
    if (has_prefix_at(buf, 0, "/etc/shadow", 11) ||
        has_prefix_at(buf, 0, "/etc/gshadow", 12))
        return true;

    if (has_prefix_at(buf, 0, "/root/", 6)) {
        if (is_sensitive_subpath(buf, 5))
            return true;
    }

    if (has_prefix_at(buf, 0, "/home/", 6)) {
        __u32 slash_pos = find_home_user_slash(buf);
        if (slash_pos >= 6 && is_sensitive_subpath(buf, slash_pos))
            return true;
    }
    return false;
}

static __always_inline bool is_persistence_home_subpath(const char *buf, __u32 slash_off)
{
    if (has_prefix_at(buf, slash_off, "/.bashrc", 8))
        return true;
    if (has_prefix_at(buf, slash_off, "/.bash_profile", 14))
        return true;
    if (has_prefix_at(buf, slash_off, "/.profile", 9))
        return true;
    if (has_prefix_at(buf, slash_off, "/.zshrc", 7))
        return true;
    if (has_prefix_at(buf, slash_off, "/.config/autostart", 18))
        return true;
    if (has_prefix_at(buf, slash_off, "/.config/systemd/user", 21))
        return true;
    if (has_prefix_at(buf, slash_off, "/.config/environment.d", 22))
        return true;
    if (has_prefix_at(buf, slash_off, "/.ssh/authorized_keys", 21))
        return true;
    return false;
}

static __always_inline bool is_persistence_path(const char *buf)
{
    if (has_prefix_at(buf, 0, "/etc/cron", 9) ||
        has_prefix_at(buf, 0, "/var/spool/cron", 15) ||
        has_prefix_at(buf, 0, "/etc/systemd/system", 19) ||
        has_prefix_at(buf, 0, "/etc/ld.so.preload", 18) ||
        has_prefix_at(buf, 0, "/etc/profile.d", 14))
        return true;

    if (has_prefix_at(buf, 0, "/root/", 6)) {
        if (is_persistence_home_subpath(buf, 5))
            return true;
    }

    if (has_prefix_at(buf, 0, "/home/", 6)) {
        __u32 slash_pos = find_home_user_slash(buf);
        if (slash_pos >= 6 && is_persistence_home_subpath(buf, slash_pos))
            return true;
    }
    return false;
}

static __always_inline bool is_watched_chmod_path(const char *buf)
{
    if (has_prefix_at(buf, 0, "/tmp/", 5) ||
        has_prefix_at(buf, 0, "/dev/shm/", 9) ||
        has_prefix_at(buf, 0, "/var/tmp/", 9))
        return true;

    if (has_prefix_at(buf, 0, "/home/", 6)) {
        __u32 slash_pos = find_home_user_slash(buf);
        if (slash_pos >= 6 && has_prefix_at(buf, slash_pos, "/Downloads/", 11))
            return true;
    }
    return false;
}

// 1. Hook: tp_btf/sched_process_fork
SEC("tp_btf/sched_process_fork")
int BPF_PROG(handle_sched_process_fork, struct task_struct *parent, struct task_struct *child)
{
    __u32 child_pid = BPF_CORE_READ(child, pid);
    __u32 child_tgid = BPF_CORE_READ(child, tgid);
    // Only track new processes (thread-group leaders), not pthread creations
    if (child_pid != child_tgid || child_tgid <= 2)
        return 0;

    if (is_ignored_tgid(child_tgid))
        return 0;

    struct bpf_aegis_event *ev = bpf_ringbuf_reserve(&events_rb, sizeof(*ev), 0);
    if (!ev) {
        record_drop(EVT_FORK);
        return 0;
    }

    __builtin_memset(ev, 0, sizeof(*ev));
    ev->ts_ns = bpf_ktime_get_ns();
    ev->kind = EVT_FORK;
    ev->pid = child_pid;
    ev->tgid = child_tgid;
    ev->start_time_ns = read_task_leader_start_ns(child);
    ev->ppid = BPF_CORE_READ(parent, tgid);
    ev->parent_start_time_ns = read_task_leader_start_ns(parent);
    ev->uid = BPF_CORE_READ(child, real_cred, uid.val);
    ev->gid = BPF_CORE_READ(child, real_cred, gid.val);
    BPF_CORE_READ_STR_INTO(&ev->comm, child, comm);
    BPF_CORE_READ_STR_INTO(&ev->parent_comm, parent, comm);

    bpf_ringbuf_submit(ev, 0);
    return 0;
}

// 2. Hook: tp_btf/sched_process_exec (uses bprm->filename and bprm->file directly)
SEC("tp_btf/sched_process_exec")
int BPF_PROG(handle_sched_process_exec, struct task_struct *p, pid_t old_pid, struct linux_binprm *bprm)
{
    __u64 pid_tgid = bpf_get_current_pid_tgid();
    __u32 tgid = (__u32)(pid_tgid >> 32);
    if (is_ignored_tgid(tgid))
        return 0;

    struct bpf_aegis_event *ev = bpf_ringbuf_reserve(&events_rb, sizeof(*ev), 0);
    if (!ev) {
        record_drop(EVT_EXEC);
        return 0;
    }

    __builtin_memset(ev, 0, sizeof(*ev));
    fill_common_task_fields(ev);
    ev->kind = EVT_EXEC;

    const char *fname = BPF_CORE_READ(bprm, filename);
    if (fname)
        bpf_probe_read_kernel_str(ev->path, sizeof(ev->path), fname);

    // Also inspect bprm->file->f_path.dentry->d_name.name (catches memfd:/anon_inode executions)
    struct file *bfile = BPF_CORE_READ(bprm, file);
    if (bfile) {
        const unsigned char *dname = BPF_CORE_READ(bfile, f_path.dentry, d_name.name);
        if (dname)
            bpf_probe_read_kernel_str(ev->aux_str, sizeof(ev->aux_str), dname);
    }

    bpf_ringbuf_submit(ev, 0);
    return 0;
}

// 3. Hook: tp_btf/sched_process_exit
SEC("tp_btf/sched_process_exit")
int BPF_PROG(handle_sched_process_exit, struct task_struct *p)
{
    __u32 pid = BPF_CORE_READ(p, pid);
    __u32 tgid = BPF_CORE_READ(p, tgid);
    if (pid != tgid || tgid <= 2 || is_ignored_tgid(tgid))
        return 0;

    struct bpf_aegis_event *ev = bpf_ringbuf_reserve(&events_rb, sizeof(*ev), 0);
    if (!ev) {
        record_drop(EVT_EXIT);
        return 0;
    }

    __builtin_memset(ev, 0, sizeof(*ev));
    ev->ts_ns = bpf_ktime_get_ns();
    ev->kind = EVT_EXIT;
    ev->pid = pid;
    ev->tgid = tgid;
    ev->start_time_ns = read_task_leader_start_ns(p);
    BPF_CORE_READ_STR_INTO(&ev->comm, p, comm);

    bpf_ringbuf_submit(ev, 0);
    return 0;
}

// 4. Hook: fentry/security_file_open (sensitive reads + persistence writes via bpf_d_path)
SEC("fentry/security_file_open")
int BPF_PROG(handle_security_file_open, struct file *file)
{
    __u64 pid_tgid = bpf_get_current_pid_tgid();
    __u32 tgid = (__u32)(pid_tgid >> 32);
    if (is_ignored_tgid(tgid))
        return 0;

    __u32 zero = 0;
    struct path_scratch *scratch = bpf_map_lookup_elem(&scratch_map, &zero);
    if (!scratch)
        return 0;

    long d_ret = bpf_d_path(&file->f_path, scratch->buf, sizeof(scratch->buf));
    if (d_ret < 0)
        return 0;

    fmode_t f_mode = BPF_CORE_READ(file, f_mode);
    unsigned int f_flags = BPF_CORE_READ(file, f_flags);
    bool write_intent = (f_mode & FMODE_WRITE) || (f_flags & 0x3);

    __u32 evt_kind = 0;
    if (write_intent && is_persistence_path(scratch->buf)) {
        evt_kind = EVT_OPEN_PERSISTENCE_WRITE;
    } else if (is_sensitive_path(scratch->buf)) {
        evt_kind = EVT_OPEN_SENSITIVE;
    } else {
        return 0;
    }

    struct bpf_aegis_event *ev = bpf_ringbuf_reserve(&events_rb, sizeof(*ev), 0);
    if (!ev) {
        record_drop(evt_kind);
        return 0;
    }

    __builtin_memset(ev, 0, sizeof(*ev));
    fill_common_task_fields(ev);
    ev->kind = evt_kind;
    ev->flags_or_mode = (__u32)f_mode;
    ev->aux_value = (__u64)f_flags;
    bpf_probe_read_kernel(ev->path, sizeof(ev->path), scratch->buf);

    bpf_ringbuf_submit(ev, 0);
    return 0;
}

// 5. Hook: fentry/security_socket_connect (AF_INET and AF_INET6 outbound connections; AF_UNIX ignored)
SEC("fentry/security_socket_connect")
int BPF_PROG(handle_security_socket_connect, struct socket *sock, struct sockaddr *address, int addrlen)
{
    __u64 pid_tgid = bpf_get_current_pid_tgid();
    __u32 tgid = (__u32)(pid_tgid >> 32);
    if (is_ignored_tgid(tgid) || !address || addrlen < 2)
        return 0;

    short unsigned int family = 0;
    bpf_probe_read_kernel(&family, sizeof(family), &address->sa_family);

    // Ignore AF_UNIX and all non-IP families
    if (family != AF_INET && family != AF_INET6)
        return 0;

    struct bpf_aegis_event *ev = bpf_ringbuf_reserve(&events_rb, sizeof(*ev), 0);
    if (!ev) {
        record_drop(EVT_NET_CONNECT);
        return 0;
    }

    __builtin_memset(ev, 0, sizeof(*ev));
    fill_common_task_fields(ev);
    ev->kind = EVT_NET_CONNECT;
    ev->net_family = (__u16)family;

    if (family == AF_INET && addrlen >= (int)sizeof(struct sockaddr_in)) {
        struct sockaddr_in sin = {};
        bpf_probe_read_kernel(&sin, sizeof(sin), address);
        ev->net_port = __builtin_bswap16(sin.sin_port);
        bpf_probe_read_kernel(ev->net_addr, 4, &sin.sin_addr.s_addr);
    } else if (family == AF_INET6 && addrlen >= (int)sizeof(struct sockaddr_in6)) {
        struct sockaddr_in6 sin6 = {};
        bpf_probe_read_kernel(&sin6, sizeof(sin6), address);
        ev->net_port = __builtin_bswap16(sin6.sin6_port);
        bpf_probe_read_kernel(ev->net_addr, 16, &sin6.sin6_addr);
    }

    bpf_ringbuf_submit(ev, 0);
    return 0;
}

static __always_inline void inspect_oldfd_socket(
    unsigned long oldfd,
    __u8 *is_sock_out,
    __u16 *family_out
)
{
    *is_sock_out = 0;
    *family_out = 0;

    if (oldfd > 1048576)
        return;

    struct task_struct *task = (struct task_struct *)bpf_get_current_task_btf();
    if (!task)
        return;

    struct files_struct *files = BPF_CORE_READ(task, files);
    if (!files)
        return;

    struct fdtable *fdt = BPF_CORE_READ(files, fdt);
    if (!fdt)
        return;

    unsigned int max_fds = BPF_CORE_READ(fdt, max_fds);
    __u32 fd_idx = (__u32)oldfd;
    if (fd_idx >= max_fds)
        return;

    struct file **fd_array = BPF_CORE_READ(fdt, fd);
    if (!fd_array)
        return;

    struct file *f = NULL;
    if (bpf_probe_read_kernel(&f, sizeof(f), fd_array + fd_idx) < 0 || !f)
        return;

    struct inode *inode = BPF_CORE_READ(f, f_inode);
    if (!inode)
        return;

    umode_t i_mode = BPF_CORE_READ(inode, i_mode);
    if ((i_mode & S_IFMT) != S_IFSOCK)
        return;

    *is_sock_out = 1;

    struct socket *sock = (struct socket *)BPF_CORE_READ(f, private_data);
    if (!sock)
        return;

    struct sock *sk = BPF_CORE_READ(sock, sk);
    if (!sk)
        return;

    short unsigned int family = BPF_CORE_READ(sk, __sk_common.skc_family);
    *family_out = (__u16)family;
}

static __always_inline int process_dup_stdio(unsigned long oldfd, unsigned long newfd)
{
    __u64 pid_tgid = bpf_get_current_pid_tgid();
    __u32 tgid = (__u32)(pid_tgid >> 32);
    if (is_ignored_tgid(tgid))
        return 0;

    // Only emit when redirecting a non-stdio descriptor onto stdin/stdout/stderr (0, 1, 2)
    if (newfd > 2 || oldfd <= 2 || oldfd == newfd)
        return 0;

    __u8 fd_is_sock = 0;
    __u16 fd_sock_family = 0;
    inspect_oldfd_socket(oldfd, &fd_is_sock, &fd_sock_family);

    struct bpf_aegis_event *ev = bpf_ringbuf_reserve(&events_rb, sizeof(*ev), 0);
    if (!ev) {
        record_drop(EVT_DUP_STDIO);
        return 0;
    }

    __builtin_memset(ev, 0, sizeof(*ev));
    fill_common_task_fields(ev);
    ev->kind = EVT_DUP_STDIO;
    ev->target_pid = (__u32)oldfd;
    ev->flags_or_mode = (__u32)newfd;
    ev->fd_is_socket = fd_is_sock;
    ev->fd_socket_family = fd_sock_family;

    bpf_ringbuf_submit(ev, 0);
    return 0;
}

// 6. Hook: tp/syscalls/sys_enter_dup2
SEC("tp/syscalls/sys_enter_dup2")
int handle_sys_enter_dup2(struct trace_event_raw_sys_enter *ctx)
{
    unsigned long oldfd = BPF_CORE_READ(ctx, args[0]);
    unsigned long newfd = BPF_CORE_READ(ctx, args[1]);
    return process_dup_stdio(oldfd, newfd);
}

// 7. Hook: tp/syscalls/sys_enter_dup3
SEC("tp/syscalls/sys_enter_dup3")
int handle_sys_enter_dup3(struct trace_event_raw_sys_enter *ctx)
{
    unsigned long oldfd = BPF_CORE_READ(ctx, args[0]);
    unsigned long newfd = BPF_CORE_READ(ctx, args[1]);
    return process_dup_stdio(oldfd, newfd);
}

// 8. Hook: tp/syscalls/sys_enter_ptrace
SEC("tp/syscalls/sys_enter_ptrace")
int handle_sys_enter_ptrace(struct trace_event_raw_sys_enter *ctx)
{
    __u64 pid_tgid = bpf_get_current_pid_tgid();
    __u32 tgid = (__u32)(pid_tgid >> 32);
    if (is_ignored_tgid(tgid))
        return 0;

    unsigned long request = BPF_CORE_READ(ctx, args[0]);
    unsigned long target_pid = BPF_CORE_READ(ctx, args[1]);

    struct bpf_aegis_event *ev = bpf_ringbuf_reserve(&events_rb, sizeof(*ev), 0);
    if (!ev) {
        record_drop(EVT_PTRACE);
        return 0;
    }

    __builtin_memset(ev, 0, sizeof(*ev));
    fill_common_task_fields(ev);
    ev->kind = EVT_PTRACE;
    ev->flags_or_mode = (__u32)request;
    ev->target_pid = (__u32)target_pid;

    bpf_ringbuf_submit(ev, 0);
    return 0;
}

// 9. Hook: tp/syscalls/sys_enter_memfd_create
SEC("tp/syscalls/sys_enter_memfd_create")
int handle_sys_enter_memfd_create(struct trace_event_raw_sys_enter *ctx)
{
    __u64 pid_tgid = bpf_get_current_pid_tgid();
    __u32 tgid = (__u32)(pid_tgid >> 32);
    if (is_ignored_tgid(tgid))
        return 0;

    const char *uname_ptr = (const char *)BPF_CORE_READ(ctx, args[0]);
    unsigned long flags = BPF_CORE_READ(ctx, args[1]);

    struct bpf_aegis_event *ev = bpf_ringbuf_reserve(&events_rb, sizeof(*ev), 0);
    if (!ev) {
        record_drop(EVT_MEMFD_CREATE);
        return 0;
    }

    __builtin_memset(ev, 0, sizeof(*ev));
    fill_common_task_fields(ev);
    ev->kind = EVT_MEMFD_CREATE;
    ev->flags_or_mode = (__u32)flags;
    if (uname_ptr)
        bpf_probe_read_user_str(ev->path, sizeof(ev->path), uname_ptr);

    bpf_ringbuf_submit(ev, 0);
    return 0;
}

// 10. Hook: tp/syscalls/sys_enter_mprotect
SEC("tp/syscalls/sys_enter_mprotect")
int handle_sys_enter_mprotect(struct trace_event_raw_sys_enter *ctx)
{
    __u64 pid_tgid = bpf_get_current_pid_tgid();
    __u32 tgid = (__u32)(pid_tgid >> 32);
    if (is_ignored_tgid(tgid))
        return 0;

    unsigned long len  = BPF_CORE_READ(ctx, args[1]);
    unsigned long prot = BPF_CORE_READ(ctx, args[2]);

    if (!(prot & PROT_EXEC))
        return 0;

    struct bpf_aegis_event *ev = bpf_ringbuf_reserve(&events_rb, sizeof(*ev), 0);
    if (!ev) {
        record_drop(EVT_MPROTECT_EXEC);
        return 0;
    }

    __builtin_memset(ev, 0, sizeof(*ev));
    fill_common_task_fields(ev);
    ev->kind = EVT_MPROTECT_EXEC;
    ev->flags_or_mode = (__u32)prot;
    ev->aux_value = (__u64)len;

    bpf_ringbuf_submit(ev, 0);
    return 0;
}

// 11. Hook: tp/syscalls/sys_enter_mmap
SEC("tp/syscalls/sys_enter_mmap")
int handle_sys_enter_mmap(struct trace_event_raw_sys_enter *ctx)
{
    __u64 pid_tgid = bpf_get_current_pid_tgid();
    __u32 tgid = (__u32)(pid_tgid >> 32);
    if (is_ignored_tgid(tgid))
        return 0;

    unsigned long len   = BPF_CORE_READ(ctx, args[1]);
    unsigned long prot  = BPF_CORE_READ(ctx, args[2]);
    unsigned long flags = BPF_CORE_READ(ctx, args[3]);

    if ((prot & (PROT_WRITE | PROT_EXEC)) != (PROT_WRITE | PROT_EXEC))
        return 0;

    struct bpf_aegis_event *ev = bpf_ringbuf_reserve(&events_rb, sizeof(*ev), 0);
    if (!ev) {
        record_drop(EVT_MMAP_EXEC);
        return 0;
    }

    __builtin_memset(ev, 0, sizeof(*ev));
    fill_common_task_fields(ev);
    ev->kind = EVT_MMAP_EXEC;
    ev->flags_or_mode = (__u32)prot;
    ev->target_pid = (__u32)flags;
    ev->aux_value = (__u64)len;

    bpf_ringbuf_submit(ev, 0);
    return 0;
}

static __always_inline int process_chmod_common(const char *filename_ptr, unsigned long mode)
{
    __u64 pid_tgid = bpf_get_current_pid_tgid();
    __u32 tgid = (__u32)(pid_tgid >> 32);
    if (is_ignored_tgid(tgid))
        return 0;

    if (!(mode & S_IXALL))
        return 0;

    __u32 zero = 0;
    struct path_scratch *scratch = bpf_map_lookup_elem(&scratch_map, &zero);
    if (!scratch || !filename_ptr)
        return 0;

    long n = bpf_probe_read_user_str(scratch->buf, sizeof(scratch->buf), filename_ptr);
    if (n <= 1)
        return 0;

    if (!is_watched_chmod_path(scratch->buf))
        return 0;

    struct bpf_aegis_event *ev = bpf_ringbuf_reserve(&events_rb, sizeof(*ev), 0);
    if (!ev) {
        record_drop(EVT_CHMOD_EXEC);
        return 0;
    }

    __builtin_memset(ev, 0, sizeof(*ev));
    fill_common_task_fields(ev);
    ev->kind = EVT_CHMOD_EXEC;
    ev->flags_or_mode = (__u32)mode;
    bpf_probe_read_kernel(ev->path, sizeof(ev->path), scratch->buf);

    bpf_ringbuf_submit(ev, 0);
    return 0;
}

// 12. Hook: tp/syscalls/sys_enter_fchmodat
SEC("tp/syscalls/sys_enter_fchmodat")
int handle_sys_enter_fchmodat(struct trace_event_raw_sys_enter *ctx)
{
    const char *filename_ptr = (const char *)BPF_CORE_READ(ctx, args[1]);
    unsigned long mode = BPF_CORE_READ(ctx, args[2]);
    return process_chmod_common(filename_ptr, mode);
}

// 13. Hook: tp/syscalls/sys_enter_chmod
SEC("tp/syscalls/sys_enter_chmod")
int handle_sys_enter_chmod(struct trace_event_raw_sys_enter *ctx)
{
    const char *filename_ptr = (const char *)BPF_CORE_READ(ctx, args[0]);
    unsigned long mode = BPF_CORE_READ(ctx, args[1]);
    return process_chmod_common(filename_ptr, mode);
}
