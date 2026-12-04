// SPDX-License-Identifier: MIT
#include <uapi/linux/ptrace.h>

// Entry and exit can run on different CPUs. Key by PID + thread ID, not CPU.
struct event_t {
    u64 timestamp_ns;
    u64 duration_ns;
    u32 pid;
    u32 tid;
    s64 result;
    char comm[16];
    char path[256];
    s32 path_error;
    u32 path_truncated;
};

BPF_HASH(inflight, u64, struct event_t, 16384);
BPF_PERF_OUTPUT(events);
// 0: map insertion failures, 1: unreadable filenames, 2: perf submission failures.
BPF_ARRAY(stats, u64, 3);

static __always_inline void count_stat(u32 index) {
    u64 *value = stats.lookup(&index);
    if (value)
        lock_xadd(value, 1);
}

TRACEPOINT_PROBE(syscalls, sys_enter_openat) {
    u64 id = bpf_get_current_pid_tgid();
    u32 pid = id >> 32;
    if (TARGET_PID && pid != TARGET_PID)
        return 0;

    struct event_t event = {};
    event.timestamp_ns = bpf_ktime_get_ns();
    event.pid = pid;
    event.tid = (u32)id;
    bpf_get_current_comm(&event.comm, sizeof(event.comm));
    int copied = bpf_probe_read_user_str(event.path, sizeof(event.path),
                                        (void *)args->filename);
    if (copied < 0) {
        event.path_error = copied;
        count_stat(1);
    }
    // A full buffer might be an exact fit; mark it as potentially truncated.
    event.path_truncated = copied == sizeof(event.path);
    if (inflight.update(&id, &event) < 0)
        count_stat(0);
    return 0;
}

TRACEPOINT_PROBE(syscalls, sys_exit_openat) {
    u64 id = bpf_get_current_pid_tgid();
    struct event_t *event = inflight.lookup(&id);
    if (!event)
        return 0;

    // Keep the tracepoint return explicitly signed before testing errno values.
    s64 result = (s64)args->ret;
    u64 duration = bpf_ktime_get_ns() - event->timestamp_ns;
    event->duration_ns = duration;
    event->result = result;
    if (duration >= MIN_DURATION_NS && (!FAILED_ONLY || result < 0)) {
        if (events.perf_submit(args, event, sizeof(*event)) < 0)
            count_stat(2);
    }
    // Delete even when a filter suppresses output, so the map stays bounded.
    inflight.delete(&id);
    return 0;
}

TRACEPOINT_PROBE(sched, sched_process_exit) {
    u64 id = bpf_get_current_pid_tgid();
    inflight.delete(&id);
    return 0;
}
