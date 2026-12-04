# eBPF Open Watch

Learn eBPF by watching Linux processes open files. See **which process opened
which path, whether it succeeded, and how long the syscall took**—without
modifying the observed application.

This small, annotated demo uses eBPF C in the kernel and Python/BCC in userspace.
It demonstrates tracepoints, a hash map shared across probes, kernel-side filters,
and streaming events through a perf buffer. It is an educational starting point,
not a production tracing agent.

## Quick start (Ubuntu 24.04 Linux)

Use a Linux machine or VM with BPF enabled, root access, and matching kernel
headers. macOS cannot run this tracer directly; a Linux VM works. Start with a
standard Ubuntu kernel that provides `syscalls:sys_enter_openat`,
`syscalls:sys_exit_openat`, and `sched:sched_process_exit` tracepoints.

```bash
sudo apt-get update
sudo apt-get install -y python3-bpfcc bpfcc-tools linux-headers-$(uname -r)
git clone https://github.com/0xrukimedo/ebpf-open-watch.git
cd ebpf-open-watch
sudo /usr/bin/python3 open_watch.py --duration 10
```

Use the system Python so it can find Ubuntu's BCC bindings. Do not install the
unrelated `bcc` package from PyPI.

For a controlled demo, run this in terminal 1:

```bash
/usr/bin/python3 examples/workload.py
# Prints a PID and generates file opens for 30 seconds.
```

Run this in terminal 2, replacing `12345` with that PID:

```bash
sudo /usr/bin/python3 open_watch.py --pid 12345 --duration 10
```

Illustrative output (PIDs, file descriptors, paths, and timings will vary):

```text
    PID     TID COMM               LATENCY_US RESULT       PATH
  12345   12345 "python3"              18.240 fd=3         "/tmp/ebpf-open-watch-abc/hello.txt"
  12345   12345 "python3"               7.310 ENOENT       "/tmp/ebpf-open-watch-abc/missing.txt"
```

## Useful variations

```bash
# Failed file opens: useful for debugging missing configuration or permissions.
sudo /usr/bin/python3 open_watch.py --failed --duration 10

# Calls taking at least 100 microseconds; filtering happens in the kernel.
sudo /usr/bin/python3 open_watch.py --pid 12345 --min-us 100

# Machine-readable events; readiness and loss diagnostics go to stderr.
sudo /usr/bin/python3 open_watch.py --json --duration 5 > events.jsonl
```

Stop with Ctrl-C or `--duration`. Exiting detaches the probes and releases maps.
`--pid` selects a process and its threads, not its child processes.

## How the eBPF part works

```mermaid
flowchart LR
    A[Application calls openat] --> B[Entry tracepoint]
    B --> C[Hash map: thread key → start time and filename]
    C --> D[Exit tracepoint: calculate duration and read result]
    D --> E[Apply failure and latency filters]
    E --> F[Perf buffer]
    F --> G[Python: table or JSON]
```

1. **Entry:** `bpf_get_current_pid_tgid()` identifies the process and thread.
   The probe captures a monotonic timestamp, command, and filename.
2. **State:** a bounded BPF hash map stores the event under the combined
   process/thread key. Concurrent threads cannot overwrite each other's state,
   and CPU migration between entry and exit is supported.
3. **Exit:** the matching probe reads the syscall return value and computes
   elapsed nanoseconds. A negative return is `-errno`; a nonnegative return
   is an open file descriptor.
4. **Delivery:** events passing the filters travel through a per-CPU perf
   buffer to Python. Map state is deleted even when output is filtered out.
   A thread-exit probe also removes unfinished state.

Read [open_watch.bpf.c](open_watch.bpf.c) for the kernel program and
[open_watch.py](open_watch.py) for the loader, CLI, and output handling.
The upstream [BCC reference guide](https://github.com/iovisor/bcc/blob/master/docs/reference_guide.md)
documents tracepoints, hash maps, helpers, and perf-buffer APIs; the
[BCC installation guide](https://github.com/iovisor/bcc/blob/master/INSTALL.md)
covers other distributions.

## Event fields and limits

| Field | Meaning |
| --- | --- |
| `timestamp_ns` | Monotonic kernel timestamp at syscall entry; not wall-clock time |
| `pid`, `tid` | Kernel process ID and thread ID in the host PID namespace |
| `comm` | Kernel task name, up to 15 bytes; not a full command line |
| `path` | Filename argument captured at entry, at most 255 bytes |
| `duration_us` | Entry-to-exit syscall latency in microseconds, including scheduling delays |
| `result` | File descriptor on success, negative errno on failure |
| `errno`, `error` | Positive errno and symbolic name, or zero and null on success |
| `path_error` | Negative helper error if the filename could not be read |
| `path_may_be_truncated` | True when the filename filled the capture buffer |

Only **`openat`** is traced. Calls through `open`, `openat2`, or io_uring are
outside this demo. Paths are raw user arguments, not resolved absolute paths;
relative paths depend on the caller's working directory or `dirfd`. Invalid
UTF-8 is replaced for display. A filename read error does not hide the syscall.
At a full buffer length, an exact-fit path and a truncated path look the same.

Tracing starts after attachment; an already-running syscall may have no matching
entry. The map holds at most 16,384 outstanding calls. Busy systems can lose
events; lost perf events and map/read/submission errors are reported on stderr.
Perf loss and submission failures can describe the same loss and must not be
summed. Events arrive through per-CPU buffers and are not globally time-ordered.

The tracer observes file names across processes when no PID filter is supplied;
use a PID filter when you want a narrow demo. It does not capture file contents.

## Tests

Portable tests need only Python's standard library:

```bash
python3 -m unittest discover -s tests -v
```

The real-kernel smoke test requires Linux, root, BCC, and kernel headers:

```bash
sudo /usr/bin/python3 tests/smoke_linux.py
```

It attaches the actual BPF program, releases a controlled workload, and verifies
successful and failed opens, PID selection, failure filtering, and a latency
threshold. GitHub Actions runs both test suites on Ubuntu 24.04.

## Troubleshooting

- **`No module named bcc`:** install `python3-bpfcc` and run `/usr/bin/python3`.
- **Missing headers / compilation failure:** install headers matching `uname -r`;
  custom and minimal container kernels may need a different Linux host.
- **Tracepoint not found:** check `/sys/kernel/tracing/events/syscalls/`. If
  tracefs is not mounted, run `sudo mount -t tracefs tracefs /sys/kernel/tracing`.
  The host kernel needs syscall tracing support.
- **Operation not permitted:** run as root on a BPF-enabled Linux host. Container
  restrictions or kernel lockdown may still prevent loading probes.
- **No events:** confirm the selected PID is alive and making `openat` calls;
  try the included workload without `--min-us` or `--failed` first.

## License

[MIT](LICENSE)
