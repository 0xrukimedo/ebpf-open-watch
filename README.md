# eBPF Open Watch

A simple file access tracer implemented using eBPF and Python. It captures `openat`
system calls and displays the process, file path, return value and time taken by
each call.

The program is designed to showcase how syscall tracepoints, BPF maps and perf
buffers can be used to observe a running application without changing its code.

## Implementation

The project consists of the following modules:

1. [open_watch.bpf.c](open_watch.bpf.c): The eBPF program. It attaches to syscall
   entry and exit tracepoints, stores the state of each call in a BPF hash map and
   sends completed events to userspace through a perf buffer.
2. [open_watch.py](open_watch.py): The entry point to the tracer. It loads the BPF
   program using BCC, configures the filters and displays events as text or JSON.
3. [examples/workload.py](examples/workload.py): A sample application that opens
   an existing file and attempts to open a missing file every second.
4. [tests](tests): Unit tests for argument validation and event formatting, along
   with an integration test that loads the actual BPF program on Linux.

## How it works

When a process calls `openat`, the entry probe reads its process ID, thread ID,
filename and a monotonic timestamp. This information is stored in a BPF hash map
using the combined process and thread ID as the key. Each thread has its own
entry, so concurrent calls do not overwrite each other's state.

The exit probe looks up the entry and calculates the elapsed time. The syscall
return value is a file descriptor on success or a negative errno on failure.
Events that match the configured filters are sent to Python through a perf
buffer. The entry is then removed from the map, including when a filter suppresses
an event. A separate probe removes unfinished entries when a thread exits.

The PID, failure and latency filters run in the kernel. Python receives the
matching events and formats the output. Stopping the tracer detaches the probes
and releases the maps.

## How to run the tracer

This requires a Linux machine or VM with BPF enabled, root access and kernel
headers matching the running kernel. The following steps use Ubuntu 24.04.
macOS users will need a Linux VM.

### Step 1

Install BCC and the kernel headers:

```sh
sudo apt-get update
sudo apt-get install -y python3-bpfcc bpfcc-tools linux-headers-$(uname -r)
```

Use `/usr/bin/python3` to load the BCC bindings installed by Ubuntu. The `bcc`
package on PyPI is unrelated to this project.

### Step 2

Clone the repository:

```sh
git clone https://github.com/0xrukimedo/ebpf-open-watch.git
cd ebpf-open-watch
```

### Step 3

Start the sample workload in one terminal:

```sh
/usr/bin/python3 examples/workload.py
```

It prints its PID and generates successful and failed file opens for 30 seconds.

### Step 4

Start the tracer in another terminal. Replace `12345` with the PID printed by the
workload:

```sh
sudo /usr/bin/python3 open_watch.py --pid 12345 --duration 10
```

To trace all processes for 10 seconds:

```sh
sudo /usr/bin/python3 open_watch.py --duration 10
```

Use `Ctrl+C` to stop a trace when no duration is specified.

### Logs from the tracer

The output would look something like this. The PID, paths, file descriptors and
timings will depend on the workload:

```text
    PID     TID COMM               LATENCY_US RESULT       PATH
  12345   12345 "python3"              18.240 fd=3         "/tmp/ebpf-open-watch-abc/hello.txt"
  12345   12345 "python3"               7.310 ENOENT       "/tmp/ebpf-open-watch-abc/missing.txt"
```

`LATENCY_US` is the time between syscall entry and exit in microseconds, including
any time the thread spent waiting to be scheduled. `ENOENT` indicates that the
requested file was not found.

## Filtering events

Display only failed calls:

```sh
sudo /usr/bin/python3 open_watch.py --failed --duration 10
```

Display calls from a process that take at least 100 microseconds:

```sh
sudo /usr/bin/python3 open_watch.py --pid 12345 --min-us 100
```

Write events as one JSON object per line:

```sh
sudo /usr/bin/python3 open_watch.py --json --duration 5 > events.jsonl
```

JSON events include the kernel timestamp, PID, thread ID, command, path, latency,
return value and errno. `path_error` reports a failure to read the filename, and
`path_may_be_truncated` marks a filename that filled the capture buffer.
Readiness messages and event loss counters are written to stderr.

## Tests

Run the unit tests using Python's standard library:

```sh
python3 -m unittest discover -s tests -v
```

Run the integration test on Linux with BCC installed:

```sh
sudo /usr/bin/python3 tests/smoke_linux.py
```

The integration test starts a controlled workload after attaching the probes. It
checks successful and failed opens, PID selection, failure filtering and the
latency threshold against events from the running kernel.

The [CI workflow](.github/workflows/ci.yml) runs both test suites on Ubuntu 24.04
for pushes and pull requests. It can also be started manually from GitHub Actions.

## Current limitations

1. Only `openat` is traced. Calls through `open`, `openat2` or io_uring are not
   captured by these probes.
2. The PID filter includes the selected process and its threads. It does not
   include child processes. IDs are reported in the host PID namespace.
3. Paths are captured as supplied by the application. Relative paths depend on
   its working directory or directory file descriptor. File contents are not
   captured.
4. Filenames are limited to 255 bytes and command names to 15 bytes. A filename
   that fills the buffer may be truncated or an exact fit. Invalid UTF8 is
   replaced when displayed, and unreadable filenames are reported separately.
5. The map holds up to 16,384 outstanding calls. Busy systems can lose events.
   Perf loss and submission failure counters may describe the same lost event
   and should not be added together.
6. Events from different CPU buffers may arrive out of order. `timestamp_ns` is
   a monotonic timestamp, not a wall clock timestamp. Calls already in progress
   when tracing starts may have no matching entry.

## Troubleshooting

If Python cannot import BCC, install `python3-bpfcc` and use `/usr/bin/python3`.
Compilation errors may indicate missing headers for the running kernel.

The kernel needs the `sys_enter_openat` and `sys_exit_openat` syscall tracepoints,
plus `sched_process_exit`. Check `/sys/kernel/tracing/events/`. If tracefs is not
mounted, mount it using:

```sh
sudo mount -t tracefs tracefs /sys/kernel/tracing
```

Loading BPF programs may still be restricted by container permissions or kernel
lockdown. Use a Linux host that permits BPF tracing. If the tracer runs but prints
no events, check that the PID is alive and try the sample workload without
additional filters.

For more information, see the [BCC reference guide](https://github.com/iovisor/bcc/blob/master/docs/reference_guide.md)
and [installation instructions](https://github.com/iovisor/bcc/blob/master/INSTALL.md).

## License

[MIT](LICENSE)
