#!/usr/bin/env python3
"""Observe openat syscall latency with eBPF and BCC. Linux + root required."""

import argparse
import errno
import json
import math
import os
from pathlib import Path
import platform
import sys
import time


def positive_pid(value):
    try:
        parsed = int(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("must be a positive integer") from exc
    if not 0 < parsed <= 0xFFFFFFFF:
        raise argparse.ArgumentTypeError("must be between 1 and 4294967295")
    return parsed


def nonnegative(value):
    try:
        parsed = float(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("must be a finite nonnegative number") from exc
    if not math.isfinite(parsed) or parsed < 0 or parsed > 1e12:
        raise argparse.ArgumentTypeError("must be a finite number between 0 and 1e12")
    return parsed


def parser():
    result = argparse.ArgumentParser(description=__doc__)
    result.add_argument("--pid", type=positive_pid, help="trace this process and all its threads")
    result.add_argument("--min-us", type=nonnegative, default=0, help="minimum latency in microseconds")
    result.add_argument("--failed", action="store_true", help="show only failed openat calls")
    result.add_argument("--duration", type=nonnegative, default=0, help="seconds to trace; 0 means until Ctrl-C")
    result.add_argument("--json", action="store_true", help="emit newline-delimited JSON on stdout")
    return result


def build_source(args):
    # Only validated numeric options enter the compiler, never raw CLI text.
    definitions = (
        f"#define TARGET_PID {args.pid or 0}U\n"
        f"#define MIN_DURATION_NS {int(args.min_us * 1000)}ULL\n"
        f"#define FAILED_ONLY {int(args.failed)}\n"
    )
    return definitions + Path(__file__).with_name("open_watch.bpf.c").read_text()


def decode(value):
    return bytes(value).split(b"\0", 1)[0].decode("utf-8", errors="replace")


def event_record(event):
    result = int(event.result)
    error_number = -result if result < 0 else 0
    return {
        "timestamp_ns": int(event.timestamp_ns),
        "pid": int(event.pid),
        "tid": int(event.tid),
        "comm": decode(event.comm),
        "path": decode(event.path),
        "duration_us": int(event.duration_ns) / 1000,
        "result": result,
        "errno": error_number,
        "error": errno.errorcode.get(error_number, f"ERRNO_{error_number}") if error_number else None,
        "path_error": int(event.path_error),
        "path_may_be_truncated": bool(event.path_truncated),
    }


def table_row(record):
    # Escape untrusted filenames and command names before writing to a terminal.
    command = json.dumps(record["comm"], ensure_ascii=True)
    path = json.dumps(record["path"], ensure_ascii=True)
    result = record["error"] or f"fd={record['result']}"
    if record["path_error"]:
        path = "<unreadable>"
    elif record["path_may_be_truncated"]:
        path += " [possibly truncated]"
    return f"{record['pid']:7} {record['tid']:7} {command:18} {record['duration_us']:10.3f} {result:12} {path}"


def main(argv=None):
    args = parser().parse_args(argv)
    if platform.system() != "Linux":
        print("eBPF tracing requires Linux. Use a Linux VM; see README.md.", file=sys.stderr)
        return 1
    if os.geteuid() != 0:
        print("Run with sudo /usr/bin/python3 open_watch.py (root is required).", file=sys.stderr)
        return 1
    try:
        from bcc import BPF
    except ImportError:
        print("BCC is missing. Install python3-bpfcc and use /usr/bin/python3; see README.md.", file=sys.stderr)
        return 1

    bpf = None
    try:
        bpf = BPF(text=build_source(args))
        lost = 0

        def on_event(cpu, data, size):
            record = event_record(bpf["events"].event(data))
            print(json.dumps(record) if args.json else table_row(record), flush=True)

        def on_lost(cpu, count):
            nonlocal lost
            lost += count
            print(f"Lost {count} perf-buffer events on CPU {cpu}.", file=sys.stderr, flush=True)

        bpf["events"].open_perf_buffer(on_event, page_cnt=64, lost_cb=on_lost)
        if not args.json:
            print(f"{'PID':>7} {'TID':>7} {'COMM':18} {'LATENCY_US':>10} {'RESULT':12} PATH", flush=True)
        print("Tracing openat. Press Ctrl-C to stop.", file=sys.stderr, flush=True)
        deadline = time.monotonic() + args.duration if args.duration else None
        try:
            while deadline is None or time.monotonic() < deadline:
                timeout = 100 if deadline is None else max(1, min(100, int((deadline - time.monotonic()) * 1000)))
                bpf.perf_buffer_poll(timeout=timeout)
        except KeyboardInterrupt:
            pass
        counts = [bpf["stats"][bpf["stats"].Key(i)].value for i in range(3)]
        print(
            f"Stopped. perf_lost={lost}, map_insert_errors={counts[0]}, "
            f"path_read_errors={counts[1]}, perf_submit_errors={counts[2]} "
            "(perf_lost and perf_submit_errors can overlap).",
            file=sys.stderr,
        )
        return 0
    except BrokenPipeError:
        # Support piping to consumers that intentionally close stdout early.
        sys.stdout = open(os.devnull, "w")
        return 0
    except Exception as exc:
        print(f"Unable to trace openat: {exc}\nCheck BCC, kernel headers, tracefs, and BPF permissions; see README.md.", file=sys.stderr)
        return 1
    finally:
        if bpf is not None:
            bpf.cleanup()


if __name__ == "__main__":
    sys.exit(main())
