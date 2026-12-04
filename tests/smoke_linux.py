#!/usr/bin/env python3
"""Real-kernel test: start tracing, trigger opens, verify kernel events."""

import json
import os
from pathlib import Path
import select
import subprocess
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parents[1]


def worker(path):
    sys.stdin.readline()  # The parent releases us after the tracer is attached.
    for _ in range(3):
        os.close(os.open(path, os.O_RDONLY))
        try:
            os.open(path + ".missing", os.O_RDONLY)
        except FileNotFoundError:
            pass


def scenario(extra_args):
    with tempfile.TemporaryDirectory(prefix="ebpf-demo-") as directory:
        target = str(Path(directory) / "example.txt")
        Path(target).write_text("Hello from an eBPF-observed workload.\n")
        child = subprocess.Popen([sys.executable, __file__, "--worker", target], stdin=subprocess.PIPE, text=True)
        tracer = None
        try:
            with tempfile.TemporaryFile(mode="w+") as output:
                tracer = subprocess.Popen(
                    [sys.executable, str(ROOT / "open_watch.py"), "--pid", str(child.pid),
                     "--duration", "2", "--json", *extra_args],
                    stdout=output, stderr=subprocess.PIPE,
                )
                # Read raw bytes: TextIO buffering can hide an already-read ready line.
                deadline = time.monotonic() + 60
                diagnostic = b""
                while b"Tracing openat." not in diagnostic:
                    remaining = deadline - time.monotonic()
                    assert remaining > 0, diagnostic.decode(errors="replace")
                    ready, _, _ = select.select([tracer.stderr], [], [], remaining)
                    assert ready, "Timed out waiting for the eBPF program to attach"
                    chunk = os.read(tracer.stderr.fileno(), 4096)
                    assert chunk, diagnostic.decode(errors="replace")
                    diagnostic += chunk
                child.communicate(input="go\n", timeout=5)
                assert child.returncode == 0
                _, tail = tracer.communicate(timeout=10)
                diagnostic += tail
                assert tracer.returncode == 0, diagnostic.decode(errors="replace")
                output.seek(0)
                rows = [json.loads(line) for line in output]
            assert all(row["pid"] == child.pid for row in rows), rows
            failures = [row for row in rows if row["path"] == target + ".missing"]
            successes = [row for row in rows if row["path"] == target]
            if "--min-us" in extra_args:
                assert rows == [], rows  # One-hour minimum excludes this tiny workload.
            else:
                assert len(failures) == 3, (rows, diagnostic.decode(errors="replace"))
                assert all(row["error"] == "ENOENT" and row["result"] == -2 for row in failures)
                assert len(successes) == (0 if "--failed" in extra_args else 3), rows
                assert all(row["result"] >= 0 and row["errno"] == 0 for row in successes)
                assert all(row["duration_us"] > 0 for row in rows)
            print(f"PASS real-kernel smoke test: {extra_args or ['default']}", flush=True)
            if rows:
                print("Captured kernel event: " + json.dumps(rows[0]), flush=True)
        finally:
            for process in [tracer, child]:
                if process is not None and process.poll() is None:
                    process.kill()
                    process.communicate()


if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == "--worker":
        worker(sys.argv[2])
    else:
        scenario([])
        scenario(["--failed"])
        scenario(["--min-us", "3600000000"])
