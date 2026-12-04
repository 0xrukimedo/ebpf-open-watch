#!/usr/bin/env python3
"""Generate successful and failed opens in the printed PID for 30 seconds."""
import os
from pathlib import Path
import tempfile
import time

print(f"Workload PID: {os.getpid()}", flush=True)
print("In another terminal: sudo /usr/bin/python3 open_watch.py --pid <PID>", flush=True)
with tempfile.TemporaryDirectory(prefix="ebpf-open-watch-") as directory:
    path = Path(directory) / "hello.txt"
    path.write_text("eBPF observes this file being opened.\n")
    for _ in range(30):
        with path.open() as handle:
            handle.read()
        try:
            (Path(directory) / "missing.txt").open()
        except FileNotFoundError:
            pass
        time.sleep(1)
