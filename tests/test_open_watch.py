import argparse
import contextlib
import io
import json
from pathlib import Path
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import open_watch


def event(**overrides):
    fields = dict(timestamp_ns=100000, duration_ns=12500, pid=10, tid=11,
                  comm=b"worker\0junk", path=b"/tmp/file\0junk", result=3,
                  path_error=0, path_truncated=0)
    fields.update(overrides)
    return SimpleNamespace(**fields)


class OutputTests(unittest.TestCase):
    def test_success_and_latency(self):
        record = open_watch.event_record(event())
        self.assertEqual((record["pid"], record["tid"]), (10, 11))
        self.assertEqual(record["duration_us"], 12.5)
        self.assertEqual(record["path"], "/tmp/file")
        self.assertEqual(record["errno"], 0)
        self.assertIsNone(record["error"])
        self.assertIn("fd=3", open_watch.table_row(record))

    def test_failure_and_json(self):
        record = open_watch.event_record(event(result=-2))
        self.assertEqual(record["error"], "ENOENT")
        self.assertEqual(record["errno"], 2)
        self.assertEqual(json.loads(json.dumps(record))["result"], -2)

    def test_unreadable_and_truncated_paths(self):
        unreadable = open_watch.event_record(event(path_error=-14))
        self.assertIn("<unreadable>", open_watch.table_row(unreadable))
        truncated = open_watch.event_record(event(path_truncated=1))
        self.assertTrue(truncated["path_may_be_truncated"])
        self.assertIn("possibly truncated", open_watch.table_row(truncated))

    def test_terminal_control_characters_are_escaped(self):
        record = open_watch.event_record(event(path=b"/tmp/\x1b[2J\nfile", comm=b"bad\ncommand"))
        rendered = open_watch.table_row(record)
        self.assertNotIn("\x1b", rendered)
        self.assertNotIn("\n", rendered)

    def test_invalid_utf8_does_not_crash(self):
        self.assertIn("\ufffd", open_watch.event_record(event(path=b"/tmp/\xff"))["path"])


class ArgumentTests(unittest.TestCase):
    def test_invalid_numbers_are_rejected(self):
        for value in ["nan", "inf", "-1", "1e100", "not-a-number"]:
            with self.subTest(value=value), self.assertRaises(argparse.ArgumentTypeError):
                open_watch.nonnegative(value)
        for value in ["0", "-1", "4294967296", "1;exit"]:
            with self.subTest(value=value), self.assertRaises(argparse.ArgumentTypeError):
                open_watch.positive_pid(value)

    def test_numeric_kernel_filters(self):
        args = open_watch.parser().parse_args(["--pid", "42", "--min-us", "1.5", "--failed"])
        source = open_watch.build_source(args)
        self.assertIn("#define TARGET_PID 42U", source)
        self.assertIn("#define MIN_DURATION_NS 1500ULL", source)
        self.assertIn("#define FAILED_ONLY 1", source)

    def test_nonlinux_has_actionable_error_without_bcc(self):
        stderr = io.StringIO()
        with patch("platform.system", return_value="Darwin"), contextlib.redirect_stderr(stderr):
            self.assertEqual(open_watch.main([]), 1)
        self.assertIn("Linux VM", stderr.getvalue())


if __name__ == "__main__":
    unittest.main()
