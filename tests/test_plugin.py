"""Tests for the Binary Ninja Python wrapper in rust_jaccard/__init__.py."""

from __future__ import annotations

import ast
import glob
import os
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from types import SimpleNamespace as NS
from unittest.mock import Mock

PLUGIN_INIT = Path(__file__).resolve().parents[1] / "__init__.py"


def _load_definitions(names: list[str], namespace: dict) -> dict:
    tree = ast.parse(PLUGIN_INIT.read_text())
    nodes = [ast.ImportFrom(module="__future__", names=[ast.alias(name="annotations")], level=0)]
    nodes += [
        node
        for node in tree.body
        if isinstance(node, (ast.FunctionDef, ast.ClassDef)) and node.name in names
    ]
    exec(
        compile(ast.fix_missing_locations(ast.Module(body=nodes, type_ignores=[])), str(PLUGIN_INIT), "exec"),
        namespace,
    )
    return namespace


class JaccardDialogTests(unittest.TestCase):
    def test_reference_and_pairwise_commands_use_valid_paths_and_save_defaults(self):
        for mode in ("reference", "pairwise"):
            with self.subTest(mode=mode), tempfile.TemporaryDirectory() as directory:
                original = Path(directory) / "reference.bin"
                original.write_bytes(b"\x7fELF")
                folder_dialog = Mock(return_value=directory)
                output = str(Path(directory) / "report.parquet")
                save_dialog, task = Mock(return_value=output), Mock()
                namespace = _load_definitions(
                    ["_original_binary_path", "analyze_folder_jaccard", "analyze_folder_pairwise_jaccard"],
                    {
                        "os": os,
                        "rust_available": True,
                        "rust_binary_path": "/analyzer",
                        "get_directory_name_input": folder_dialog,
                        "get_save_filename_input": save_dialog,
                        "JaccardTask": task,
                    },
                )
                view = NS(file=NS(original_filename=str(original), filename=str(original) + ".bndb"))
                command = namespace[
                    "analyze_folder_jaccard" if mode == "reference" else "analyze_folder_pairwise_jaccard"
                ]
                command(view)
                self.assertEqual(folder_dialog.call_args.args[1], directory)
                self.assertEqual(save_dialog.call_args.args[1], "Parquet files (*.parquet)")
                self.assertEqual(save_dialog.call_args.args[2], str(Path(directory) / f"jaccard_{mode}.parquet"))
                expected = (
                    ["/analyzer", f"--reference={original}"]
                    if mode == "reference"
                    else ["/analyzer", "--pairwise"]
                )
                self.assertEqual(
                    task.call_args.args[0],
                    expected + [f"--folder={directory}", f"--output={output}"],
                )
                self.assertEqual(task.call_args.kwargs.get("output_path"), output)
                task.return_value.start.assert_called_once()
                task.reset_mock()
                folder_dialog.return_value = None
                command(view)
                task.assert_not_called()


class JaccardTaskTests(unittest.TestCase):
    class Task:
        def __init__(self, _text, can_cancel):
            self.can_cancel, self.cancelled = can_cancel, False

    def load(self):
        self.messages, self.info, self.errors = [], [], []
        return _load_definitions(
            ["JaccardTask", "_remove_partial_reports"],
            {
                "os": os,
                "glob": glob,
                "subprocess": subprocess,
                "BackgroundTaskThread": self.Task,
                "_show_message": lambda title, message: self.messages.append((title, message)),
                "log_info": self.info.append,
                "log_error": self.errors.append,
            },
        )

    def test_cancelling_kills_the_analyzer_and_removes_its_temporary_report(self):
        namespace = self.load()
        script = (
            "import os, sys, time\n"
            "directory = os.path.dirname(sys.argv[2])\n"
            'open(os.path.join(directory, f".bn-report-{os.getpid()}-0.tmp"), "w").close()\n'
            "time.sleep(60)\n"
        )
        with tempfile.TemporaryDirectory() as directory:
            report = Path(directory) / "jaccard_pairwise.parquet"
            report.write_bytes(b"previous report")
            unrelated = Path(directory) / ".bn-report-1-0.tmp"
            unrelated.write_bytes(b"another process")
            task = namespace["JaccardTask"]([sys.executable, "-c", script, "-o", str(report)], "done")
            self.assertTrue(task.can_cancel)
            worker = threading.Thread(target=task.run)
            started = time.monotonic()
            worker.start()
            deadline = time.monotonic() + 10
            while time.monotonic() < deadline and len(list(Path(directory).glob(".bn-report-*.tmp"))) < 2:
                time.sleep(0.02)
            self.assertEqual(len(list(Path(directory).glob(".bn-report-*.tmp"))), 2)
            task.cancelled = True
            worker.join(10)
            self.assertFalse(worker.is_alive())
            self.assertLess(time.monotonic() - started, 20)
            self.assertEqual(
                sorted(path.name for path in Path(directory).iterdir()),
                [".bn-report-1-0.tmp", "jaccard_pairwise.parquet"],
            )
            self.assertEqual(report.read_bytes(), b"previous report")
        self.assertEqual(self.messages, [])
        self.assertEqual(self.errors, [])
        self.assertTrue(any("cancelled" in line for line in self.info))

    def test_success_and_failure_are_still_reported(self):
        namespace = self.load()
        namespace["JaccardTask"]([sys.executable, "-c", 'print("12 pairs")'], "saved").run()
        self.assertEqual(self.messages, [("Success", "saved")])
        self.assertTrue(any("12 pairs" in line for line in self.info))
        self.messages.clear()
        namespace["JaccardTask"](
            [sys.executable, "-c", 'import sys; sys.stderr.write("too many files"); sys.exit(3)'],
            "saved",
        ).run()
        [(title, message)] = self.messages
        self.assertEqual(title, "Error")
        self.assertIn("exit code 3", message)
        self.assertIn("too many files", message)
        self.messages.clear()
        namespace["JaccardTask"](["/nonexistent/jaccard_analyzer"], "saved").run()
        self.assertEqual(self.messages[0][0], "Error")

    def test_non_utf8_output_and_two_token_output_flag_cleanup(self):
        namespace = self.load()
        # Non-UTF-8 bytes in stdout must not crash JaccardTask with UnicodeDecodeError.
        namespace["JaccardTask"](
            [sys.executable, "-c", r'import sys; sys.stdout.buffer.write(b"ok \xff\xfe\n")'],
            "saved",
        ).run()
        self.assertEqual(self.messages, [("Success", "saved")])
        self.assertEqual(self.errors, [])

        # _remove_partial_reports supports two-token --output <path> as well as -o / --output=.
        with tempfile.TemporaryDirectory() as directory:
            target_dir = Path(directory) / "dir[1]"
            target_dir.mkdir()
            report = target_dir / "out.parquet"
            temp_file = target_dir / ".bn-report-4242-0.tmp"
            temp_file.write_bytes(b"partial")
            namespace["_remove_partial_reports"](
                ["/analyzer", "--output", str(report)], 4242
            )
            self.assertFalse(temp_file.exists())


if __name__ == "__main__":
    unittest.main()
