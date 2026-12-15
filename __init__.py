#!/usr/bin/env python3

import glob
import os
import subprocess

import binaryninja as bn
from binaryninja import (
    BackgroundTaskThread,
    MessageBoxButtonSet,
    PluginCommand,
    log_error,
    log_info,
    show_message_box,
)
from binaryninja.interaction import get_directory_name_input, get_save_filename_input

# Plugin directory
plugin_dir = os.path.dirname(os.path.abspath(__file__))

# Check if the Rust binary exists (prefer installed copy in plugins dir, fall back to target/release)
_binary_name = "jaccard_analyzer.exe" if os.name == 'nt' else "jaccard_analyzer"
_candidate_paths = [
    os.path.join(os.path.dirname(plugin_dir), _binary_name),
    os.path.join(plugin_dir, "target", "release", _binary_name),
]
def _is_executable_file(path):
    return os.path.isfile(path) and (os.name == "nt" or os.access(path, os.X_OK))


rust_binary_path = next((p for p in _candidate_paths if _is_executable_file(p)), _candidate_paths[0])

rust_available = _is_executable_file(rust_binary_path)
if not rust_available:
    log_error(
        f"Rust binary not found at {_candidate_paths[0]} or {_candidate_paths[1]}. "
        "Please run rebuild_plugins.sh or 'cargo build --release'"
    )

def _show_message(title, message):
    bn.execute_on_main_thread(
        lambda title=title, message=message: show_message_box(
            title, message, MessageBoxButtonSet.OKButtonSet
        )
    )


def _remove_partial_reports(command, pid, output_path=None):
    """Delete the temporary report a terminated analyzer left behind.

    The analyzer writes `.bn-report-<pid>-<n>.tmp` beside the requested output
    and renames it when complete; a killed process cannot clean it up.
    """
    output = output_path
    if not output:
        for index, token in enumerate(command):
            if token in ("-o", "--output") and index + 1 < len(command):
                output = command[index + 1]
                break
            if token.startswith("--output="):
                output = token.split("=", 1)[1]
                break
    if not output:
        return
    directory = os.path.dirname(os.path.abspath(output))
    for path in glob.glob(os.path.join(glob.escape(directory), f".bn-report-{pid}-*.tmp")):
        try:
            os.remove(path)
        except OSError:
            pass


class JaccardTask(BackgroundTaskThread):
    POLL_SECONDS = 0.2

    def __init__(self, command, success_message, output_path=None):
        super().__init__("Jaccard byte similarity analysis", True)
        self.command = command
        self.success_message = success_message
        self.output_path = output_path

    def run(self):
        process = None
        try:
            process = subprocess.Popen(
                self.command,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                encoding="utf-8",
                errors="replace",
            )
            while True:
                try:
                    stdout, stderr = process.communicate(timeout=self.POLL_SECONDS)
                    break
                except subprocess.TimeoutExpired:
                    if not self.cancelled:
                        continue
                    try:
                        process.kill()
                    except OSError:
                        pass
                    process.communicate()
                    _remove_partial_reports(self.command, process.pid, self.output_path)
                    if process.returncode == 0:
                        log_info("Jaccard analysis finished just before cancellation")
                    else:
                        log_info("Jaccard analysis cancelled; no report was written")
                    return
            if process.returncode != 0:
                message = f"Analysis failed with exit code {process.returncode}"
                if stderr:
                    message += f"\nError: {stderr}"
                log_error(message)
                _show_message("Error", message)
                return
            if stdout:
                log_info(f"Rust analyzer output: {stdout}")
            _show_message("Success", self.success_message)
        except Exception as error:
            message = f"Analysis failed: {error}"
            log_error(message)
            _show_message("Error", message)
        finally:
            if process is not None and process.poll() is None:
                try:
                    process.kill()
                    process.wait(timeout=5)
                except Exception:
                    pass
                _remove_partial_reports(self.command, process.pid, self.output_path)


def _original_binary_path(bv):
    metadata = bv.file
    candidates = (
        getattr(metadata, "original_filename", ""),
        getattr(metadata, "filename", ""),
    )
    for path in candidates:
        if path and os.path.isfile(path) and not path.lower().endswith(".bndb"):
            return path
    return None


def analyze_folder_jaccard(bv):
    """Perform Jaccard similarity analysis against binaries in a folder"""
    if not rust_available:
        show_message_box("Error", "Rust binary not available. Please build the plugin first with 'cargo build --release'.", MessageBoxButtonSet.OKButtonSet)
        return

    # Get the current binary path
    current_path = _original_binary_path(bv)
    if not current_path:
        show_message_box(
            "Error",
            "The original binary is unavailable. Open the original executable or restore its path in the BNDB.",
            MessageBoxButtonSet.OKButtonSet,
        )
        return

    # Get folder to analyze
    # The second argument is the dialog's starting directory, not a label.
    folder_path = get_directory_name_input("Select folder with binaries", os.path.dirname(current_path))
    if not folder_path:
        return

    # Get output file path
    output_path = get_save_filename_input("Save results as", "Parquet files (*.parquet)", os.path.join(folder_path, "jaccard_reference.parquet"))
    if not output_path:
        return

    command = [
        rust_binary_path,
        f"--reference={current_path}",
        f"--folder={folder_path}",
        f"--output={output_path}",
    ]
    JaccardTask(
        command,
        f"Analysis completed. Results saved to {output_path}",
        output_path=output_path,
    ).start()

def analyze_folder_pairwise_jaccard(bv):
    """Perform pairwise byte-chunk Jaccard analysis of binaries in a folder.

    Routes through the Rust `jaccard_analyzer` engine (byte-level Jaccard over
    real file content) so the menu command and the CLI share one implementation,
    rather than the prior separate pure-Python feature extraction.
    """
    if not rust_available:
        show_message_box("Error", "Rust binary not available. Please build the plugin first with 'cargo build --release'.", MessageBoxButtonSet.OKButtonSet)
        return

    # Get folder to analyze
    current_path = _original_binary_path(bv)
    folder_path = get_directory_name_input("Select folder with binary files", os.path.dirname(current_path) if current_path else "")
    if not folder_path:
        return

    # Get output file path
    output_path = get_save_filename_input("Save results as", "Parquet files (*.parquet)", os.path.join(folder_path, "jaccard_pairwise.parquet"))
    if not output_path:
        return

    command = [
        rust_binary_path,
        "--pairwise",
        f"--folder={folder_path}",
        f"--output={output_path}",
    ]
    JaccardTask(
        command,
        f"Pairwise analysis completed. Results saved to {output_path}",
        output_path=output_path,
    ).start()

# Register the plugin commands
PluginCommand.register("Jaccard Similarity",
                      "Perform pairwise byte-chunk Jaccard similarity analysis of binaries in a folder",
                      analyze_folder_pairwise_jaccard)

PluginCommand.register("Jaccard Similarity (Reference)",
                      "Compare the current binary's raw bytes against binaries in a folder",
                      analyze_folder_jaccard)
