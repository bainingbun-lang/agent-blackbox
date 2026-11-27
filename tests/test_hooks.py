import io
import json
import os
import sys
import tempfile
import unittest
from unittest import mock

from blackbox import read_trace, run_recorded, verify_trace
from blackbox.cli import main
from blackbox.hooks import BLOCK_EXIT, claude_code_config, handle_hook

POLICY = {
    "deny_commands": [r"^rm -rf", r"curl .*\| *sh"],
    "write_roots": ["src"],
    "deny_paths": [".env"],
    "allow_hosts": ["docs.python.org"],
}


def call(tool, tool_input, event="PreToolUse", cwd="/work", **extra):
    return {
        "hook_event_name": event,
        "session_id": "s1",
        "cwd": cwd,
        "tool_name": tool,
        "tool_input": tool_input,
        **extra,
    }


class HookTests(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.trace = os.path.join(self.dir.name, "t.jsonl")

    def tearDown(self):
        self.dir.cleanup()

    def tool_events(self):
        return [e["data"] for e in read_trace(self.trace) if e["type"] == "tool_call"]

    def test_records_and_chains(self):
        handle_hook(call("Bash", {"command": "ls"}), self.trace)
        handle_hook(call("Bash", {"command": "ls"}, "PostToolUse", tool_response={"out": "x"}), self.trace)
        handle_hook({"hook_event_name": "SessionEnd", "cwd": "/work"}, self.trace)
        result = verify_trace(self.trace)
        self.assertTrue(result.ok and result.complete)
        pre, post = self.tool_events()
        self.assertEqual((pre["phase"], post["phase"]), ("pre", "post"))
        self.assertIn("response_sha256", post)

    def test_without_policy_nothing_is_blocked(self):
        status, _ = handle_hook(call("Bash", {"command": "rm -rf /"}), self.trace)
        self.assertEqual(status, 0)

    def test_dangerous_command_is_blocked_and_logged(self):
        status, message = handle_hook(call("Bash", {"command": "rm -rf build"}), self.trace, policy=POLICY)
        self.assertEqual(status, BLOCK_EXIT)
        self.assertIn("deny_commands", message)
        event = self.tool_events()[0]
        self.assertTrue(event["blocked"])

    def test_write_outside_root_and_denied_path(self):
        status, _ = handle_hook(call("Write", {"file_path": "/work/src/a.py"}), self.trace, policy=POLICY)
        self.assertEqual(status, 0)
        status, message = handle_hook(call("Write", {"file_path": "/home/u/.ssh/config"}), self.trace, policy=POLICY)
        self.assertEqual(status, BLOCK_EXIT)
        self.assertIn("write_roots", message)
        status, _ = handle_hook(call("Edit", {"file_path": ".env"}), self.trace, policy=POLICY)
        self.assertEqual(status, BLOCK_EXIT)

    def test_reading_a_file_is_not_a_write(self):
        status, _ = handle_hook(call("Read", {"file_path": "/etc/passwd"}), self.trace, policy=POLICY)
        self.assertEqual(status, 0)

    def test_web_hosts_are_checked_by_name(self):
        ok, _ = handle_hook(call("WebFetch", {"url": "https://docs.python.org/3/"}), self.trace, policy=POLICY)
        bad, message = handle_hook(call("WebFetch", {"url": "https://evil.example/x"}), self.trace, policy=POLICY)
        self.assertEqual((ok, bad), (0, BLOCK_EXIT))
        self.assertIn("evil.example", message)

    def test_policy_sees_the_full_command_even_when_the_trace_clips_it(self):
        padded = "echo " + "a" * 3000 + "; rm -rf x"
        policy = {"deny_commands": [r"rm -rf x$"]}
        status, _ = handle_hook(call("Bash", {"command": padded}), self.trace, policy=policy)
        self.assertEqual(status, BLOCK_EXIT)
        stored = self.tool_events()[0]
        self.assertLess(len(stored["command"]), 2100)
        self.assertIn("command_sha256", stored)

    def test_post_hook_never_blocks(self):
        status, _ = handle_hook(call("Bash", {"command": "rm -rf x"}, "PostToolUse"), self.trace, policy=POLICY)
        self.assertEqual(status, 0)

    def test_unrelated_events_and_closed_trace_are_ignored(self):
        self.assertEqual(handle_hook({"hook_event_name": "UserPromptSubmit"}, self.trace), (0, ""))
        self.assertFalse(os.path.exists(self.trace))
        handle_hook({"hook_event_name": "SessionEnd", "cwd": "/w"}, self.trace)
        status, message = handle_hook(call("Bash", {"command": "ls"}), self.trace)
        self.assertEqual(status, 0)
        self.assertIn("closed", message)

    def test_cli_fails_open_on_garbage_and_blocks_on_policy(self):
        with mock.patch.object(sys, "stdin", io.StringIO("not json")):
            self.assertEqual(main(["hook", "-t", self.trace]), 0)
        policy_path = os.path.join(self.dir.name, "p.json")
        with open(policy_path, "w") as fh:
            json.dump(POLICY, fh)
        payload = json.dumps(call("Bash", {"command": "rm -rf build"}))
        with mock.patch.object(sys, "stdin", io.StringIO(payload)):
            self.assertEqual(main(["hook", "-t", self.trace, "-p", policy_path]), BLOCK_EXIT)

    def test_hook_config_shape(self):
        config = claude_code_config("rel/t.jsonl", "p.json")
        pre = config["hooks"]["PreToolUse"][0]
        self.assertEqual(pre["matcher"], "*")
        command = pre["hooks"][0]["command"]
        self.assertTrue(command.startswith("blackbox hook --trace "))
        self.assertIn("--policy", command)
        self.assertIn(os.path.abspath("rel/t.jsonl"), command)
        self.assertIn("SessionEnd", config["hooks"])


class PassthroughTests(unittest.TestCase):
    def test_run_without_output_capture(self):
        with tempfile.TemporaryDirectory() as d:
            trace = os.path.join(d, "t.jsonl")
            code = run_recorded([sys.executable, "-c", "print('hi')"], trace, d, capture_output=False)
            self.assertEqual(code, 0)
            self.assertTrue(verify_trace(trace).ok)
            command = next(e for e in read_trace(trace) if e["type"] == "command")
            self.assertEqual(command["data"]["stdout"], {"captured": False})
            self.assertFalse(read_trace(trace)[0]["data"]["output_captured"])


if __name__ == "__main__":
    unittest.main()
