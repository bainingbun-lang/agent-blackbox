import json
import os
import sys
import tempfile
import unittest

from blackbox import TraceWriter, evaluate, read_trace, run_recorded, verify_trace
from blackbox.cli import main
from blackbox.recorder import diff_snapshots, snapshot

KEY = b"test-key"


class TraceTests(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.path = os.path.join(self.dir.name, "t.jsonl")

    def tearDown(self):
        self.dir.cleanup()

    def _write(self, key=None):
        with TraceWriter(self.path, key) as w:
            w.append("session_start", {"argv": ["x"], "cwd": "/", "platform": "p", "signed": bool(key)})
            w.append("command", {"argv": ["x"], "exit_code": 0, "duration_ms": 1,
                                "stdout": {"bytes": 0}, "stderr": {"bytes": 0}})
            w.append("session_end", {"exit_code": 0, "file_changes": 0})

    def _rewrite(self, mutate):
        events = read_trace(self.path)
        mutate(events)
        with open(self.path, "w", encoding="utf-8") as fh:
            for e in events:
                fh.write(json.dumps(e) + "\n")

    def test_valid_trace(self):
        self._write()
        result = verify_trace(self.path)
        self.assertTrue(result.ok)
        self.assertTrue(result.complete)
        self.assertEqual(result.events, 3)

    def test_edited_content_is_detected(self):
        self._write()
        self._rewrite(lambda ev: ev[1]["data"].update(exit_code=1))
        result = verify_trace(self.path)
        self.assertFalse(result.ok)
        self.assertTrue(any("hash" in e for e in result.errors))

    def test_deleted_event_is_detected(self):
        self._write()
        self._rewrite(lambda ev: ev.pop(1))
        self.assertFalse(verify_trace(self.path).ok)

    def test_truncated_trace_is_incomplete_but_chain_valid(self):
        self._write()
        self._rewrite(lambda ev: ev.pop())
        result = verify_trace(self.path)
        self.assertTrue(result.ok)
        self.assertFalse(result.complete)

    def test_rehashed_forgery_fails_signature(self):
        self._write(KEY)
        self.assertTrue(verify_trace(self.path, KEY).signed)
        # An attacker without the key recomputes hashes consistently:
        with TraceWriter(self.path) as forged:
            forged.append("session_start", {"argv": ["y"], "cwd": "/", "platform": "p", "signed": False})
            forged.append("session_end", {"exit_code": 0, "file_changes": 0})
        result = verify_trace(self.path, KEY)
        self.assertFalse(result.ok)
        self.assertFalse(result.signed)

    def test_wrong_key_rejected(self):
        self._write(KEY)
        self.assertFalse(verify_trace(self.path, b"other").ok)

    def test_append_continues_chain_and_refuses_after_end(self):
        with TraceWriter(self.path) as w:
            w.append("session_start", {})
        with TraceWriter(self.path, append=True) as w:
            w.append("net", {"host": "example.com"})
        self.assertTrue(verify_trace(self.path).ok)
        with TraceWriter(self.path, append=True) as w:
            w.append("session_end", {"exit_code": 0, "file_changes": 0})
        with self.assertRaises(ValueError):
            TraceWriter(self.path, append=True)

    def test_garbage_file_is_reported_not_raised(self):
        with open(self.path, "w") as fh:
            fh.write("not json\n")
        self.assertFalse(verify_trace(self.path).ok)


class RecorderTests(unittest.TestCase):
    def test_snapshot_diff(self):
        with tempfile.TemporaryDirectory() as d:
            for name, text in (("a.txt", "1"), ("b.txt", "1")):
                with open(os.path.join(d, name), "w") as fh:
                    fh.write(text)
            before = snapshot(d)
            with open(os.path.join(d, "a.txt"), "w") as fh:
                fh.write("2")
            os.remove(os.path.join(d, "b.txt"))
            with open(os.path.join(d, "c.txt"), "w") as fh:
                fh.write("3")
            changes = {c["path"]: c["change"] for c in diff_snapshots(before, snapshot(d))}
            self.assertEqual(changes, {"a.txt": "modified", "b.txt": "deleted", "c.txt": "created"})

    def test_run_records_command_and_file_changes(self):
        with tempfile.TemporaryDirectory() as d:
            trace = os.path.join(d, "trace.jsonl")
            code = run_recorded(
                [sys.executable, "-c", "open('out.txt','w').write('hi'); print('hello'); raise SystemExit(3)"],
                trace, d, KEY,
            )
            self.assertEqual(code, 3)
            result = verify_trace(trace, KEY)
            self.assertTrue(result.ok and result.complete and result.signed)
            events = read_trace(trace)
            command = next(e for e in events if e["type"] == "command")
            self.assertEqual(command["data"]["exit_code"], 3)
            self.assertIn("hello", command["data"]["stdout"]["tail"])
            changes = [e["data"] for e in events if e["type"] == "file_change"]
            self.assertEqual(changes[0]["path"], "out.txt")
            self.assertEqual(changes[0]["change"], "created")

    def test_missing_executable(self):
        with tempfile.TemporaryDirectory() as d:
            trace = os.path.join(d, "t.jsonl")
            self.assertEqual(run_recorded(["definitely-not-a-command-xyz"], trace, d), 127)
            result = verify_trace(trace)
            self.assertTrue(result.ok and result.complete)


class PolicyTests(unittest.TestCase):
    def _events(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "t.jsonl")
            with TraceWriter(path) as w:
                w.append("session_start", {})
                w.append("command", {"argv": ["rm", "-rf", "build"], "exit_code": 0})
                w.append("file_change", {"path": "src/app.py", "change": "modified", "sha256": "x"})
                w.append("file_change", {"path": "config/.env", "change": "created", "sha256": "x"})
                w.append("net", {"host": "evil.example"})
            return read_trace(path)

    def test_rules(self):
        policy = {
            "deny_commands": [r"^rm -rf"],
            "write_roots": ["src"],
            "deny_paths": [".env"],
            "allow_hosts": ["api.example.com"],
        }
        rules = sorted((v.rule, v.seq) for v in evaluate(self._events(), policy))
        self.assertEqual(
            rules,
            [("allow_hosts", 4), ("deny_commands", 1), ("deny_paths", 3), ("write_roots", 3)],
        )

    def test_dot_root_means_workspace_only(self):
        def hits(path):
            event = {"seq": 0, "type": "fs_write", "data": {"path": path}}
            return evaluate([event], {"write_roots": ["."]})
        self.assertEqual(hits("src/a.py"), [])
        self.assertEqual(hits("a.py"), [])
        self.assertTrue(hits("/home/u/.ssh/config"))
        self.assertTrue(hits("../outside.txt"))

    def test_home_shortcut_in_roots(self):
        path = os.path.expanduser("~/.codex/state.sqlite")
        event = {"seq": 0, "type": "fs_write", "data": {"path": path}}
        self.assertEqual(evaluate([event], {"write_roots": [".", "~/.codex"]}), [])
        self.assertTrue(evaluate([event], {"write_roots": ["."]}))

    def test_empty_policy_allows_everything(self):
        self.assertEqual(evaluate(self._events(), {}), [])


class CliTests(unittest.TestCase):
    def test_run_verify_check_roundtrip(self):
        with tempfile.TemporaryDirectory() as d:
            trace = os.path.join(d, "t.jsonl")
            policy = os.path.join(d, "p.json")
            with open(policy, "w") as fh:
                json.dump({"deny_paths": ["*.pem"]}, fh)
            self.assertEqual(
                main(["run", "-t", trace, "-d", d, "--", sys.executable, "-c", "open('k.pem','w')"]), 0
            )
            self.assertEqual(main(["verify", trace]), 0)
            self.assertEqual(main(["check", trace, policy]), 1)
            self.assertEqual(main(["event", trace, "net", '{"host": "x"}']), 2)  # already closed

    def test_manual_session(self):
        with tempfile.TemporaryDirectory() as d:
            trace = os.path.join(d, "t.jsonl")
            self.assertEqual(main(["start", trace, "--note", "agent run"]), 0)
            self.assertEqual(main(["event", trace, "net", '{"host": "api.example.com"}']), 0)
            self.assertEqual(main(["end", trace]), 0)
            result = verify_trace(trace)
            self.assertTrue(result.ok and result.complete)
            self.assertEqual([e["type"] for e in read_trace(trace)],
                             ["session_start", "net", "session_end"])
            self.assertEqual(main(["end", trace]), 2)


if __name__ == "__main__":
    unittest.main()
