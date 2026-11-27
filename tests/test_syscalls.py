import os
import socket
import sys
import tempfile
import unittest

from blackbox import read_trace, run_recorded, verify_trace
from blackbox.syscalls import parse_strace, strace_available

CWD = "/work/proj"
SKIP = {".git", "__pycache__"}

SAMPLE = r"""
100 10.000100 execve("/usr/bin/python3", ["python3", "-c", "print(\"hi\")"], 0x7ffd /* 12 vars */) = 0
100 10.000200 openat(AT_FDCWD, "/etc/ld.so.cache", O_RDONLY|O_CLOEXEC) = 3
100 10.000300 openat(AT_FDCWD, "out/result.txt", O_WRONLY|O_CREAT|O_TRUNC, 0666) = 4
100 10.000400 openat(AT_FDCWD, "/home/user/.ssh/config", O_WRONLY|O_APPEND) = 5
100 10.000500 openat(AT_FDCWD, "/work/proj/__pycache__/x.pyc", O_WRONLY|O_CREAT, 0666) = 6
100 10.000600 openat(AT_FDCWD, "/dev/null", O_WRONLY) = 7
100 10.000700 openat(AT_FDCWD, "missing.txt", O_WRONLY|O_CREAT, 0666) = -1 EACCES (Permission denied)
100 10.000800 openat(AT_FDCWD, "out/result.txt", O_WRONLY|O_TRUNC) = 4
100 10.000900 unlink("old.log")        = 0
100 10.001000 rename("a.tmp", "a.txt") = 0
100 10.001100 connect(3, {sa_family=AF_INET, sin_port=htons(443), sin_addr=inet_addr("93.184.216.34")}, 16) = -1 EINPROGRESS (Operation now in progress)
100 10.001200 connect(4, {sa_family=AF_INET6, sin6_port=htons(8080), sin6_flowinfo=htonl(0), inet_pton(AF_INET6, "::1", &sin6_addr), sin6_scope_id=0}, 28) = 0
100 10.001300 connect(5, {sa_family=AF_UNIX, sun_path="/run/x.sock"}, 110) = 0
101 10.001400 openat(AT_FDCWD, "threaded.txt",  <unfinished ...>
100 10.001500 execve("/bin/nope", ["nope"], 0x7ffd /* 1 vars */) = -1 ENOENT (No such file or directory)
101 10.001600 <... openat resumed>O_WRONLY|O_CREAT, 0644) = 8
"""


def parse(text=SAMPLE, **kw):
    return parse_strace(text.strip().splitlines(), CWD, SKIP, 10.0, **kw)


class ParserTests(unittest.TestCase):
    def kinds(self, kind):
        return [d for k, d in parse() if k == kind]

    def test_exec_keeps_argv_and_skips_failures(self):
        execs = self.kinds("exec")
        self.assertEqual(len(execs), 1)
        self.assertEqual(execs[0]["argv"], ["python3", "-c", 'print("hi")'])

    def test_writes_are_relative_inside_cwd_absolute_outside(self):
        paths = [d["path"] for d in self.kinds("fs_write")]
        self.assertIn("out/result.txt", paths)
        self.assertIn("/home/user/.ssh/config", paths)
        self.assertIn("a.txt", paths)

    def test_noise_failures_and_reads_are_dropped(self):
        paths = [d["path"] for d in self.kinds("fs_write")]
        self.assertNotIn("/etc/ld.so.cache", paths)
        self.assertNotIn("/dev/null", paths)
        self.assertFalse(any("__pycache__" in p for p in paths))
        self.assertNotIn("missing.txt", paths)

    def test_repeated_writes_are_deduplicated(self):
        paths = [d["path"] for d in self.kinds("fs_write")]
        self.assertEqual(paths.count("out/result.txt"), 1)

    def test_delete_and_rename_source(self):
        paths = [d["path"] for d in self.kinds("fs_delete")]
        self.assertEqual(sorted(paths), ["a.tmp", "old.log"])

    def test_network_attempts(self):
        nets = {(d["host"], d["port"]): d for d in self.kinds("net")}
        self.assertEqual(nets[("93.184.216.34", 443)]["result"], "EINPROGRESS")
        self.assertEqual(nets[("::1", 8080)]["family"], "ipv6")
        self.assertEqual(nets[("::1", 8080)]["result"], "ok")
        self.assertEqual(len(nets), 2)  # the unix socket is not reported

    def test_unfinished_resumed_calls_are_joined(self):
        self.assertIn("threaded.txt", [d["path"] for d in self.kinds("fs_write")])

    def test_event_cap_reports_dropped(self):
        events = parse(max_events=2)
        self.assertEqual(events[-1][0], "capture_truncated")
        self.assertGreater(events[-1][1]["dropped"], 0)

    def test_timestamps_are_relative_to_start(self):
        first = parse()[0][1]
        self.assertEqual(first["at_ms"], 0)


@unittest.skipUnless(strace_available(), "strace not installed")
class LiveTests(unittest.TestCase):
    def test_deep_run_captures_real_activity(self):
        server = socket.socket()
        server.bind(("127.0.0.1", 0))
        server.listen(1)
        port = server.getsockname()[1]
        code = (
            "import socket, subprocess, os;"
            "open('made.txt','w').write('x');"
            "os.remove('made.txt');"
            "subprocess.run(['true']);"
            f"socket.create_connection(('127.0.0.1', {port}))"
        )
        with tempfile.TemporaryDirectory() as d:
            trace = os.path.join(d, "t.jsonl")
            exit_code = run_recorded([sys.executable, "-c", code], trace, d, deep=True)
            server.close()
            events = read_trace(trace)
            types = {e["type"] for e in events}
            if "capture_warning" in types:
                self.skipTest("ptrace is blocked in this environment")
            self.assertEqual(exit_code, 0)
            self.assertTrue(verify_trace(trace).ok)
            by_type = lambda t: [e["data"] for e in events if e["type"] == t]
            self.assertTrue(any(e["argv"][0] == "true" for e in by_type("exec")))
            self.assertIn("made.txt", [e["path"] for e in by_type("fs_write")])
            self.assertIn("made.txt", [e["path"] for e in by_type("fs_delete")])
            self.assertIn(("127.0.0.1", port), [(e["host"], e["port"]) for e in by_type("net")])
            # created and removed inside the run: invisible to a snapshot diff
            self.assertEqual(by_type("file_change"), [])


if __name__ == "__main__":
    unittest.main()
