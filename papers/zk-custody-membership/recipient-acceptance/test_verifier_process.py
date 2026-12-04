"""Native, harmless process-boundary tests; not substitutes for real proof tests."""
from concurrent.futures import ThreadPoolExecutor
import json
import os
from contextlib import closing
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

from recipient import Receiver, TimeBounds, decode_verdict, digest, encode
from verifier_process import Completed, Limits, Supervisor, VerifierExecutionError, capabilities


FIXTURE = r'''
import json,os,subprocess,sys,time
from pathlib import Path
mode=sys.argv[1]
if mode in ("stdout", "stderr"):
    stream=getattr(sys,mode).buffer
    for _ in range(4096):
        stream.write(b"x"*4096)
        stream.flush()
elif mode == "sleep":
    if len(sys.argv)>2: Path(sys.argv[2]).write_text(str(os.getpid()))
    time.sleep(30)
elif mode in ("child", "child-exit"):
    child=subprocess.Popen([sys.executable,"-c","import time;time.sleep(30)"],close_fds=False)
    Path(sys.argv[2]).write_text(str(child.pid))
    if mode == "child": time.sleep(30)
    else: print("parent-finished")
elif mode == "normal":
    sys.stdout.buffer.write(b"ok")
    sys.stderr.buffer.write(b"diagnostic")
elif mode == "boundary":
    sys.stdout.buffer.write(b"x"*int(sys.argv[2]))
elif mode == "environment":
    print(json.dumps({k:os.environ.get(k) for k in ["PYTHONPATH","LD_PRELOAD","PATH"]}))
elif mode == "partial":
    sys.stdout.write('{"proof_valid":true')
    sys.stdout.flush()
    sys.exit(3)
'''


def alive(pid):
    if os.name == "nt":
        import ctypes
        from ctypes import wintypes as w
        k = ctypes.WinDLL("kernel32", use_last_error=True)
        k.OpenProcess.argtypes = (w.DWORD, w.BOOL, w.DWORD)
        k.OpenProcess.restype = w.HANDLE
        k.GetExitCodeProcess.argtypes = (w.HANDLE, ctypes.POINTER(w.DWORD))
        k.GetExitCodeProcess.restype = w.BOOL
        k.CloseHandle.argtypes = (w.HANDLE,)
        handle = k.OpenProcess(0x1000, False, pid)
        if not handle:
            return False
        try:
            code = w.DWORD()
            return bool(k.GetExitCodeProcess(handle, ctypes.byref(code))) and code.value == 259
        finally:
            k.CloseHandle(handle)
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False


def verdict(status="verified-historical-custody-proof", proof=True, auth=True, binding=True):
    return dict(proof_valid=proof, authorization_signatures_valid=auth,
                statement_binding_valid=binding, status=status,
                current_authorization="unestablished", model_execution="unestablished")


class SupervisorTests(unittest.TestCase):
    def command(self, mode, *args):
        return [str(Path(sys.executable).resolve()), "-c", FIXTURE, mode, *map(str, args)]

    def test_normal_output_and_separate_stderr(self):
        r = Supervisor().run(self.command("normal"))
        self.assertEqual((r.returncode, r.stdout, r.stderr), (0, b"ok", b"diagnostic"))

    def test_stream_bounds_stop_each_flood(self):
        for stream in ("stdout", "stderr"):
            with self.subTest(stream=stream):
                s = Supervisor(Limits(timeout_seconds=5, stdout_bytes=1024, stderr_bytes=1024))
                started = time.monotonic()
                with self.assertRaises(VerifierExecutionError) as caught:
                    s.run(self.command(stream))
                self.assertEqual(caught.exception.code, "verifier-" + stream + "-limit")
                self.assertLess(time.monotonic() - started, 8)
                self.assertEqual(s.run(self.command("normal")).returncode, 0)

    def test_exact_output_boundary(self):
        for size in (63, 64):
            self.assertEqual(len(Supervisor(Limits(stdout_bytes=64)).run(self.command("boundary", size)).stdout), size)
        with self.assertRaises(VerifierExecutionError) as caught:
            Supervisor(Limits(stdout_bytes=64)).run(self.command("boundary", 65))
        self.assertEqual(caught.exception.code, "verifier-stdout-limit")

    def test_deadline_kills_direct_child(self):
        # Allow instrumented Windows Python startup; the fixture sleeps 30s,
        # so the 10s test deadline must still interrupt it and kill descendants.
        with tempfile.TemporaryDirectory() as temp:
            marker = Path(temp) / "pid"
            with self.assertRaises(VerifierExecutionError) as caught:
                Supervisor(Limits(timeout_seconds=10)).run(self.command("sleep", marker))
            self.assertEqual(caught.exception.code, "verifier-timeout")
            self.assertTrue(marker.exists())
            self.assertFalse(alive(int(marker.read_text())))

    def test_child_cleanup_on_timeout_and_normal_parent_exit(self):
        for mode in ("child", "child-exit"):
            with self.subTest(mode=mode), tempfile.TemporaryDirectory() as temp:
                marker = Path(temp) / "child.pid"
                s = Supervisor(Limits(timeout_seconds=10))
                if mode == "child":
                    with self.assertRaises(VerifierExecutionError) as caught:
                        s.run(self.command(mode, marker))
                    self.assertEqual(caught.exception.code, "verifier-timeout")
                else:
                    self.assertEqual(s.run(self.command(mode, marker)).stdout.strip(), b"parent-finished")
                self.assertTrue(marker.exists())
                # POSIX init/subreaper may retain a killed child's zombie; this
                # test concerns Windows Job Object termination on the local run.
                if os.name == "nt":
                    self.assertFalse(alive(int(marker.read_text())))

    def test_concurrent_admission_and_slot_recovery(self):
        with tempfile.TemporaryDirectory() as temp, ThreadPoolExecutor(1) as pool:
            marker = Path(temp) / "active.pid"
            s = Supervisor(Limits(timeout_seconds=10, max_parallel=1))
            future = pool.submit(s.run, self.command("sleep", marker))
            limit = time.monotonic() + 12
            while not marker.exists() and not future.done() and time.monotonic() < limit:
                time.sleep(0.01)
            self.assertTrue(marker.exists())
            with self.assertRaises(VerifierExecutionError) as caught:
                s.run(self.command("normal"))
            self.assertEqual(caught.exception.code, "verifier-admission-limit")
            with self.assertRaises(VerifierExecutionError):
                future.result()
            self.assertEqual(s.run(self.command("normal")).stdout, b"ok")

    def test_no_request_environment_or_executable_path_lookup(self):
        with mock.patch.dict(os.environ, {"PYTHONPATH": "untrusted", "LD_PRELOAD": "untrusted"}):
            data = json.loads(Supervisor().run(self.command("environment")).stdout)
        self.assertEqual(data, {"PYTHONPATH": None, "LD_PRELOAD": None, "PATH": None})
        with self.assertRaises(VerifierExecutionError):
            Supervisor().run(["python", "-c", "print(1)"])

    def test_unsupported_limits_fail_explicitly(self):
        self.assertFalse(capabilities()["address_space_limit"])
        with self.assertRaises(ValueError):
            Supervisor(Limits(required_capabilities=("address_space_limit",)))
        with self.assertRaises(ValueError):
            Supervisor(Limits(required_capabilities=("unknown",)))
        if os.name == "nt":
            self.assertEqual(Supervisor(Limits(required_capabilities=("descendant_containment",))).run(self.command("normal")).stdout, b"ok")

    def test_invalid_administrator_limits(self):
        for kwargs in ({"timeout_seconds": float("nan")}, {"timeout_seconds": True},
                       {"timeout_seconds": 0}, {"stdout_bytes": -1},
                       {"stderr_bytes": 1048577}, {"max_parallel": 0}):
            with self.subTest(kwargs=kwargs), self.assertRaises(ValueError):
                Limits(**kwargs)

    def test_startup_failure_returns_slot(self):
        s = Supervisor(Limits(max_parallel=1))
        with self.assertRaises(VerifierExecutionError) as caught:
            s.run([str(Path(tempfile.gettempdir()) / "no-such-wcm-verifier.exe")])
        self.assertEqual(caught.exception.code, "verifier-startup-failed")
        self.assertEqual(s.run(self.command("normal")).returncode, 0)

    def test_cleanup_failure_latches_supervisor_unavailable(self):
        s = Supervisor()
        cleanup = s._cleanup
        def fail_after_cleanup(process, job):
            cleanup(process, job)
            raise VerifierExecutionError("verifier-cleanup-failed")
        with mock.patch.object(s, "_cleanup", side_effect=fail_after_cleanup):
            with self.assertRaises(VerifierExecutionError):
                s.run(self.command("normal"))
        with self.assertRaises(VerifierExecutionError) as caught:
            s.run(self.command("normal"))
        self.assertEqual(caught.exception.code, "verifier-supervisor-unavailable")

    @unittest.skipUnless(os.name == "nt", "Windows suspended startup contract")
    def test_failed_job_attachment_never_runs_suspended_verifier(self):
        with tempfile.TemporaryDirectory() as temp:
            marker = Path(temp) / "must-not-run"
            with mock.patch("verifier_process._WindowsJob.attach_and_resume",
                            side_effect=VerifierExecutionError("verifier-containment-unavailable")):
                with self.assertRaises(VerifierExecutionError) as caught:
                    Supervisor().run(self.command("sleep", marker))
            self.assertEqual(caught.exception.code, "verifier-containment-unavailable")
            self.assertFalse(marker.exists())


class VerdictBoundaryTests(unittest.TestCase):
    def test_bundle_bounds_precede_copy_or_hashing(self):
        class NotWireBytes:
            def __bytes__(self):
                raise AssertionError("untrusted object must not be converted")
        for value in (NotWireBytes(), bytearray(32769), b""):
            with self.subTest(kind=type(value).__name__):
                self.assertEqual(Receiver.verify_historical(None, value)["status"], "bundle-bound")
                with self.assertRaises(ValueError):
                    Receiver.submit(None, bundle=value, payload=b"", idempotency_key="unit")

    def test_mutable_bundle_is_detached_before_fingerprint_and_verification(self):
        payload = b"synthetic byte binding test"
        with tempfile.TemporaryDirectory() as temp:
            p = Path(temp)
            expected = {"epoch": "1", "challenge": "challenge", "request_digest": digest(payload)}
            for name, value in (("expected", encode(expected)), ("trust", b"{}"), ("vk", b"synthetic")):
                (p / name).write_bytes(value)
            binary = Path(sys.executable).resolve()
            r = Receiver(p / "state.db", binary, digest(binary.read_bytes()), p / "expected", p / "trust", p / "vk",
                         lambda: TimeBounds(10, 11, "synthetic-clock"), execution_limits=Limits())
            original = b"original-proof"
            caller_storage = bytearray(original)
            checked = []
            def inspect(proof):
                # Deterministically simulate caller mutation after fingerprinting.
                caller_storage[:] = b"different-proof"
                checked.append(proof)
                return {"proof_valid": False, "verification_outcome": "invalid-proof"}
            with mock.patch.object(r, "verify_historical", side_effect=inspect):
                r.submit(bundle=caller_storage, payload=payload, idempotency_key="byte-binding")
            self.assertEqual(checked, [original])
            self.assertIsInstance(checked[0], bytes)
            with closing(sqlite3.connect(r.database)) as db:
                fingerprint = db.execute("SELECT fingerprint FROM receipts WHERE idem='byte-binding'").fetchone()[0]
            self.assertEqual(fingerprint, digest(encode({"bundle": digest(checked[0]), "payload": digest(payload)})))

    @unittest.skipUnless(os.name == "nt", "parent-crash descendant containment requires Windows Job Objects")
    def test_recipient_process_crash_during_verification_cannot_accept(self):
        with tempfile.TemporaryDirectory() as temp:
            p = Path(temp)
            payload = b"synthetic crash test"
            expected = {"epoch": "1", "challenge": "challenge", "request_digest": digest(payload)}
            for name, value in (("expected", encode(expected)), ("trust", b"{}"), ("vk", b"synthetic")):
                (p / name).write_bytes(value)
            # This fixture replaces the command only to hold the verifier alive
            # deterministically. The separate full proof corpus uses real gnark.
            worker = '''
import sys
from pathlib import Path
sys.path.insert(0, sys.argv[1])
from recipient import Receiver,TimeBounds,digest
from verifier_process import Limits
from test_verifier_process import FIXTURE
p=Path(sys.argv[2]); binary=Path(sys.executable).resolve()
r=Receiver(p/'state.db',binary,digest(binary.read_bytes()),p/'expected',p/'trust',p/'vk',lambda:TimeBounds(10,11,'synthetic'),execution_limits=Limits(timeout_seconds=30))
r.enroll(authority='synthetic-authority',not_before=1,deadline=100)
run=r.verifier.run
r.verifier.run=lambda command,**kwargs:run([str(binary),'-c',FIXTURE,'child',str(p/'child.pid')])
r.submit(bundle=b'synthetic',payload=b'synthetic crash test',idempotency_key='crash')
'''
            process = subprocess.Popen([sys.executable, "-c", worker, str(Path(__file__).resolve().parent), str(p)],
                                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            try:
                until = time.monotonic() + 8
                while not (p / "child.pid").exists() and process.poll() is None and time.monotonic() < until:
                    time.sleep(0.01)
                self.assertTrue((p / "child.pid").exists())
                child_pid = int((p / "child.pid").read_text())
                process.kill()
                process.wait(timeout=5)
                until = time.monotonic() + 5
                while alive(child_pid) and time.monotonic() < until:
                    time.sleep(0.01)
                self.assertFalse(alive(child_pid))
                with closing(sqlite3.connect(p / "state.db")) as db:
                    self.assertEqual(db.execute("SELECT COUNT(*) FROM spent").fetchone()[0], 0)
                    self.assertEqual(db.execute("SELECT COUNT(*) FROM events WHERE kind='acceptance'").fetchone()[0], 0)
            finally:
                if process.poll() is None:
                    process.kill()
                process.wait(timeout=5)

    def test_verified_and_invalid_proof_are_distinct(self):
        good = decode_verdict(Completed(0, encode(verdict()), b""))
        bad = decode_verdict(Completed(1, encode(verdict("proof-invalid", False)), b""))
        self.assertEqual(good["verification_outcome"], "verified")
        self.assertEqual(bad["verification_outcome"], "invalid-proof")

    def test_authorization_and_statement_refusals_remain_distinct(self):
        for status, flags, expected in (
                ("authorization-invalid", (False, False, True), "invalid-authorization"),
                ("statement-mismatch", (False, False, False), "invalid-statement")):
            got = decode_verdict(Completed(1, encode(verdict(status, *flags)), b""))
            self.assertEqual(got["verification_outcome"], expected)

    def test_malformed_partial_duplicate_or_inconsistent_output_never_accepts(self):
        values = [b'{"proof_valid":true', b'[]', b'null', b'{"x":NaN}',
                  b'{"proof_valid":false,"proof_valid":true}', b"\xff", b"[" * 2000]
        for raw in values:
            with self.subTest(raw=raw[:30]):
                self.assertEqual(decode_verdict(Completed(0, raw, b""))["verification_outcome"], "execution-error")
        for v, code in ((verdict(), 1), (verdict(proof=1), 0), (verdict(status="invented"), 0),
                        (dict(verdict(), model_execution="proved"), 0)):
            self.assertEqual(decode_verdict(Completed(code, encode(v), b""))["verification_outcome"], "execution-error")

    def test_configuration_and_engine_failures_do_not_count_as_invalid_proof(self):
        for status in ("verification-error", "invalid-trust-configuration"):
            got = decode_verdict(Completed(1, encode(verdict(status, False, False, False)), b""))
            self.assertEqual(got["verification_outcome"], "execution-error")
            self.assertIsNone(got["proof_valid"])

    def test_execution_failures_cannot_commit_acceptance_or_spend_challenge(self):
        payload = b"synthetic unit test only"
        with tempfile.TemporaryDirectory() as temp:
            p = Path(temp)
            expected = {"epoch": "1", "challenge": "challenge", "request_digest": digest(payload)}
            for name, value in (("expected", encode(expected)), ("trust", b"{}"), ("vk", b"synthetic")):
                (p / name).write_bytes(value)
            binary = Path(sys.executable).resolve()
            r = Receiver(p / "state.db", binary, digest(binary.read_bytes()), p / "expected", p / "trust", p / "vk",
                         lambda: TimeBounds(10, 11, "synthetic-clock"), execution_limits=Limits())
            r.enroll(authority="synthetic-authority", not_before=1, deadline=100)
            cases = ("verifier-timeout", "verifier-stdout-limit", "verifier-stderr-limit", "verifier-cleanup-failed", "verifier-admission-limit")
            for i, code in enumerate(cases):
                with mock.patch.object(r.verifier, "run", side_effect=VerifierExecutionError(code)):
                    decision = r.submit(bundle=b"synthetic", payload=payload, idempotency_key="case-" + str(i))
                self.assertEqual(decision["reason"], "historical-verifier-error")
                self.assertEqual(decision["historical"]["status"], code)
                self.assertFalse(decision["new_acceptance"])
            with mock.patch.object(r.verifier, "run", return_value=Completed(3, b'{"proof_valid":true', b"")):
                decision = r.submit(bundle=b"synthetic", payload=payload, idempotency_key="partial")
            self.assertEqual(decision["reason"], "historical-verifier-error")
            self.assertFalse(any(e["kind"] == "acceptance" for e in r.trace()))
            with closing(sqlite3.connect(r.database)) as db:
                self.assertEqual(db.execute("SELECT COUNT(*) FROM spent").fetchone()[0], 0)


if __name__ == "__main__":
    unittest.main()
