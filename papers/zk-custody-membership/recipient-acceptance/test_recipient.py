"""Run fresh public-only proof verification, policy corpus and durable-state tests."""
from __future__ import annotations
import argparse
from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import sqlite3
import subprocess
import sys
import threading
import time
from recipient import Receiver, TimeBounds, digest, encode

PAYLOAD = b"synthetic request: demonstrate approved release membership"


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--binary", type=Path, required=True)
    parser.add_argument("--binary-sha256", required=True)
    parser.add_argument("--public", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    args.out.mkdir(parents=True, exist_ok=False)
    corpus = Path(__file__).resolve().parents[3] / "conformance/proposals/zk-custody/acceptance/cases.json"
    vectors = json.loads(corpus.read_text(encoding="utf-8-sig"))
    bundle = (args.public / "bundle-01.json").read_bytes()
    reports = []

    def receiver(name, bounds=TimeBounds(150,151,"synthetic-test-clock"), grant=True):
        r = Receiver(args.out / (name + ".db"), args.binary, args.binary_sha256,
                     args.public / "expected-01.json", args.public / "trust.json",
                     args.public / "verifying-key.bin", lambda: bounds)
        if grant:
            r.enroll(authority="synthetic-recipient-admin", not_before=100, deadline=200)
        return r

    def submit(r, key="request-1", payload=PAYLOAD, proof=bundle):
        return r.submit(bundle=proof, payload=payload, idempotency_key=key)

    def record(name, r, result):
        reports.append(dict(name=name, result=result, trace=r.trace()))

    for case in vectors["cases"]:
        bounds = TimeBounds(*case["bounds"], "synthetic-test-clock") if case["bounds"] else None
        r = receiver(case["name"], bounds, case.get("grant", True))
        if case.get("withdraw"):
            r.withdraw(authority="synthetic-recipient-admin")
        if case.get("epoch"):
            r.advance_epoch(authority="synthetic-recipient-admin", epoch=case["epoch"])
        result = submit(r)
        assert result["reason"] == case["reason"], result
        assert result["historical"]["proof_valid"] is True
        record(case["name"], r, result)

    r = receiver("restart-replay")
    first = submit(r)
    r = receiver("restart-replay", TimeBounds(250,251,"synthetic-test-clock"), grant=False)
    r.withdraw(authority="synthetic-recipient-admin")
    replay = submit(r)
    assert replay["seq"] == first["seq"] and replay["replay"] and not replay["new_acceptance"]
    assert replay["current_use"] == "not-reassessed-historical-receipt"
    assert sum(e["kind"] == "acceptance" for e in r.trace()) == 1
    conflict = submit(r, payload=PAYLOAD+b"changed")
    assert conflict["reason"] == "idempotency-conflict"
    record("restart-replay-after-expiry-and-withdrawal", r, replay)
    record("changed-payload-same-idempotency-key", r, conflict)

    r = receiver("new-key-same-challenge")
    submit(r)
    result = submit(r, "request-2")
    assert result["reason"] == "challenge-spent"
    record("new-key-same-challenge", r, result)

    r = receiver("payload-mismatch")
    result = submit(r, payload=b"different request")
    assert result["reason"] == "request-digest-mismatch"
    record("payload-mismatch", r, result)

    r = receiver("invalid-proof")
    changed = json.loads(bundle)
    proof = bytearray.fromhex(changed["proof_hex"])
    proof[10] ^= 1
    changed["proof_hex"] = proof.hex()
    result = submit(r, proof=encode(changed))
    assert result["reason"] == "historical-proof-invalid"
    assert result["historical"]["verification_outcome"] == "invalid-proof"
    record("invalid-proof", r, result)

    r = receiver("invalid-holder-signature")
    changed = json.loads(bundle)
    signature = bytearray.fromhex(changed["approvals"][0]["signature_hex"])
    signature[0] ^= 1
    changed["approvals"][0]["signature_hex"] = signature.hex()
    result = submit(r, proof=encode(changed))
    assert result["reason"] == "historical-proof-invalid"
    assert result["historical"]["verification_outcome"] == "invalid-authorization"
    record("invalid-holder-signature", r, result)

    for name, field in (("changed-challenge", "challenge"), ("changed-context", "policy_digest"),
                        ("changed-request", "request_digest"), ("changed-epoch", "epoch")):
        changed = json.loads(bundle)
        changed["statement"][field] = "2" if field == "epoch" else "00"*32 if field == "challenge" else digest(b"different")
        r = receiver(name)
        result = submit(r, proof=encode(changed))
        assert result["reason"] == "historical-proof-invalid"
        record(name, r, result)

    r = receiver("clock-rollback", TimeBounds(201,201,"synthetic-test-clock"))
    submit(r)
    r.clock = lambda: TimeBounds(150,151,"synthetic-test-clock")
    result = submit(r, "request-2")
    assert result["reason"] == "clock-rollback"
    record("clock-rollback", r, result)
    for name, bounds in (("clock-invalid-order",TimeBounds(160,150,"clock")),
                         ("clock-bool",TimeBounds(True,151,"clock")),
                         ("clock-no-source",TimeBounds(150,151,""))):
        r = receiver(name,bounds)
        result = submit(r)
        assert result["reason"] == "trusted-time-unestablished"
        record(name,r,result)

    # Two genuine threads race for one acceptance. BEGIN IMMEDIATE is the shared
    # linearization lock; both verify the actual proof, and neither mocks it.
    r = receiver("concurrent-identical")
    with ThreadPoolExecutor(2) as pool:
        results = list(pool.map(lambda _: submit(r), range(2)))
    assert sum(v["new_acceptance"] for v in results) == 1
    assert sum(e["kind"] == "acceptance" for e in r.trace()) == 1
    record("concurrent-identical", r, results)

    # Force both overlapping control/request orderings by holding the same DB
    # transaction lock. The queued operation cannot commit ahead of the holder.
    for accept_first in (True, False):
        name = "concurrent-accept-first" if accept_first else "concurrent-withdraw-first"
        r = receiver(name)
        entered, release = threading.Event(), threading.Event()
        if accept_first:
            def clock():
                entered.set()
                assert release.wait(15)
                return TimeBounds(150,151,"synthetic-test-clock")
            r.clock = clock
            with ThreadPoolExecutor(2) as pool:
                accepted = pool.submit(submit,r)
                assert entered.wait(15)
                withdrawn = pool.submit(r.withdraw, authority="synthetic-recipient-admin")
                release.set()
                result, withdrawal_seq = accepted.result(), withdrawn.result()
            assert result["decision"] == "accepted" and result["seq"] < withdrawal_seq
        else:
            with r._transaction() as db:
                r._put(db,"withdrawn","1")
                withdrawal_seq = r._event(db,"withdrawal-received",{"authority":"synthetic-recipient-admin"})
                with ThreadPoolExecutor(1) as pool:
                    # Keep future outside executor context until DB lock releases.
                    future = pool.submit(r.verify_historical,bundle)
                    assert future.result()["proof_valid"]
                pool = ThreadPoolExecutor(1)
                accepted = pool.submit(submit,r)
            result = accepted.result()
            pool.shutdown()
            assert result["reason"] == "withdrawal-received" and withdrawal_seq < result["seq"]
        record(name,r,result)

    # Kill a separate process mid-write, then reopen. Neither receipt nor event
    # survives an uncommitted transaction; a committed receipt was replayed above.
    r = receiver("crash-before-commit")
    crash = "import sqlite3,os,sys; d=sqlite3.connect(sys.argv[1]); d.execute('BEGIN IMMEDIATE'); d.execute(\"INSERT INTO events(kind,data) VALUES ('acceptance','{}')\"); d.execute(\"INSERT INTO receipts VALUES ('request-1','bad','{}')\"); os._exit(73)"
    result = subprocess.run([sys.executable,"-c",crash,str(r.database)],check=False)
    assert result.returncode == 73
    result = submit(receiver("crash-before-commit",grant=False))
    assert result["new_acceptance"] and sum(e["kind"] == "acceptance" for e in r.trace()) == 1
    record("crash-before-commit",r,result)

    # Administrative failures cannot create permissions.
    for name, operation in (("wrong-withdrawal-authority", lambda r:r.withdraw(authority="other")),
                            ("epoch-rollback",lambda r:r.advance_epoch(authority="synthetic-recipient-admin",epoch=0)),
                            ("approval-replacement",lambda r:r.enroll(authority="other",not_before=100,deadline=300))):
        r=receiver(name)
        try:
            operation(r)
        except ValueError:
            record(name,r,{"administrative_input":"refused"})
        else:
            raise AssertionError(name)
    try:
        Receiver(args.out/"bad-pin.db",args.binary,"sha256:"+"00"*32,args.public/"expected-01.json",args.public/"trust.json",args.public/"verifying-key.bin")
    except ValueError:
        reports.append(dict(name="wrong-verifier-binary-pin",result="refused"))
    else:
        raise AssertionError("bad binary pin")
    output = dict(passed=len(reports), binary_sha256=args.binary_sha256,
                  public_bundle_sha256=digest(bundle), cases=reports)
    (args.out/"results.json").write_bytes(encode(output))
    print(json.dumps({"passed":len(reports),"results":str(args.out/"results.json")}))

if __name__ == "__main__":
    main()
