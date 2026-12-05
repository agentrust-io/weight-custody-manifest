"""Optional recipient transaction research; no key release or serving operation.

Only submit() consumes prover-controlled data. Construction, enrollment, control
and clock provisioning are recipient administration, never proof input.
"""
from __future__ import annotations

from contextlib import contextmanager
from dataclasses import dataclass
import hashlib
import json
from pathlib import Path
import re
import sqlite3
import subprocess
import tempfile
from typing import Callable

MAX_DOCUMENT = 32768
TOKEN = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:/-]{0,191}\Z")


def encode(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()


def digest(raw):
    return "sha256:" + hashlib.sha256(raw).hexdigest()


def bounded(path, limit=MAX_DOCUMENT):
    with Path(path).open("rb") as source:
        raw = source.read(limit + 1)
    if not raw or len(raw) > limit:
        raise ValueError("input exceeds fixed bound")
    return raw


def token(value):
    if not isinstance(value, str) or not TOKEN.fullmatch(value):
        raise ValueError("invalid bounded identifier")
    return value


@dataclass(frozen=True)
class TimeBounds:
    """Recipient's trusted inclusive bounds on this transaction's commit time.

    This is an explicit external assumption, not a claim made by a proof or a
    reading of the ordinary system clock. The provider must account for clock
    error and transaction latency. Missing/invalid bounds fail closed.
    """
    earliest: int
    latest: int
    source: str


class Receiver:
    def __init__(self, database, binary, binary_sha256, expected, trust, vk,
                 clock: Callable[[], TimeBounds | None] | None = None):
        self.database = Path(database)
        self.binary = Path(binary).resolve(strict=True)
        self.binary_sha256 = binary_sha256
        self.inputs = {"expected": bounded(expected), "trust": bounded(trust), "vk": bounded(vk)}
        self.statement = json.loads(self.inputs["expected"])
        self.clock = clock
        # Constructor inputs must arrive through recipient administration.
        self.identity = digest(encode(dict({k: digest(v) for k, v in self.inputs.items()},
                                           binary_sha256=binary_sha256)))
        self._pin_binary()
        with self._transaction() as db:
            schema = """
                CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
                CREATE TABLE IF NOT EXISTS events (
                    seq INTEGER PRIMARY KEY AUTOINCREMENT, kind TEXT NOT NULL, data TEXT NOT NULL);
                CREATE TABLE IF NOT EXISTS receipts (
                    idem TEXT PRIMARY KEY, fingerprint TEXT NOT NULL, decision TEXT NOT NULL);
                CREATE TABLE IF NOT EXISTS spent (challenge TEXT PRIMARY KEY, seq INTEGER NOT NULL);
            """
            for statement in schema.split(";"):
                if statement.strip():
                    db.execute(statement)
            prior = self._get(db, "identity")
            if prior is not None and prior != self.identity:
                raise ValueError("recipient trust registration changed")
            self._put(db, "identity", self.identity)
            if self._get(db, "epoch") is None:
                self._put(db, "epoch", self.statement["epoch"])

    @contextmanager
    def _transaction(self):
        db = sqlite3.connect(self.database, timeout=30, isolation_level=None)
        try:
            db.execute("PRAGMA synchronous=FULL")
            db.execute("BEGIN IMMEDIATE")
            yield db
            db.commit()
        except BaseException:
            db.rollback()
            raise
        finally:
            db.close()

    @staticmethod
    def _get(db, key):
        row = db.execute("SELECT value FROM meta WHERE key=?", (key,)).fetchone()
        return None if row is None else row[0]

    @staticmethod
    def _put(db, key, value):
        db.execute("INSERT OR REPLACE INTO meta VALUES (?,?)", (key, str(value)))

    @staticmethod
    def _event(db, kind, value):
        return db.execute("INSERT INTO events(kind,data) VALUES (?,?)",
                          (kind, encode(value).decode())).lastrowid

    def _pin_binary(self):
        if digest(bounded(self.binary, 64 * 1024 * 1024)) != self.binary_sha256:
            raise ValueError("verifier binary identity mismatch")

    def enroll(self, *, authority, not_before, deadline):
        """Recipient admin imports an independently authenticated approval.

        The exact registered statement fixes request, audience, policy, epoch,
        challenge and both commitments. This method is not a public endpoint.
        No renewal of this one-shot registration is permitted.
        """
        token(authority)
        if (type(not_before) is not int or type(deadline) is not int
                or not 0 <= not_before < deadline <= 2**53 - 1):
            raise ValueError("invalid approval interval")
        grant = dict(authority=authority, not_before=not_before, deadline=deadline,
                     statement_sha256=digest(self.inputs["expected"]))
        with self._transaction() as db:
            if self._get(db, "grant") is not None:
                raise ValueError("registration is immutable; use a fresh challenge/database")
            self._put(db, "grant", encode(grant).decode())
            return self._event(db, "approval-received", grant)

    def withdraw(self, *, authority):
        token(authority)
        with self._transaction() as db:
            grant = self._get(db, "grant")
            if grant is None or json.loads(grant)["authority"] != authority:
                raise ValueError("withdrawal authority differs from registered authority")
            self._put(db, "withdrawn", "1")
            return self._event(db, "withdrawal-received", {"authority": authority})

    def advance_epoch(self, *, authority, epoch):
        token(authority)
        if type(epoch) is not int or not 0 <= epoch <= 2**53 - 1:
            raise ValueError("invalid epoch")
        with self._transaction() as db:
            grant = self._get(db, "grant")
            if grant is None or json.loads(grant)["authority"] != authority:
                raise ValueError("epoch authority differs from registered authority")
            if epoch <= int(self._get(db, "epoch")):
                raise ValueError("epoch must advance")
            self._put(db, "epoch", epoch)
            return self._event(db, "epoch-advanced", {"authority": authority, "epoch": epoch})

    def verify_historical(self, bundle):
        """Always execute the pinned real verifier; never accept a Boolean claim."""
        raw = bytes(bundle)
        if not 0 < len(raw) <= MAX_DOCUMENT:
            return {"proof_valid": False, "status": "bundle-bound"}
        self._pin_binary()
        with tempfile.TemporaryDirectory(prefix="wcm-recipient-") as temporary:
            directory = Path(temporary)
            for name, data in dict(self.inputs, bundle=raw).items():
                (directory / name).write_bytes(data)
            command = [str(self.binary), "verify"]
            for flag in ("bundle", "expected", "trust", "vk"):
                command.extend(("--" + flag, str(directory / flag)))
            result = subprocess.run(command, capture_output=True, timeout=60, check=False)
            if len(result.stdout) > MAX_DOCUMENT:
                raise ValueError("verifier output exceeds fixed bound")
            verdict = json.loads(result.stdout)
            required = (verdict.get("proof_valid") is True
                        and verdict.get("authorization_signatures_valid") is True
                        and verdict.get("statement_binding_valid") is True
                        and verdict.get("status") == "verified-historical-custody-proof")
            if (result.returncode == 0) != required:
                raise ValueError("inconsistent verifier verdict")
            return verdict

    def submit(self, *, bundle, payload, idempotency_key):
        token(idempotency_key)
        if not isinstance(payload, bytes) or len(payload) > 1024 * 1024:
            raise ValueError("payload exceeds fixed bound")
        fingerprint = digest(encode({"bundle": digest(bundle), "payload": digest(payload)}))
        historical = self.verify_historical(bundle)
        with self._transaction() as db:
            old = db.execute("SELECT fingerprint,decision FROM receipts WHERE idem=?",
                             (idempotency_key,)).fetchone()
            if old:
                if old[0] != fingerprint:
                    seq = self._event(db, "idempotency-conflict", {"key": idempotency_key})
                    return dict(decision="denied", reason="idempotency-conflict", seq=seq,
                                historical=historical, new_acceptance=False)
                receipt = json.loads(old[1])
                return dict(receipt, replay=True, new_acceptance=False,
                            current_use="not-reassessed-historical-receipt")
            grant_raw = self._get(db, "grant")
            bounds = self.clock() if self.clock is not None else None
            reason = "accepted"
            if historical.get("proof_valid") is not True:
                reason = "historical-proof-invalid"
            elif digest(payload) != self.statement["request_digest"]:
                reason = "request-digest-mismatch"
            elif grant_raw is None:
                reason = "authority-unestablished"
            elif self._get(db, "withdrawn") == "1":
                reason = "withdrawal-received"
            elif self._get(db, "epoch") != self.statement["epoch"]:
                reason = "stale-epoch"
            elif (not isinstance(bounds, TimeBounds) or type(bounds.earliest) is not int
                  or type(bounds.latest) is not int or not 0 <= bounds.earliest <= bounds.latest <= 2**53 - 1
                  or not isinstance(bounds.source, str) or not TOKEN.fullmatch(bounds.source)):
                reason = "trusted-time-unestablished"
            else:
                grant = json.loads(grant_raw)
                prior = self._get(db, "time-floor")
                if prior is not None and bounds.earliest < int(prior):
                    reason = "clock-rollback"
                elif bounds.earliest < grant["not_before"]:
                    reason = "before-approval-or-uncertain"
                elif bounds.latest >= grant["deadline"]:
                    reason = "expired-or-uncertain"
                elif db.execute("SELECT 1 FROM spent WHERE challenge=?",
                                (self.statement["challenge"],)).fetchone():
                    reason = "challenge-spent"
                self._put(db, "time-floor", max(int(prior or 0), bounds.earliest))
            accepted = reason == "accepted"
            receipt = dict(decision="accepted" if accepted else "denied", reason=reason,
                           historical=historical, replay=False, new_acceptance=accepted,
                           current_use="accepted-at-recorded-order" if accepted else "refused",
                           request_digest=digest(payload), expected_sha256=digest(self.inputs["expected"]),
                           idempotency_key=idempotency_key,
                           time_bounds=vars(bounds) if isinstance(bounds, TimeBounds) else None,
                           withdrawal_knowledge="recipient-committed-events-only")
            seq = self._event(db, "acceptance" if accepted else "refusal", receipt)
            receipt["seq"] = seq
            db.execute("INSERT INTO receipts VALUES (?,?,?)",
                       (idempotency_key, fingerprint, encode(receipt).decode()))
            if accepted:
                db.execute("INSERT INTO spent VALUES (?,?)", (self.statement["challenge"], seq))
            return receipt

    def trace(self):
        with self._transaction() as db:
            return [dict(seq=s, kind=k, data=json.loads(d)) for s, k, d in
                    db.execute("SELECT seq,kind,data FROM events ORDER BY seq")]
