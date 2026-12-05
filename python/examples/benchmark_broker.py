"""Actual local broker paths with synthetic signed evidence; no hardware claim."""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import math
import os
import platform
import statistics
import sys
import time
from dataclasses import asdict
from datetime import datetime, timedelta, timezone
from pathlib import Path

import cryptography
from cryptography import x509
from cryptography.hazmat.backends.openssl.backend import backend
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.x509.oid import NameOID
from wcm import (CompositeEvidence, CpuQuote, HYBRID_TRANSPORT_PROFILE,
                 JsonQuoteParser, KeyBrokerService, QuoteVerifier, TrustStore,
                 WeightCustodyManifest, generate_hybrid_transport_keypair,
                 generate_transport_keypair, open_hybrid_sealed, open_sealed)
from wcm.renewal import evidence_identity, manifest_identity, renewal_public_key

NOW = datetime(2026, 12, 4, tzinfo=timezone.utc)


def cert(subject, issuer, key, issuer_key, ca):
    name = lambda value: x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, value)])
    return (x509.CertificateBuilder().subject_name(name(subject)).issuer_name(name(issuer))
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(NOW - timedelta(days=1)).not_valid_after(NOW + timedelta(days=1))
            .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True)
            .sign(issuer_key, hashes.SHA256()))


class SyntheticEvidence:
    """Fresh disposable PKI, never a vendor attestation or trust anchor."""
    def __init__(self):
        root_key = ec.generate_private_key(ec.SECP256R1())
        self.root = cert("benchmark-root", "benchmark-root", root_key, root_key, True)
        self.key = ec.generate_private_key(ec.SECP256R1())
        self.leaf = cert("benchmark-leaf", "benchmark-root", self.key, root_key, False)
        trust = TrustStore()
        trust.add_root(self.root)
        self.verifier = QuoteVerifier(JsonQuoteParser(), trust)

    def make(self, broker, manifest, public):
        nonce = broker.issue_challenge().nonce
        body = hashlib.sha256(bytes.fromhex(nonce) + bytes.fromhex(public)).digest() + bytes(32)
        quote = {"report_b64": base64.b64encode(body).decode(),
                 "signature_b64": base64.b64encode(self.key.sign(body, ec.ECDSA(hashes.SHA256()))).decode(),
                 "leaf_pem": self.leaf.public_bytes(serialization.Encoding.PEM).decode(),
                 "intermediates_pem": [], "report_data_offset": 0}
        return CompositeEvidence(cpu=CpuQuote(
            platform="amd-sev-snp", assurance_tier="hardware-attested",
            serving_image_measurement=manifest.release_policy.required_serving_image.accepted_measurements[0].measurement,
            nonce_echo=nonce, attestation_key_id="synthetic-benchmark-only",
            transport_public_key=public,
            quote_b64=base64.b64encode(json.dumps(quote).encode()).decode()))


def encoded(value):
    # A declared example wire encoding; not a new WCM protocol.
    return json.dumps(value, sort_keys=True, separators=(",", ":"),
                      default=lambda raw: base64.b64encode(raw).decode()).encode()


def percentiles(samples):
    ordered = sorted(samples)
    return {"median": statistics.median(ordered),
            "p95_nearest_rank": ordered[math.ceil(len(ordered) * 0.95) - 1]}


def run_benchmark(manifest_path, *, iterations=25, warmups=3, mode="all"):
    if (isinstance(iterations, bool) or not isinstance(iterations, int) or not 1 <= iterations <= 10000
            or isinstance(warmups, bool) or not isinstance(warmups, int) or not 0 <= warmups <= 1000):
        raise ValueError("iterations must be 1..10000 and warmups 0..1000")
    if mode not in ("all", "classical", "hybrid"):
        raise ValueError("unsupported mode")
    manifest = WeightCustodyManifest.model_validate_json(Path(manifest_path).read_text())
    pki = SyntheticEvidence()
    key = os.urandom(32)
    rows = []
    profiles = ["x25519", HYBRID_TRANSPORT_PROFILE]
    if mode == "classical": profiles = profiles[:1]
    if mode == "hybrid": profiles = profiles[1:]
    for profile in profiles:
        hybrid = profile == HYBRID_TRANSPORT_PROFILE
        keygen = generate_hybrid_transport_keypair if hybrid else generate_transport_keypair
        opener = open_hybrid_sealed if hybrid else open_sealed
        signing_key = Ed25519PrivateKey.generate()
        trusted_renewal_key = renewal_public_key(signing_key)
        broker = KeyBrokerService({manifest.weights_hash: key}, now=lambda: NOW,
            cpu_quote_verifier=pki.verifier, require_cpu_quote_verification=True,
            renewal_signing_key=signing_key, transport_profile=profile, trusted_manifest_identities={manifest_identity(manifest)})
        for operation in ["initial-release", "signed-keyless-renewal"]:
            samples = []
            nonces, descriptors = set(), set()
            failures = []
            for i in range(warmups + iterations):
                total_start = time.perf_counter_ns()
                private, public = keygen()
                evidence = pki.make(broker, manifest, public)
                if evidence.cpu.nonce_echo in nonces or public in descriptors:
                    raise RuntimeError("freshness invariant failed")
                nonces.add(evidence.cpu.nonce_echo); descriptors.add(public)
                started = time.perf_counter_ns()
                if operation == "initial-release":
                    decision = broker.verify_and_release(manifest, evidence)
                    broker_ms = (time.perf_counter_ns() - started) / 1e6
                    valid = (decision.released and decision.key is None and decision.sealed_key is not None
                             and opener(decision.sealed_key, private) == key)
                    sealed_bytes = len(decision.sealed_key or b"")
                    replay_refused = not broker.verify_and_release(manifest, evidence).released
                else:
                    decision = broker.verify_for_renewal(manifest, evidence)
                    broker_ms = (time.perf_counter_ns() - started) / 1e6
                    valid = (decision.renewed and decision.verify(trusted_renewal_key)
                             and decision.manifest_hash == manifest_identity(manifest)
                             and decision.evidence_hash == evidence_identity(evidence)
                             and decision.challenge_nonce_hash == "sha256:" + hashlib.sha256(evidence.cpu.nonce_echo.encode()).hexdigest())
                    sealed_bytes = 0  # A signed renewal does not transport a key.
                    replay = broker.verify_for_renewal(manifest, evidence)
                    replay_refused = not replay.renewed and replay.verify(trusted_renewal_key)
                total_ms = (time.perf_counter_ns() - total_start) / 1e6
                if not valid or not replay_refused:
                    failures.append({"iteration": i, "warmup": i < warmups,
                                     "verified": bool(valid), "replay_refused": replay_refused})
                if i >= warmups:
                    samples.append({"broker_ms": broker_ms, "local_cycle_with_checks_ms": total_ms,
                        "request_json_bytes": len(encoded(evidence.model_dump(mode="json", exclude_none=True))),
                        "response_json_bytes": len(encoded(asdict(decision))),
                        "recipient_descriptor_bytes": len(bytes.fromhex(public)),
                        "sealed_payload_bytes": sealed_bytes,
                        "verified": bool(valid), "replay_refused": replay_refused})
            rows.append({"profile": profile, "operation": operation, "warmups": warmups,
                         "iterations": iterations, "failures": failures,
                         "unique_challenges": len(nonces), "unique_recipient_keys": len(descriptors),
                         "broker_ms": percentiles([s["broker_ms"] for s in samples]),
                         "samples": samples})
    return {"format": "wcm/broker-benchmark/v1", "synthetic_evidence": True,
            "environment": {"python": platform.python_version(), "system": platform.system(),
                            "machine": platform.machine(), "cryptography": cryptography.__version__,
                            "openssl": backend.openssl_version_text()},
            "rows": rows, "ok": all(not row["failures"] for row in rows),
            "timing_scope": "broker_ms times only the broker call; local cycle also includes key generation, synthetic evidence, result verification and replay control",
            "wire_encoding": "sorted compact JSON; dataclass byte values encoded as standard base64",
            "omitted": ["network", "hardware quote generation", "vendor revocation service", "inference", "two-holder service orchestration", "manifest joint-signature verification (trusted identity supplied)"]}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--iterations", type=int, default=25)
    parser.add_argument("--warmups", type=int, default=3)
    parser.add_argument("--mode", choices=["all", "classical", "hybrid"], default="all")
    parser.add_argument("--manifest", type=Path, default=Path(__file__).parent / "benchmark-data/manifest.json")
    args = parser.parse_args()
    try:
        result = run_benchmark(args.manifest, iterations=args.iterations, warmups=args.warmups, mode=args.mode)
    except (ValueError, RuntimeError) as exc:
        print(f"benchmark failed: {exc}", file=sys.stderr)
        return 1
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
