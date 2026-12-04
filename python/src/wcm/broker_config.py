"""Inspect the reference broker's public configuration without opening model keys.

This module does not attest a running broker, start a service or fetch collateral.
Both startup and preflight consume the same resolved public configuration.
"""
from __future__ import annotations

import hashlib
import os
import re
import stat
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Mapping

from cryptography import x509
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import serialization

from ._canonicalize import canonicalize
from ._certificates import load_pem_certificate
from ._quote_verify import JsonQuoteParser, QuoteVerifier, TrustStore
from .hybrid_seal import HYBRID_TRANSPORT_PROFILE
from .kbs import _normalize_platform_instances
from .nvidia import NvidiaGpuVerifier, build_gpu_verifier
from .provisioning_wire import loads_strict

PUBLIC_CONFIG_BYTES = 1 << 20
REPORT_VERSION = "wcm-broker-preflight/v1"


def parse_transport_profile(value: str = "x25519") -> str:
    if value not in ("x25519", HYBRID_TRANSPORT_PROFILE):
        raise ValueError("WCM_TRANSPORT_PROFILE must be 'x25519' or '" + HYBRID_TRANSPORT_PROFILE + "'")
    return value


def parse_launch_offset(value: str | None) -> int:
    if value is None or not value.strip():
        raise ValueError("WCM_CPU_TRUST_ROOT_FILE requires WCM_CPU_LAUNCH_MEASUREMENT_OFFSET")
    try:
        offset = int(value.strip(), 0)
    except ValueError:
        raise ValueError("WCM_CPU_LAUNCH_MEASUREMENT_OFFSET must be a non-negative integer") from None
    if offset < 0:
        raise ValueError("WCM_CPU_LAUNCH_MEASUREMENT_OFFSET must be non-negative")
    return offset


@dataclass(frozen=True)
class BrokerConfigSpec:
    transport_profile: str
    launch_offset: int | None
    keystore_path: str | None = field(repr=False)
    cpu_root_path: str | None = field(repr=False)
    gpu_root_path: str | None = field(repr=False)
    identities_path: str | None = field(repr=False)
    instances_path: str | None = field(repr=False)

    @classmethod
    def from_environment(cls, environment: Mapping[str, str]) -> BrokerConfigSpec:
        # Capture once; startup must not mix successive environment snapshots.
        env = dict(environment)
        names = (
            "WCM_TRANSPORT_PROFILE", "WCM_CPU_LAUNCH_MEASUREMENT_OFFSET",
            "WCM_KEYSTORE_FILE", "WCM_CPU_TRUST_ROOT_FILE", "WCM_GPU_TRUST_ROOT_FILE",
            "WCM_TRUSTED_MANIFEST_IDENTITIES_FILE", "WCM_ALLOWED_PLATFORM_INSTANCES_FILE",
        )
        if any(name in env and not isinstance(env[name], str) for name in names):
            raise ValueError("broker environment settings must be strings")
        cpu = env.get("WCM_CPU_TRUST_ROOT_FILE") or None
        return cls(
            parse_transport_profile(env.get("WCM_TRANSPORT_PROFILE", "x25519")),
            parse_launch_offset(env.get("WCM_CPU_LAUNCH_MEASUREMENT_OFFSET")) if cpu else None,
            env.get("WCM_KEYSTORE_FILE") or None, cpu,
            env.get("WCM_GPU_TRUST_ROOT_FILE") or None,
            env.get("WCM_TRUSTED_MANIFEST_IDENTITIES_FILE") or None,
            env.get("WCM_ALLOWED_PLATFORM_INSTANCES_FILE") or None,
        )


def _public_bytes(path: str, key_path: str | None) -> bytes:
    # Follow administrator-supplied projected-volume links, retaining their
    # resolved identity for change detection. No trust in a hostile host follows.
    supplied = Path(path)
    candidate = supplied.resolve(strict=True)
    if key_path:
        secret = Path(key_path)
        if candidate.resolve() == secret.resolve():
            raise ValueError("public configuration aliases the model keystore")
        if secret.exists() and candidate.exists() and os.path.samefile(candidate, secret):
            raise ValueError("public configuration aliases the model keystore")
    before = candidate.lstat()
    if not stat.S_ISREG(before.st_mode):
        raise ValueError("public configuration must resolve to a regular file")
    if before.st_size > PUBLIC_CONFIG_BYTES:
        raise ValueError("public configuration exceeds its byte limit")
    # Configuration paths are administrator-controlled. This detects ordinary
    # replacement; it does not make an adversarial filesystem trustworthy.
    with candidate.open("rb") as stream:
        opened = os.fstat(stream.fileno())
        if not stat.S_ISREG(opened.st_mode) or (opened.st_dev, opened.st_ino) != (before.st_dev, before.st_ino):
            raise ValueError("public configuration changed while opening")
        data = stream.read(PUBLIC_CONFIG_BYTES + 1)
        after = os.fstat(stream.fileno())
    final = candidate.lstat()
    if len(data) > PUBLIC_CONFIG_BYTES:
        raise ValueError("public configuration exceeds its byte limit")
    if supplied.resolve(strict=True) != candidate or (after.st_size, after.st_mtime_ns, final.st_ino, final.st_dev) != (
        before.st_size, before.st_mtime_ns, before.st_ino, before.st_dev
    ) or len(data) != before.st_size:
        raise ValueError("public configuration changed while reading")
    return data


@dataclass(frozen=True)
class EffectiveBrokerConfig:
    spec: BrokerConfigSpec = field(repr=False)
    cpu_root: x509.Certificate | None = field(repr=False)
    gpu_verifier: NvidiaGpuVerifier | None = field(repr=False)
    gpu_root_digest: str | None
    identities: frozenset[str] = field(repr=False)
    instances: frozenset[str] | None = field(repr=False)

    def cpu_verifier(self) -> QuoteVerifier | None:
        if self.cpu_root is None:
            return None
        trust = TrustStore()
        trust.add_root(self.cpu_root)
        return QuoteVerifier(JsonQuoteParser(launch_measurement_offset=self.spec.launch_offset),
                             trust, require_launch_measurement=True)

    def controls(self) -> dict[str, bool | str]:
        return {
            "recipient_binding": True,
            "cpu_evidence_required": True,
            "gpu_evidence_required": True,
            "cpu_verifier": self.cpu_root is not None,
            "gpu_verifier": self.gpu_verifier is not None,
            "trusted_manifest_identities": bool(self.identities),
            "allowed_platform_instances": self.instances is not None,
            "transport_profile": self.spec.transport_profile,
        }

    def identity(self) -> str:
        # No path or private key material enters this identity or its report.
        root_digest = None if self.cpu_root is None else hashlib.sha256(
            self.cpu_root.public_bytes(serialization.Encoding.DER)).hexdigest()
        public = {
            "profile": REPORT_VERSION,
            "controls": self.controls(), "cpu_root_sha256": root_digest,
            "gpu_root_sha256": self.gpu_root_digest,
            "launch_offset": self.spec.launch_offset,
            "trusted_identities": sorted(self.identities),
            "instances": None if self.instances is None else sorted(self.instances),
        }
        return "sha256:" + hashlib.sha256(canonicalize(public)).hexdigest()


def resolve_public_config(spec: BrokerConfigSpec) -> EffectiveBrokerConfig:
    cpu = None
    gpu = None
    gpu_digest = None
    if spec.cpu_root_path:
        cpu = load_pem_certificate(_public_bytes(spec.cpu_root_path, spec.keystore_path))
    if spec.gpu_root_path:
        raw_gpu = _public_bytes(spec.gpu_root_path, spec.keystore_path)
        gpu = build_gpu_verifier(raw_gpu)
        gpu_digest = hashlib.sha256(raw_gpu).hexdigest()
    identities: frozenset[str] = frozenset()
    if spec.identities_path:
        values = loads_strict(_public_bytes(spec.identities_path, spec.keystore_path))
        if not isinstance(values, list) or not all(isinstance(x, str) for x in values):
            raise ValueError("WCM_TRUSTED_MANIFEST_IDENTITIES_FILE must contain a JSON string array")
        identities = frozenset(values)
    instances = None
    if spec.instances_path:
        values = loads_strict(_public_bytes(spec.instances_path, spec.keystore_path))
        if not isinstance(values, list):
            raise ValueError("WCM_ALLOWED_PLATFORM_INSTANCES_FILE must contain a JSON string array")
        instances = _normalize_platform_instances(values)
    return EffectiveBrokerConfig(spec, cpu, gpu, gpu_digest, identities, instances)


def probe_transport(profile: str) -> None:
    """A native capability exercise, not a FIPS self-test or certification."""
    if parse_transport_profile(profile) == HYBRID_TRANSPORT_PROFILE:
        from .hybrid_seal import generate_hybrid_transport_keypair, open_hybrid_sealed, seal_to_hybrid_public_key
        private, public = generate_hybrid_transport_keypair()
        if open_hybrid_sealed(seal_to_hybrid_public_key(public, b""), private) != b"":
            raise ValueError("hybrid transport capability failed")


def preflight_broker(environment: Mapping[str, str], required: Mapping[str, bool | str], *,
                     capability_probe: Callable[[str], None] | None = None) -> dict[str, Any]:
    """Compare inspected construction inputs with an explicit local requirement.

    Unknown requirements fail. No keystore is opened. A successful result describes
    configuration only, not a live worker, usable keys, isolation or attestation.
    The optional probe is dependency injection for local tests, not request input.
    """
    if not isinstance(required, Mapping) or not required:
        raise ValueError("an explicit nonempty required-control profile is required")
    for name, value in required.items():
        if not isinstance(name, str) or re.fullmatch(r"[a-z][a-z0-9_]{0,63}", name) is None:
            raise ValueError("invalid required-control name")
        if name == "transport_profile":
            if not isinstance(value, str):
                raise ValueError("transport_profile requirement must be a string")
        elif type(value) is not bool:
            raise ValueError("control requirements must be booleans")
    result: dict[str, Any] = {
        "schema": REPORT_VERSION, "status": "invalid-configuration", "accepted": False,
        "evidence_source": "inspected-construction-inputs", "configuration_identity": None,
        "hardware_attested": False, "deployed_configuration_verified": False,
        "model_keys": "not-inspected", "checks": [],
    }
    try:
        config = resolve_public_config(BrokerConfigSpec.from_environment(environment))
        configuration_identity = config.identity()
    except (ValueError, OSError, OverflowError, RuntimeError):
        # Never include arbitrary paths, configuration values or library errors.
        return result
    actual = config.controls()
    capability = True
    try:
        (capability_probe or probe_transport)(config.spec.transport_profile)
    except (ValueError, RuntimeError, ImportError, UnsupportedAlgorithm):
        capability = False
    checks: list[dict[str, Any]] = []
    for name, expected in sorted(required.items()):
        supported = name in actual
        if name == "transport_profile" and expected not in ("x25519", HYBRID_TRANSPORT_PROFILE):
            supported = False
        checks.append({"control": name, "status": "unsupported" if not supported else
                       "satisfied" if actual[name] == expected else "unsatisfied"})
    checks.append({"control": "transport_capability", "status": "satisfied" if capability else "unavailable"})
    accepted = all(c["status"] == "satisfied" for c in checks)
    result.update(status="configuration-satisfied" if accepted else "requirements-not-satisfied",
                  accepted=accepted, configuration_identity=configuration_identity, checks=checks,
                  effective_controls=actual)
    return result


def main() -> int:
    import argparse
    import json
    parser = argparse.ArgumentParser(description="Inspect public broker configuration; never opens model keys.")
    parser.add_argument("--requirements", type=Path, required=True)
    args = parser.parse_args()
    try:
        raw = _public_bytes(str(args.requirements), os.environ.get("WCM_KEYSTORE_FILE"))
        requirements = loads_strict(raw)
        result = preflight_broker(os.environ, requirements)
    except (ValueError, OSError, OverflowError, RuntimeError):
        print(json.dumps({"schema": REPORT_VERSION, "accepted": False, "status": "invalid-input"}))
        return 2
    print(json.dumps(result, sort_keys=True))
    return 0 if result["accepted"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
