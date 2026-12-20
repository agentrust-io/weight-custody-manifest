"""The Layer 2 key broker service: composite verification and gated release.

This is the handshake of SPEC.md section 3.2, run in the release direction:
the KBS issues a nonce, the enclave returns composite evidence over it, and the
KBS releases the decryption key for a specific ``weights_hash`` only if every
gate check passes. The checks mirror the section 3.2 failure-paths table.

Scope and honesty. This is the *policy gate*. With the software provider it
proves the gate logic; it does not verify a real hardware root of trust, and
it cannot detect a forged quote from a physically-extracted attestation key
(the open key-extraction half of open question 8.8). ``memory_fingerprint`` is
the one detectable forgery class (measurement forgery), gated here when the
manifest requires it. Wipe-on-lapse / cadence custody is a separate concern and
not in this module.
"""
from __future__ import annotations


from dataclasses import asdict, dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Callable, Iterable, Mapping, Optional

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from ._challenge import Challenge, ChallengeError, ChallengeStore
from ._quote_verify import QuoteFormatError, QuoteVerifier
from ._seal import SealError, seal_to_public_key
from .hybrid_seal import (
    HYBRID_TRANSPORT_PROFILE, hybrid_transport_binding, seal_to_hybrid_public_key,
)
from .nvidia import NvidiaGpuVerifier
from .gpu_revocation import NvidiaOcspClient, chain_from_evidence, check_chain
from .attestation import CompositeEvidence
from .models import (
    MemoryFingerprintChallenge,
    PlatformIntegrityRequirement,
    ServingImageStatus,
    WeightCustodyManifest,
)
from .snp import parse_snp_report
from .renewal import (
    RenewalSigningKey,
    RenewalDecision,
    evidence_identity,
    manifest_identity,
    renewal_public_key,
    sign_renewal_decision,
)
from .memory_sweep import verify_memory_sweep


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


def _parse_retire_after(text: str) -> Optional[datetime]:
    """Parse an accepted-measurement ``retire_after``, or None if unparseable.

    Two things this must get right, because the value arrives in a manifest rather
    than from our own code:

    - **A naive timestamp is read as UTC.** The gate's clock is timezone-aware, and
      comparing it against a naive datetime raises ``TypeError``, which would abort
      the whole release path on a manifest that merely omitted an offset. The spec's
      own example carries ``Z``, but nothing enforces it, so assume UTC and carry on.
    - **An unparseable value returns None** for the caller to fail closed on, rather
      than propagating an exception.
    """
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        return parsed.replace(tzinfo=timezone.utc)
    return parsed


@dataclass(frozen=True)
class CheckResult:
    name: str
    passed: bool
    detail: Optional[str] = None


@dataclass(frozen=True)
class ReleaseDecision:
    released: bool
    key: Optional[bytes]
    checks: list[CheckResult] = field(default_factory=list)
    #: The instant the revocation evidence behind this release stops being
    #: valid, or None when nothing time-bounded was consulted. A permission
    #: window granted on this decision must not extend past it. Not part of
    #: the signed renewal payload; it bounds that payload's expiry instead.
    evidence_not_after: "Optional[datetime]" = None
    # When channel binding is required, the key is returned only as bytes sealed
    # to the enclave's attested transport key (``_seal``); ``key`` is None so no
    # raw key ever crosses the channel, and only the enclave can open this
    # (SPEC 3.2 channel binding, relay defense). None on the default path.
    sealed_key: Optional[bytes] = None
    manifest_hash: Optional[str] = None
    renewal_public_key_b64url: Optional[str] = None

    @property
    def failures(self) -> list[CheckResult]:
        return [c for c in self.checks if not c.passed]


def _normalize_platform_instances(
    values: Optional[Iterable[str]],
) -> Optional[frozenset[str]]:
    """Validate an operator CHIP_ID list; None means the check is not required."""
    if values is None:
        return None
    if isinstance(values, (str, bytes)):
        raise ValueError("allowed_platform_instances must be a collection of hex strings, not a bare string")
    out: set[str] = set()
    for value in values:
        if not isinstance(value, str):
            raise ValueError("allowed_platform_instances entries must be hex strings")
        chip = value.strip().lower()
        if len(chip) != 128 or any(c not in "0123456789abcdef" for c in chip):
            raise ValueError(
                "allowed_platform_instances entries must be a 64-byte SEV-SNP CHIP_ID "
                "as 128 hex characters"
            )
        if not any(int(chip[i : i + 2], 16) for i in range(0, 128, 2)):
            raise ValueError("allowed_platform_instances cannot list a zero (masked) CHIP_ID")
        out.add(chip)
    if not out:
        # An empty list would deny every release; refuse it at construction
        # rather than ship a broker that can never release.
        raise ValueError("allowed_platform_instances is empty; pass None to disable the check")
    return frozenset(out)


class KeyBrokerService:
    """A minimal attested key release service (SPEC.md section 3.2)."""

    def __init__(
        self,
        keystore: Mapping[str, bytes],
        *,
        challenge_ttl_seconds: int = 300,
        now: Optional[Callable[[], datetime]] = None,
        revoked_attestation_keys: Optional[Iterable[str]] = None,
        max_attestation_cache_age_seconds: int = 600,
        gpu_revocation_client: "Optional[NvidiaOcspClient]" = None,
        cpu_quote_verifier: Optional[QuoteVerifier] = None,
        gpu_report_verifier: Optional[NvidiaGpuVerifier] = None,
        require_channel_binding: bool = True,
        require_cpu_quote_verification: bool = False,
        require_gpu_report_verification: bool = False,
        renewal_signing_key: Optional[RenewalSigningKey] = None,
        renewal_decision_ttl_seconds: int = 60,
        memory_fingerprint_public_key_b64url: Optional[str] = None,
        allow_legacy_memory_fingerprint: bool = False,
        trusted_manifest_identities: Optional[Iterable[str]] = None,
        allowed_platform_instances: Optional[Iterable[str]] = None,
        transport_profile: str = "x25519",
    ) -> None:
        if transport_profile not in ("x25519", HYBRID_TRANSPORT_PROFILE):
            raise ValueError("unsupported transport_profile")
        if transport_profile == HYBRID_TRANSPORT_PROFILE and not require_channel_binding:
            raise ValueError("hybrid transport requires channel binding")
        self._transport_profile = transport_profile
        if (
            isinstance(challenge_ttl_seconds, bool)
            or not isinstance(challenge_ttl_seconds, int)
            or challenge_ttl_seconds <= 0
        ):
            raise ValueError("challenge_ttl_seconds must be a positive integer")
        if (
            isinstance(max_attestation_cache_age_seconds, bool)
            or not isinstance(max_attestation_cache_age_seconds, int)
            or max_attestation_cache_age_seconds < 0
        ):
            raise ValueError("max_attestation_cache_age_seconds must be a non-negative integer")
        if (
            isinstance(renewal_decision_ttl_seconds, bool)
            or not isinstance(renewal_decision_ttl_seconds, int)
            or renewal_decision_ttl_seconds <= 0
        ):
            raise ValueError("renewal_decision_ttl_seconds must be a positive integer")
        # keystore maps weights_hash -> the decryption key to release.
        self._keystore: dict[str, bytes] = dict(keystore)
        self._now = now or _utcnow
        self._challenges = ChallengeStore(ttl_seconds=challenge_ttl_seconds, now=self._now)
        self._revoked = set(revoked_attestation_keys or ())
        self._max_cache = max_attestation_cache_age_seconds
        # When set, attestation_revocation stops being a set-membership test and
        # becomes a live, nonce-bound question put to NVIDIA per release, failing
        # closed when it cannot be answered (see wcm.gpu_revocation).
        self._gpu_revocation = gpu_revocation_client
        # When set, the CPU quote's raw bytes are cryptographically verified
        # (signature + cert chain + nonce and transport-key binding). When None,
        # only classical mode can waive this with an explicit structural-only
        # manifest policy. Hybrid release always requires a verified CPU quote.
        self._cpu_quote_verifier = cpu_quote_verifier
        # When set, the GPU report's raw bytes are cryptographically verified
        # (signature + cert chain to NVIDIA's device root + nonce binding), the
        # GPU analog of cpu_quote_verifier. When None, the GPU is trusted on its
        # structured fields only (the existing _check_gpu composite binding), and
        # the check says so. See nvidia.build_gpu_verifier.
        self._gpu_report_verifier = gpu_report_verifier
        # When True, the evidence must carry an attested transport public key and
        # the released key is sealed to it (never returned in the clear), so a
        # relayed quote yields only ciphertext (SPEC 3.2 channel binding). On by
        # default (GHSA-x3w3-7mvg-hxw5): a caller that built the service without
        # it got the key in the clear, which a relayed quote could collect.
        # Passing False restores the unsealed release shape and should be reserved
        # for tests and channels the caller has bound some other way.
        self._require_channel_binding = require_channel_binding
        # Hybrid recipient authentication cannot be waived by the manifest or
        # require_cpu_quote_verification=False: descriptor validation alone
        # does not prove that the recipient key belongs to an attested runtime.
        self._require_cpu_quote_verification = (
            require_cpu_quote_verification or transport_profile == HYBRID_TRANSPORT_PROFILE
        )
        self._require_gpu_report_verification = require_gpu_report_verification
        self._renewal_signing_key = (
            Ed25519PrivateKey.generate() if renewal_signing_key is None else renewal_signing_key
        )
        # Invalid hybrid configuration must not silently select a new Ed25519 key.
        renewal_public_key(self._renewal_signing_key)
        self._renewal_ttl = renewal_decision_ttl_seconds
        self._memory_fingerprint_public_key = memory_fingerprint_public_key_b64url
        self._allow_legacy_memory_fingerprint = allow_legacy_memory_fingerprint
        self._trusted_manifest_identities = set(trusted_manifest_identities or ())
        # When set, release additionally requires the hardware instance that
        # produced the evidence to be one the operator listed: SEV-SNP CHIP_ID
        # as 128 lowercase hex characters (GHSA-jr5r-w684-fg5m). Genuine evidence
        # proves a genuine chip, not this operator's chip; without the list, a
        # key extracted from any unrevoked chip in the world can pass.
        self._allowed_platform_instances = _normalize_platform_instances(
            allowed_platform_instances
        )

    def issue_challenge(self) -> Challenge:
        return self._challenges.issue()

    def verify_and_release(
        self, manifest: WeightCustodyManifest, evidence: CompositeEvidence,
        *, renewal: bool = False,
    ) -> ReleaseDecision:
        """Run composite verification and release the key iff every check passes.

        ``renewal`` marks a re-attestation inside a window that was already
        granted. It changes exactly one thing: a live revocation check may ride
        out a responder outage on an answer it verified earlier. A first release
        has no window to protect and must have a fresh answer.

        The presented nonce is consumed on first use whatever the outcome, so a
        failed attempt cannot be retried with the same nonce.
        """
        rp = manifest.release_policy
        nonce = evidence.cpu.nonce_echo

        # 0. Both inputs must canonicalize before anything is decided. The
        #    manifest identity and the renewal signature are computed over them,
        #    and a string the canonicalizer cannot encode (a lone surrogate from
        #    JSON) used to raise after the nonce below was already spent.
        try:
            manifest_hash = manifest_identity(manifest)
            evidence_identity(evidence)
        except (ValueError, TypeError) as exc:
            return ReleaseDecision(
                released=False,
                key=None,
                checks=[CheckResult("input_canonical", False, f"cannot canonicalize input: {exc}")],
                renewal_public_key_b64url=renewal_public_key(self._renewal_signing_key),
            )

        # 1. Nonce: issued by this KBS, unexpired, unused. A hard gate: if it
        #    fails there is nothing else to check.
        try:
            self._challenges.consume(nonce)
        except ChallengeError as exc:
            return ReleaseDecision(
                released=False,
                key=None,
                checks=[CheckResult("nonce_fresh", False, str(exc))],
                manifest_hash=manifest_hash,
                renewal_public_key_b64url=renewal_public_key(self._renewal_signing_key),
            )

        checks: list[CheckResult] = [CheckResult("nonce_fresh", True)]

        # 1a. Authority: the caller-provided manifest is not its own trust root.
        #     Accept only an exact manifest identity pinned by the KBS operator.
        #     The identity covers the complete authority-layer signing pre-image,
        #     without mistaking caller-provided keys or self-declared roles for trust.
        pinned = manifest_hash in self._trusted_manifest_identities
        checks.append(
            CheckResult(
                "manifest_authorized",
                pinned,
                "exact manifest identity is pinned"
                if pinned
                else "manifest identity is not pinned by this KBS",
            )
        )

        # 1b. Channel binding: the transport key the released key will be sealed
        #     to, and the bytes folded into REPORT_DATA for the quote check.
        cb_check, channel_binding = self._check_channel_binding(evidence)
        checks.append(cb_check)

        # 2. CPU platform is one the manifest accepts.
        checks.append(
            CheckResult(
                "cpu_platform_allowed",
                evidence.cpu.platform in rp.required_hw_platform,
                None
                if evidence.cpu.platform in rp.required_hw_platform
                else f"cpu platform '{evidence.cpu.platform}' not in required_hw_platform",
            )
        )

        # 3. Assurance tier meets the manifest baseline.
        want_tier = rp.required_assurance_tier.value
        checks.append(
            CheckResult(
                "assurance_tier",
                evidence.cpu.assurance_tier == want_tier,
                None
                if evidence.cpu.assurance_tier == want_tier
                else f"assurance tier '{evidence.cpu.assurance_tier}' != required '{want_tier}'",
            )
        )

        # 4. Serving image: accepted, current-or-valid-retiring, not revoked,
        #    prefer-current.
        checks.append(self._check_serving_image(manifest, evidence))

        # 5. GPU: separate chain, bound to the CPU quote by the shared nonce.
        #    Confidential-compute mode is met only by a cryptographically
        #    verified report, so the report is verified first; its check is still
        #    reported at 7c, keeping the order of the decision's checks stable.
        gpu_report_check, verified_gpu_measurement = self._check_gpu_report(
            manifest, evidence, nonce
        )
        gpu_verified = (
            gpu_report_check.passed
            and self._gpu_report_verifier is not None
            and evidence.gpu is not None
        )
        checks.append(
            self._check_gpu(manifest, evidence, gpu_verified, verified_gpu_measurement)
        )

        # 6. Memory-fingerprint challenge (v0.8) when the posture requires it.
        checks.append(self._check_memory_fingerprint(manifest, evidence, nonce))

        # 6b. Hardware-reported platform integrity (PLATFORM_INFO) when required.
        #     PLATFORM_INFO is read only from the report the CPU quote verifier
        #     authenticated, so that check runs first; it is still reported at
        #     7b, keeping the order of the decision's checks stable.
        cpu_quote_check, verified_snp_report = self._check_cpu_quote(
            manifest, evidence, nonce, channel_binding
        )
        checks.append(self._check_platform_integrity(manifest, evidence, verified_snp_report))
        checks.append(self._check_platform_instance(evidence, verified_snp_report))

        # 7. Attestation-key revocation freshness (v0.8) when required.
        revocation_check, evidence_not_after = self._check_attestation_revocation(
            manifest, evidence, renewal, gpu_report_passed=gpu_report_check.passed
        )
        checks.append(revocation_check)

        # 7b. Cryptographic quote verification (signature + cert chain + nonce +
        #     transport-key binding) when a verifier is configured.
        checks.append(cpu_quote_check)

        # 7c. Cryptographic GPU-report verification (signature + cert chain to
        #     NVIDIA's device root + nonce binding) when a verifier is configured.
        checks.append(gpu_report_check)

        # 8. A key actually exists for this weights_hash.
        have_key = manifest.weights_hash in self._keystore
        checks.append(
            CheckResult(
                "key_available",
                have_key,
                None if have_key else "no key held for this weights_hash",
            )
        )

        released = all(c.passed for c in checks)
        key = self._keystore[manifest.weights_hash] if released else None

        # On the channel-bound path the key is sealed to the enclave's attested
        # transport key and never returned in the clear: a relayed quote yields
        # only ciphertext the relay cannot open (SPEC 3.2).
        sealed_key: Optional[bytes] = None
        if released and self._require_channel_binding:
            # released implies key_available and channel_binding both passed, so
            # both are non-None here; guard explicitly rather than assert (asserts
            # are stripped under -O, and this is the release path).
            transport_public_key = evidence.cpu.transport_public_key
            if key is not None and transport_public_key is not None:
                try:
                    if self._transport_profile == HYBRID_TRANSPORT_PROFILE:
                        sealed_key = seal_to_hybrid_public_key(transport_public_key, key)
                    else:
                        sealed_key = seal_to_public_key(transport_public_key, key)
                except SealError as exc:
                    # Nothing can be sealed to this key, so nothing is released.
                    checks.append(CheckResult("key_sealed", False, str(exc)))
                    released = False
                key = None

        return ReleaseDecision(
            released=released,
            key=key,
            checks=checks,
            sealed_key=sealed_key,
            manifest_hash=manifest_hash,
            renewal_public_key_b64url=renewal_public_key(self._renewal_signing_key),
            evidence_not_after=evidence_not_after,
        )

    def verify_for_renewal(
        self, manifest: WeightCustodyManifest, evidence: CompositeEvidence
    ) -> RenewalDecision:
        """Re-run the release gate and return a short-lived signed keyless decision.

        Raises:
            ValueError: the manifest or evidence does not canonicalize, so no
                decision can be signed over it. The challenge is not consumed.
        """
        decision = self.verify_and_release(manifest, evidence, renewal=True)
        if any(c.name == "input_canonical" for c in decision.checks):
            raise ValueError(decision.checks[0].detail or "input does not canonicalize")
        issued = self._now()
        expires = issued + timedelta(seconds=self._renewal_ttl)
        # Limiting how old a reused answer may be is not enough on its own: if
        # reuse still grants another full window, a 14 minute old answer buys
        # another 15 minutes on a 15 minute promise. The window ends where the
        # evidence ends, so reuse never restarts the clock.
        if decision.evidence_not_after is not None:
            expires = min(expires, decision.evidence_not_after)
        return sign_renewal_decision(
            signing_key=self._renewal_signing_key,
            renewed=decision.released,
            manifest=manifest,
            evidence=evidence,
            issued_at=issued.isoformat().replace("+00:00", "Z"),
            expires_at=expires.isoformat().replace("+00:00", "Z"),
            evidence_expires_at=(
                decision.evidence_not_after.isoformat().replace("+00:00", "Z")
                if decision.evidence_not_after is not None else None
            ),
            checks=(asdict(check) for check in decision.checks),
        )

    # -- individual gate checks ------------------------------------------------

    def _check_serving_image(
        self, manifest: WeightCustodyManifest, evidence: CompositeEvidence
    ) -> CheckResult:
        rsi = manifest.release_policy.required_serving_image
        presented = evidence.cpu.serving_image_measurement
        match = next(
            (m for m in rsi.accepted_measurements if m.measurement == presented), None
        )
        if match is None:
            return CheckResult(
                "serving_image", False, "measurement not in accepted_measurements"
            )
        if match.status is ServingImageStatus.revoked:
            return CheckResult("serving_image", False, "serving image is revoked")

        has_current = any(
            m.status is ServingImageStatus.current for m in rsi.accepted_measurements
        )
        if match.status is ServingImageStatus.retiring:
            if match.retire_after is not None:
                retire_after = _parse_retire_after(match.retire_after)
                if retire_after is None:
                    # Fail closed. A deadline we cannot read is not a deadline that
                    # has not passed, and this value reaches us from a manifest, so
                    # an unparseable one must deny rather than raise out of the
                    # release path.
                    return CheckResult(
                        "serving_image",
                        False,
                        f"retire_after {match.retire_after!r} is not a parseable "
                        "timestamp, so the retirement deadline cannot be evaluated",
                    )
                if self._now() > retire_after:
                    return CheckResult(
                        "serving_image", False, "retiring image is past retire_after"
                    )
            if has_current:
                return CheckResult(
                    "serving_image",
                    False,
                    "prefer-current: a current image is available",
                )
        return CheckResult("serving_image", True)

    def _check_gpu(
        self,
        manifest: WeightCustodyManifest,
        evidence: CompositeEvidence,
        gpu_verified: bool,
        verified_measurement: Optional[str] = None,
    ) -> CheckResult:
        req = manifest.release_policy.required_gpu_measurement
        if req is None:
            return CheckResult("gpu", True, "no GPU measurement required")
        gpu = evidence.gpu
        if gpu is None:
            return CheckResult("gpu", False, "GPU report absent but required")
        if gpu.nonce_echo != evidence.cpu.nonce_echo:
            return CheckResult(
                "gpu", False, "GPU report not bound to CPU quote (nonce echo mismatch)"
            )
        if gpu_verified:
            # GHSA-5mg4-8gw3-3xmm: the pin is matched against the identity read
            # from the signed report, never against gpu.measurement, which the
            # requester writes and no signature covers.
            if verified_measurement is None:
                return CheckResult(
                    "gpu",
                    False,
                    "the verified GPU report states no measurement the KBS can read, "
                    "so rim_pin cannot be matched",
                )
            if verified_measurement != req.rim_pin:
                return CheckResult(
                    "gpu", False, "verified GPU report measurement does not match rim_pin"
                )
        elif gpu.measurement != req.rim_pin:
            # Unverified path: structural trust only. Release still needs the
            # report verified unless the manifest waives evidence verification
            # and confidential-compute mode, which is that signer's decision.
            return CheckResult("gpu", False, "GPU measurement does not match rim_pin")
        if req.require_cc_mode is False:
            return CheckResult(
                "gpu", True, "confidential-compute mode waived by require_cc_mode: false"
            )
        if gpu.cc_mode is False:
            # Deprecated field, but evidence saying the mode is off is never a
            # reason to release.
            return CheckResult(
                "gpu", False, "GPU confidential-compute mode is off but required"
            )
        if not gpu_verified:
            # No signed NVIDIA evidence states the mode, so an adapter's True is
            # an assertion, not evidence (#159). Only a verified report counts.
            return CheckResult(
                "gpu",
                False,
                "GPU confidential-compute mode is not established: the GPU report "
                "was not cryptographically verified",
            )
        # SPEC 3.2 assumption: a device with the mode off produces no report to
        # verify. Observed on two H100s, not documented by NVIDIA.
        return CheckResult(
            "gpu",
            True,
            "confidential-compute mode inferred from a verified GPU report "
            "(SPEC 3.2 assumption)",
        )

    def _check_memory_fingerprint(
        self,
        manifest: WeightCustodyManifest,
        evidence: CompositeEvidence,
        nonce: str,
    ) -> CheckResult:
        required = (
            manifest.release_policy.memory_fingerprint_challenge
            is MemoryFingerprintChallenge.required_for_hostile_owner_posture
        )
        if not required:
            return CheckResult("memory_fingerprint", True, "not required")
        mf = evidence.memory_fingerprint
        if mf is None:
            return CheckResult(
                "memory_fingerprint", False, "required but not present in evidence"
            )
        if mf.challenge_nonce != nonce:
            return CheckResult(
                "memory_fingerprint", False, "fingerprint not bound to this challenge"
            )
        if mf.aliasing_detected:
            return CheckResult(
                "memory_fingerprint",
                False,
                "DRAM aliasing detected (BadRAM-class measurement forgery)",
            )
        if self._memory_fingerprint_public_key is None:
            if self._allow_legacy_memory_fingerprint:
                return CheckResult(
                    "memory_fingerprint",
                    True,
                    "declarative conformance mode: signed sweep not evaluated",
                )
            return CheckResult(
                "memory_fingerprint",
                False,
                "required memory sweep verifier key is not configured",
            )
        verified, detail = verify_memory_sweep(
            mf, self._memory_fingerprint_public_key
        )
        return CheckResult("memory_fingerprint", verified, detail)

    def _check_channel_binding(
        self, evidence: CompositeEvidence
    ) -> tuple[CheckResult, bytes]:
        """Validate the transport key and return the REPORT_DATA binding bytes.

        Returns (check, channel_binding). ``channel_binding`` is the transport
        key's raw bytes when present and valid, else empty. When channel binding
        is not required, a present-but-valid key is still bound (defense in depth)
        and an absent one is fine.
        """
        tpk = evidence.cpu.transport_public_key
        if not tpk:
            if self._require_channel_binding:
                return (
                    CheckResult(
                        "channel_binding",
                        False,
                        "channel binding required but evidence has no transport_public_key",
                    ),
                    b"",
                )
            return CheckResult("channel_binding", True, "not required"), b""
        if self._transport_profile == HYBRID_TRANSPORT_PROFILE:
            try:
                binding = hybrid_transport_binding(tpk)
            except SealError as exc:
                return CheckResult("channel_binding", False, str(exc)), b""
            return CheckResult("channel_binding", True, HYBRID_TRANSPORT_PROFILE), binding
        if not isinstance(tpk, str) or any(c not in "0123456789abcdef" for c in tpk):
            return (
                CheckResult("channel_binding", False, "transport_public_key is not valid hex"),
                b"",
            )
        if len(tpk) != 64:
            return (
                CheckResult(
                    "channel_binding", False, "transport_public_key is not a 32-byte X25519 key"
                ),
                b"",
            )
        return CheckResult("channel_binding", True), bytes.fromhex(tpk)

    def _check_cpu_quote(
        self,
        manifest: WeightCustodyManifest,
        evidence: CompositeEvidence,
        nonce: str,
        channel_binding: bytes,
    ) -> tuple[CheckResult, Optional[bytes]]:
        """Return the check and, on success, the authenticated SNP report."""
        if self._cpu_quote_verifier is None:
            if self._require_cpu_quote_verification:
                return CheckResult(
                    "cpu_quote_verified",
                    False,
                    "cryptographic CPU quote verifier required but not configured",
                ), None
            if manifest.release_policy.require_evidence_verification is not False:
                return CheckResult(
                    "cpu_quote_verified",
                    False,
                    "cryptographic CPU quote verification required by the manifest "
                    "but no verifier is configured",
                ), None
            return CheckResult(
                "cpu_quote_verified",
                True,
                "waived by require_evidence_verification: false: structural trust "
                "only (no cryptographic quote verification)",
            ), None
        quote_b64 = evidence.cpu.quote_b64
        if quote_b64 is None:
            return CheckResult(
                "cpu_quote_verified", False, "verifier configured but evidence has no raw quote"
            ), None
        try:
            result = self._cpu_quote_verifier.verify(
                quote_b64,
                expected_nonce=nonce,
                channel_binding=channel_binding,
                expected_workload_measurement=str(evidence.cpu.serving_image_measurement),
                now=self._now(),
            )
            # A verifier written before ``snp_report`` existed returns no such field;
            # platform_integrity then fails closed rather than the release crashing.
            verified_report = getattr(result, "snp_report", None) if result.verified else None
            return CheckResult("cpu_quote_verified", result.verified, result.reason), verified_report
        except Exception as exc:  # noqa: BLE001 - failed verification must deny
            # A verifier call or result read that raises must not take the
            # release path down with it.
            return CheckResult(
                "cpu_quote_verified", False, f"CPU quote verification raised {type(exc).__name__}"
            ), None

    def _check_gpu_report(
        self, manifest: WeightCustodyManifest, evidence: CompositeEvidence, nonce: str
    ) -> tuple[CheckResult, Optional[str]]:
        gpu = evidence.gpu
        if gpu is None:
            # Required-but-absent GPU evidence is rejected by _check_gpu.
            return CheckResult("gpu_report_verified", True, "no GPU report present"), None
        if self._gpu_report_verifier is None:
            if self._require_gpu_report_verification:
                return CheckResult(
                    "gpu_report_verified",
                    False,
                    "cryptographic GPU report verifier required but not configured",
                ), None
            if manifest.release_policy.require_evidence_verification is not False:
                return CheckResult(
                    "gpu_report_verified",
                    False,
                    "cryptographic GPU report verification required by the manifest "
                    "but no verifier is configured",
                ), None
            return CheckResult(
                "gpu_report_verified",
                True,
                "waived by require_evidence_verification: false: structural trust "
                "only (no cryptographic GPU verification)",
            ), None
        if gpu.quote_b64 is None:
            return CheckResult(
                "gpu_report_verified", False, "verifier configured but GPU report has no raw quote"
            ), None
        # The GPU evidence bundles the report and its device cert chain; the
        # report echoes the raw KBS nonce (offset 4), which is what ties it to
        # the CPU quote (composite binding in _check_gpu). No transport key on
        # the GPU side.
        try:
            result = self._gpu_report_verifier.verify(
                gpu.quote_b64, expected_nonce=nonce, now=self._now()
            )
            measurement = getattr(result, "gpu_measurement", None) if result.verified else None
            return CheckResult("gpu_report_verified", result.verified, result.reason), measurement
        except Exception as exc:  # noqa: BLE001 - failed verification must deny
            return CheckResult(
                "gpu_report_verified", False, f"GPU report verification raised {type(exc).__name__}"
            ), None

    def _check_platform_integrity(
        self,
        manifest: WeightCustodyManifest,
        evidence: CompositeEvidence,
        verified_snp_report: Optional[bytes],
    ) -> CheckResult:
        """Enforce ``release_policy.platform_integrity`` against PLATFORM_INFO.

        An unset requirement passes. A required bit that the evidence cannot
        speak to fails: for ``alias_check_complete`` the report version matters,
        because the bit only carries meaning from SNP report version 3 and reads
        as a reserved zero below it. Treating that zero as "check failed" would
        be wrong, and treating it as "satisfied" would be worse, so an
        indeterminate bit is a denial with a reason that names why.
        """
        want = manifest.release_policy.platform_integrity
        if want is None:
            return CheckResult("platform_integrity", True, "not required")
        need_alias = want.alias_check_complete is PlatformIntegrityRequirement.required
        need_ch = want.ciphertext_hiding is PlatformIntegrityRequirement.required
        if not (need_alias or need_ch):
            return CheckResult("platform_integrity", True, "not required")

        if evidence.cpu.platform != "amd-sev-snp":
            return CheckResult(
                "platform_integrity",
                False,
                f"platform_integrity is SEV-SNP-only; evidence platform is "
                f"'{evidence.cpu.platform}'",
            )
        # Never re-parse evidence.cpu.quote_b64: on the Azure path it is a JSON
        # bundle and on the reference server a JSON container, so its bytes at
        # the PLATFORM_INFO offset are whatever the sender wrote
        # (GHSA-vwq2-c539-xpr6). Only the verifier's authenticated report counts.
        if verified_snp_report is None:
            return CheckResult(
                "platform_integrity",
                False,
                "required but no cryptographically verified SNP report: PLATFORM_INFO "
                "is read only from a report whose signature the CPU quote verifier checked",
            )
        try:
            report = parse_snp_report(verified_snp_report)
        except (ValueError, TypeError, QuoteFormatError) as exc:
            return CheckResult(
                "platform_integrity", False, f"unparseable SNP report: {exc}"
            )

        pi = report.platform_info
        failures: list[str] = []
        if need_alias:
            if pi.alias_check_complete is None:
                failures.append(
                    f"alias_check_complete required but SNP report version "
                    f"{report.version} predates the field (needs version >= 3)"
                )
            elif not pi.alias_check_complete:
                failures.append(
                    "alias_check_complete required but PLATFORM_INFO bit 5 is clear "
                    "(DRAM alias scan did not complete cleanly, or firmware predates "
                    "the BadRAM mitigation)"
                )
        if need_ch and not pi.ciphertext_hiding_en:
            failures.append(
                "ciphertext_hiding required but PLATFORM_INFO bit 4 is clear "
                "(a hypervisor-privileged operator can read guest ciphertext)"
            )
        if failures:
            return CheckResult("platform_integrity", False, "; ".join(failures))
        return CheckResult("platform_integrity", True)

    def _check_platform_instance(
        self, evidence: CompositeEvidence, verified_snp_report: Optional[bytes]
    ) -> CheckResult:
        """Enforce ``allowed_platform_instances`` against the verified CHIP_ID.

        Unset passes. Set, it fails closed whenever the instance cannot be read
        from authenticated bytes: a non-SNP platform (TDX carries no comparable
        per-chip field in the quote), no verified report, or a masked CHIP_ID.
        """
        allowed = self._allowed_platform_instances
        if allowed is None:
            return CheckResult("platform_instance_allowed", True, "not required")
        if evidence.cpu.platform != "amd-sev-snp":
            return CheckResult(
                "platform_instance_allowed",
                False,
                f"allowed_platform_instances is SEV-SNP-only (CHIP_ID); evidence "
                f"platform is '{evidence.cpu.platform}'",
            )
        # As with PLATFORM_INFO, only the verifier's authenticated report counts
        # (GHSA-vwq2-c539-xpr6): the sender's quote_b64 bytes are not evidence.
        if verified_snp_report is None:
            return CheckResult(
                "platform_instance_allowed",
                False,
                "required but no cryptographically verified SNP report: CHIP_ID is "
                "read only from a report whose signature the CPU quote verifier checked",
            )
        try:
            report = parse_snp_report(verified_snp_report)
        except (ValueError, TypeError, QuoteFormatError) as exc:
            return CheckResult(
                "platform_instance_allowed", False, f"unparseable SNP report: {exc}"
            )
        if not any(report.chip_id):
            return CheckResult(
                "platform_instance_allowed",
                False,
                "CHIP_ID is zero (masked by guest policy), so the instance cannot be checked",
            )
        chip = report.chip_id.hex()
        if chip not in allowed:
            return CheckResult(
                "platform_instance_allowed",
                False,
                f"CHIP_ID {chip[:16]}... is not in allowed_platform_instances",
            )
        return CheckResult("platform_instance_allowed", True)

    def _check_attestation_revocation(
        self, manifest: WeightCustodyManifest, evidence: CompositeEvidence,
        renewal: bool = False, *, gpu_report_passed: bool,
    ) -> tuple[CheckResult, Optional[datetime]]:
        """The configured set, and then NVIDIA, when a client is configured.

        Returns the verdict and the instant the evidence behind it expires, so
        a permission window granted on this release cannot outlive it.
        """
        if manifest.release_policy.attestation_revocation_check is None:
            return CheckResult("attestation_revocation", True, "not required"), None
        key_id = evidence.cpu.attestation_key_id
        if key_id in self._revoked:
            return CheckResult(
                "attestation_revocation", False, f"attestation key '{key_id}' is revoked"
            ), None
        if evidence.cpu.attestation_key_cache_age_seconds > self._max_cache:
            return CheckResult(
                "attestation_revocation",
                False,
                "revocation status cache is staler than the allowed window",
            ), None
        if self._gpu_revocation is None:
            # Say what this rested on. The set is empty unless an operator fills
            # it and every provider reports its own cache age, so a pass here is
            # a pass that cannot fail; a console showing a bare tick would be
            # overstating it.
            return CheckResult(
                "attestation_revocation",
                True,
                "configured revoked-key set only; no vendor revocation service was asked",
            ), None
        gpu = evidence.gpu
        if gpu is None or not gpu.quote_b64:
            return CheckResult(
                "attestation_revocation",
                False,
                "a live GPU revocation check is required and the evidence carries no "
                "GPU certificate chain to ask about",
            ), None
        if not gpu_report_passed:
            return CheckResult(
                "attestation_revocation", False,
                "GPU report verification did not pass; vendor revocation was not queried",
            ), None
        try:
            chain = chain_from_evidence(gpu.quote_b64)
        except Exception as exc:  # noqa: BLE001 - unreadable evidence is a refusal
            return CheckResult(
                "attestation_revocation",
                False,
                f"the GPU certificate chain could not be read: {str(exc)[:120]}",
            ), None
        # Only a renewal may ride out an outage on an earlier answer. A first
        # release has no window to protect, so it has nothing to fall back to.
        try:
            result = check_chain(chain, self._gpu_revocation, self._now(), allow_reuse=renewal)
        except Exception as exc:  # noqa: BLE001 - a revocation check that raises has not passed
            return CheckResult(
                "attestation_revocation", False, f"GPU revocation check raised {type(exc).__name__}"
            ), None
        return (
            CheckResult("attestation_revocation", result.passed, result.detail),
            result.not_after if result.passed else None,
        )
