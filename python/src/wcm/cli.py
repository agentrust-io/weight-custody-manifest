"""Command-line interface for the WCM reference SDK.

Verbs:
  wcm keygen [--algorithm ALG] [--out PREFIX] Generate a manifest signing key pair.
  wcm sign   MANIFEST --role R --signer S --key-file PRIV   Append a signature.
  wcm verify MANIFEST --key-file PUB [--key-file PUB ...]   Legacy Ed25519 trust.
  wcm verify MANIFEST --trust-key ROLE SIGNER PUB [...]    Typed, role-bound trust.
  wcm inspect MANIFEST                     Summarize a manifest's fields/policy.
  wcm digest-artifact PATH [--json]         Compute the local artifact recipe digest.
  wcm gate MANIFEST [--platform P] [--serving-image H] [--gpu-measurement RIM]
           [--memory-fingerprint]          Diagnose a release policy (MOCK attest).
  wcm verify-quote --kind {snp,tdx,gpu} QUOTE [--nonce HEX] [--root PEM]
                                           Verify a captured attestation quote.
  wcm verify-provenance MANIFEST --model DIR --signature SIG --public-key PEM
                                           Cross-verify OpenSSF model-signing.
  wcm conformance [--level L1|L2|L3|L4] [--results FILE] [--list-vectors]
                  [--list-codes]           Run the conformance suite.

Keys are read from files, never passed on the command line: a private key on
argv leaks into process listings and shell history, and a base64url key can
begin with '-', which an argument parser would mistake for an option. ``keygen
--out PREFIX`` creates ``PREFIX`` (private) and ``PREFIX.pub`` (public).
Default Ed25519 files remain raw base64url. PQ/dual files use typed JSON;
verification requires explicit per-role ``--trust-key`` inputs. Existing output
files are refused rather than overwritten.

Manifests are read and written as JSON. ``sign`` appends a signature block to
the ``signatures`` array and writes the result to --out (or stdout).
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

from cryptography import x509
from cryptography.exceptions import UnsupportedAlgorithm
from ._certificates import load_pem_certificate, load_pem_certificates
from cryptography.hazmat.primitives import serialization

from ._quote_verify import (
    QuoteFormatError,
    QuoteVerification,
    QuoteVerifier,
    TrustStore,
    verify_cert_chain,
)
from ._seal import generate_transport_keypair
from ._cli_keys import (
    ALGORITHMS, add_public_key, generate_key_documents, signer_from_text, write_key_files,
)
from ._verify import VerificationContext, verify_manifest
from .artifact_digest import RECIPE_ID, ArtifactDigestError, artifact_digest
from .kbs import KeyBrokerService
from .models import MemoryFingerprintChallenge, ServingImageStatus, SignatureRole, WeightCustodyManifest
from .nvidia import build_gpu_verifier
from .providers import SoftwareProvider
from .provisioning_wire import loads_strict
from .snp import SnpQuoteParser, parse_snp_report, verify_snp_report_signature
from .tdx import parse_tdx_quote, verify_tdx_quote

# Pinned vendor roots (SHA-256 over the DER). When the root travels inside the
# evidence chain (the TDX PCK chain, the NVIDIA device chain), pinning its
# fingerprint is the out-of-band trust anchor a real verifier uses instead of
# trusting whatever root the evidence happened to carry. The SNP bundle carries
# AMD's ARK the same way, so it is pinned the same way: an ARK that is not one of
# these needs an explicit --root. Fingerprints are of the ARKs AMD KDS serves at
# /vcek/v1/{Milan,Genoa}/cert_chain; Milan matches conformance/roots.
AMD_ARK_SHA256 = {
    "69d063b45344d26a2e94e1f4210de49ef555308287d4c174445c95639a540bcd",  # ARK-Milan
    "4c6598d19c18719c5dfd4a7d335f674e5bfe1d8f800cea2cf270c10d103db2f1",  # ARK-Genoa
}
INTEL_SGX_ROOT_CA_SHA256 = "44a0196b2b99f889b8e149e95b807a350e7424964399e885a7cbb8ccfab674d3"
NVIDIA_DEVICE_ROOT_SHA256 = "102bf659d5419614c9d8e6aecebc80454eb26b1df6a769ac720b9a690b167b48"


class _InputFileError(Exception):
    """A user-supplied input file could not be read or decoded."""


def _input_file_error(path: str, exc: OSError | json.JSONDecodeError | ValueError) -> _InputFileError:
    reason = exc.strerror if isinstance(exc, OSError) and exc.strerror else str(exc)
    return _InputFileError(f"{path}: {reason}")


def _load_manifest(path: str) -> WeightCustodyManifest:
    try:
        with open(path, "r", encoding="utf-8") as fh:
            data = loads_strict(fh.read())
    except (OSError, json.JSONDecodeError, ValueError) as exc:
        raise _input_file_error(path, exc) from exc
    return WeightCustodyManifest.model_validate(data)


def _read_key(path: str) -> str:
    try:
        with open(path, "r", encoding="utf-8") as fh:
            text = fh.read(32769)
            if len(text) > 32768:
                raise ValueError("key file exceeds 32768 characters")
            return text.strip()
    except (OSError, ValueError) as exc:
        raise _input_file_error(path, exc) from exc


def _read_text(path: str) -> str:
    try:
        with open(path, "r", encoding="utf-8") as fh:
            return fh.read()
    except OSError as exc:
        raise _input_file_error(path, exc) from exc


def _read_json(path: str) -> dict[str, Any]:
    try:
        with open(path, "r", encoding="utf-8") as fh:
            data = loads_strict(fh.read())
        if not isinstance(data, dict):
            raise ValueError("JSON object required")
    except (OSError, json.JSONDecodeError, ValueError) as exc:
        raise _input_file_error(path, exc) from exc
    return data


def _fp(cert: x509.Certificate) -> str:
    return hashlib.sha256(cert.public_bytes(serialization.Encoding.DER)).hexdigest()


def _load_root_pem(path: str) -> x509.Certificate:
    return load_pem_certificates(_read_text(path).encode())[0]


def cmd_keygen(args: argparse.Namespace) -> int:
    try:
        private, public, result = generate_key_documents(args.algorithm)
        if args.out:
            write_key_files(args.out, private, public)
            print(f"key_id={result['key_id']}\nprivate: {args.out}\npublic:  {args.out}.pub",
                  file=sys.stderr)
        else:
            print(json.dumps(result, indent=2))
            print("\nKeep private key material secret. Prefer 'wcm keygen --out PREFIX'.",
                  file=sys.stderr)
    except (RuntimeError, UnsupportedAlgorithm) as exc:
        raise _InputFileError("signing algorithm unavailable; use a cryptography build "
                              "with native ML-DSA support") from exc
    except (OSError, ValueError) as exc:
        raise _input_file_error(args.out or "keygen", exc) from exc
    return 0


def cmd_sign(args: argparse.Namespace) -> int:
    # The first signer writes an omitted revocation_authority with its current
    # spelling; later signers see it explicit, so every signature covers it.
    manifest = _load_manifest(args.manifest).with_current_values()
    try:
        signing_key = signer_from_text(_read_key(args.key_file), args.algorithm)
        block = signing_key.sign(manifest.unsigned_dict(), role=args.role, signer=args.signer)
    except (RuntimeError, UnsupportedAlgorithm) as exc:
        raise _InputFileError("signing algorithm unavailable; native ML-DSA support required") from exc
    except (TypeError, ValueError) as exc:
        # Do not include backend/parser errors that might contain secret input.
        raise _InputFileError(f"{args.key_file}: invalid private signing key or algorithm mismatch") from exc

    doc = manifest.model_dump(mode="json", exclude_none=True)
    doc.setdefault("signatures", [])
    doc["signatures"].append(block)

    text = json.dumps(doc, indent=2)
    if args.out:
        with open(args.out, "w", encoding="utf-8") as fh:
            fh.write(text + "\n")
        print(f"signed by role='{args.role}' key_id={signing_key.key_id}", file=sys.stderr)
    else:
        print(text)
    return 0


def cmd_verify(args: argparse.Namespace) -> int:
    manifest = _load_manifest(args.manifest)
    ctx = VerificationContext()
    try:
        for path in args.key_file or []:
            add_public_key(ctx, _read_key(path), typed=False)
        for role, signer, path in args.trust_key or []:
            kid = add_public_key(ctx, _read_key(path), typed=True)
            ctx.bind_key(kid, role=SignatureRole(role), signer=signer)
        result = verify_manifest(manifest, ctx)
    except (RuntimeError, UnsupportedAlgorithm) as exc:
        raise _InputFileError("verification algorithm unavailable; native ML-DSA support required") from exc
    except (TypeError, ValueError) as exc:
        raise _InputFileError("invalid trusted public key, role, identity or key type") from exc
    report = {
        "ok": result.ok,
        "signatures": [
            {
                "role": r.role.value,
                "signer": r.signer,
                "key_id": r.key_id,
                "valid": r.valid,
                "reason": r.reason,
            }
            for r in result.signatures
        ],
        "missing_roles": [r.value for r in result.missing_roles],
        "errors": result.errors,
    }
    print(json.dumps(report, indent=2))
    return 0 if result.ok else 1


def cmd_digest_artifact(args: argparse.Namespace) -> int:
    try:
        if args.preflight_safetensors or args.safetensors_index:
            digest = artifact_digest(
                Path(args.path), preflight_safetensors=args.preflight_safetensors,
                safetensors_index=args.safetensors_index,
            )
        else:
            digest = artifact_digest(Path(args.path))
    except (ArtifactDigestError, OSError) as exc:
        raise _input_file_error(args.path, exc) from exc
    if args.json:
        print(json.dumps({"recipe": RECIPE_ID, "weights_hash": digest}, sort_keys=True))
    else:
        print(f"{RECIPE_ID} {digest}")
    return 0



def cmd_verify_lineage(args: argparse.Namespace) -> int:
    from dataclasses import asdict
    from .lineage_bundle import LineageBundle, LineageTrust, verify_signed_lineage
    try:
        bundle = LineageBundle.model_validate(loads_strict(Path(args.bundle).read_bytes()))
        trust = LineageTrust.model_validate(loads_strict(Path(args.trust).read_bytes()))
        result = verify_signed_lineage(bundle, trust, args.leaf)
    except (ValueError, OSError) as exc:
        raise _InputFileError(f"invalid lineage evidence or trust policy: {exc}") from exc
    print(json.dumps(asdict(result), sort_keys=True, indent=2))
    return 0 if result.ok else 1


def cmd_lineage_impact(args: argparse.Namespace) -> int:
    from dataclasses import asdict
    from .lineage_bundle import SignerPin
    from .lineage_impact import lineage_impact
    try:
        directory = Path(args.directory)
        if not directory.is_dir() or directory.is_symlink():
            raise ValueError("inventory must be a local directory, not a symlink")
        documents = {}
        for path in sorted(directory.glob("*.json")):
            if path.is_symlink():
                raise ValueError(f"manifest symlink refused: {path.name}")
            documents[path.name] = loads_strict(path.read_bytes())
        pins = loads_strict(Path(args.trust).read_bytes())
        if not isinstance(pins, list):
            raise ValueError("trust file must be an array of signer pins")
        result = lineage_impact(documents, affected=args.affected, scope=args.scope,
                                signers=[SignerPin.model_validate(pin) for pin in pins])
    except (ValueError, OSError) as exc:
        raise _InputFileError(f"invalid impact inventory or trust policy: {exc}") from exc
    print(json.dumps(asdict(result), sort_keys=True, indent=2))
    return 0 if result.complete else 1


def cmd_inspect(args: argparse.Namespace) -> int:
    m = _load_manifest(args.manifest)
    if getattr(args, "crypto_inventory", False):
        from .crypto_inventory import crypto_inventory
        ctx = None
        if args.trust_key:
            ctx = VerificationContext()
            try:
                for role, signer, path in args.trust_key:
                    kid = add_public_key(ctx, _read_key(path), typed=True)
                    ctx.bind_key(kid, role=SignatureRole(role), signer=signer)
            except (RuntimeError, UnsupportedAlgorithm, TypeError, ValueError) as exc:
                raise _InputFileError("invalid or unavailable inventory trust configuration") from exc
        try:
            report = crypto_inventory(m, context=ctx, transport_profile=args.transport_profile)
        except (RuntimeError, UnsupportedAlgorithm, TypeError, ValueError) as exc:
            raise _InputFileError("inventory verification unavailable or invalid") from exc
        print(json.dumps(report, sort_keys=True, indent=2))
        return 1 if report["manifest_authorization"] == "invalid" or report["key_transport"]["status"] == "unsupported" else 0
    if getattr(args, "trust_key", None) or getattr(args, "transport_profile", None) is not None:
        raise _InputFileError("inventory options require --crypto-inventory")
    rp = m.release_policy
    gpu = rp.required_gpu_measurement.rim_pin if rp.required_gpu_measurement else "none"
    roles = ", ".join(sorted({s.role.value for s in m.signatures})) or "unsigned"
    print(f"weights_hash         : {m.weights_hash}")
    print(f"base_confidentiality : {m.base_confidentiality.value}")
    print(f"deployment_model     : {m.deployment_model.value}")
    print(f"derived_from         : {m.derived_from or 'none (root manifest)'}")
    if m.rights_holder is not None:
        print(f"rights_holder        : base={m.rights_holder.base} derivative={m.rights_holder.derivative}")
    if m.provenance is not None and m.provenance.model_signing is not None:
        print(f"provenance           : model-signing digest {m.provenance.model_signing.signed_digest}")
    print(f"signatures           : {len(m.signatures)} ({roles})")
    derivatives = m.release_terms.derivatives.value if m.release_terms.derivatives is not None else "unspecified"
    print(f"release_terms        : license={m.release_terms.license} derivatives={derivatives}")
    print(
        "release_policy       : "
        f"tier={rp.required_assurance_tier.value} "
        f"platforms={'+'.join(rp.required_hw_platform)} gpu_rim={gpu}"
    )
    print(
        "                       "
        f"serving_images={len(rp.required_serving_image.accepted_measurements)} "
        f"memory_fingerprint={rp.memory_fingerprint_challenge.value} "
        f"trusted_time={rp.trusted_time_source.value}"
    )
    print(f"custody              : {m.custody.custodian_type.value} cadence={m.custody.attestation_cadence}")
    return 0


def cmd_gate(args: argparse.Namespace) -> int:
    m = _load_manifest(args.manifest)
    rp = m.release_policy

    ams = rp.required_serving_image.accepted_measurements
    current = next(
        (a.measurement for a in ams if a.status is ServingImageStatus.current),
        ams[0].measurement,
    )
    serving = args.serving_image or current
    platform = args.platform or rp.required_hw_platform[0]
    gpu_meas = args.gpu_measurement or (
        rp.required_gpu_measurement.rim_pin if rp.required_gpu_measurement else None
    )
    want_mf = (
        rp.memory_fingerprint_challenge
        is MemoryFingerprintChallenge.required_for_hostile_owner_posture
    ) or args.memory_fingerprint

    from .renewal import manifest_identity

    # Mock evidence cannot be verified cryptographically, so the checks that
    # need it are waived for the diagnostic and reported as SKIP, rather than
    # reported as a refusal a real KBS with verifiers would not make.
    needs_real = _verification_requirements(m)
    if needs_real:
        m = _waived_for_diagnostic(m)

    kbs = KeyBrokerService(
        {m.weights_hash: b"diagnostic-placeholder-key-0000"},
        trusted_manifest_identities={manifest_identity(m)},
    )
    challenge = kbs.issue_challenge()
    # The KBS seals releases to an attested transport key by default, so the
    # mock enclave presents one, as a real enclave would.
    _, transport_public_key = generate_transport_keypair()
    evidence = SoftwareProvider().produce(
        challenge,
        serving_image_measurement=serving,
        platform=platform,
        assurance_tier=rp.required_assurance_tier.value,
        gpu_measurement=gpu_meas,
        include_memory_fingerprint=want_mf,
        transport_public_key=transport_public_key,
    )
    decision = kbs.verify_and_release(m, evidence)

    print("release-policy diagnostic (MOCK software attestation, NOT a live hardware release)")
    print(f"  manifest        : {args.manifest}")
    print(f"  platform        : {platform}   serving-image: {serving[:23]}...")
    print("  checks:")
    for c in decision.checks:
        # Only a passing check is shown as SKIP: a GPU measurement or binding
        # failure still fails with the mode waived, and must read as FAIL.
        if c.name in needs_real and c.passed:
            print(f"    [SKIP] {c.name}  {needs_real[c.name]}")
            continue
        mark = "PASS" if c.passed else "FAIL"
        detail = f"  {c.detail}" if c.detail else ""
        print(f"    [{mark}] {c.name}{detail}")
    print(f"  released        : {decision.released}")
    if not decision.released:
        print("  -> a KBS with this policy would REFUSE to release the key.")
    elif needs_real:
        print("  -> SKIP checks need real evidence and a configured verifier.")
    return 0 if decision.released else 1


def _verification_requirements(m: WeightCustodyManifest) -> dict[str, str]:
    """Checks the manifest requires that mock evidence cannot satisfy."""
    rp = m.release_policy
    out: dict[str, str] = {}
    if rp.require_evidence_verification is not False:
        reason = "the manifest requires cryptographic verification; mock evidence has none"
        out["cpu_quote_verified"] = reason
        if rp.required_gpu_measurement is not None:
            out["gpu_report_verified"] = reason
    gpu = rp.required_gpu_measurement
    if gpu is not None and gpu.require_cc_mode is not False:
        out["gpu"] = (
            "confidential-compute mode is met only by a verified GPU report; "
            "measurement and nonce binding are still checked"
        )
    return out


def _waived_for_diagnostic(m: WeightCustodyManifest) -> WeightCustodyManifest:
    rp = m.release_policy
    update: dict[str, Any] = {"require_evidence_verification": False}
    if rp.required_gpu_measurement is not None:
        update["required_gpu_measurement"] = rp.required_gpu_measurement.model_copy(
            update={"require_cc_mode": False}
        )
    return m.model_copy(update={"release_policy": rp.model_copy(update=update)})


def _print_quote_result(kind: str, result: QuoteVerification) -> int:
    print(f"kind      : {kind}")
    print(f"verified  : {result.verified}")
    if result.leaf_subject:
        print(f"leaf      : {result.leaf_subject}")
    if result.reason:
        print(f"reason    : {result.reason}")
    return 0 if result.verified else 1


def _verify_snp(bundle: dict[str, Any], args: argparse.Namespace) -> QuoteVerification:
    vcek = load_pem_certificate(bundle["vcek_pem"].encode())
    inters = [
        load_pem_certificate(p.encode())
        for p in bundle.get("intermediates_pem", [])
    ]
    if args.root:
        root = _load_root_pem(args.root)
    else:
        if "root_pem" not in bundle:
            return QuoteVerification(False, "bundle carries no AMD root; pass --root")
        root = load_pem_certificate(bundle["root_pem"].encode())
        if _fp(root) not in AMD_ARK_SHA256:
            return QuoteVerification(
                False,
                f"bundled root fingerprint {_fp(root)} is not a pinned AMD ARK; "
                "pass --root to trust it explicitly",
            )
    trust = TrustStore()
    trust.add_root(root)
    nonce = args.nonce or bundle.get("expected_nonce")
    if nonce:
        # Guest-controlled REPORT_DATA: the full gate applies, nonce and all.
        return QuoteVerifier(SnpQuoteParser(vcek, inters), trust).verify(
            bundle["report_b64"], expected_nonce=nonce
        )
    # Azure vTPM path: REPORT_DATA binds the vTPM AK, not our nonce, so verify the
    # chain and report signature (genuine on Azure). Freshness lives in the
    # separate vTPM quote over the AK (AzureSnpVtpmVerifier), which this command
    # does not check, so this result says nothing about when the report was made.
    now = datetime.now(timezone.utc)
    chain_error = verify_cert_chain(vcek, inters, trust, now)
    if chain_error is not None:
        return QuoteVerification(False, chain_error)
    report = base64.b64decode(bundle["report_b64"])
    if not verify_snp_report_signature(report, vcek):
        return QuoteVerification(False, "report signature does not verify under the VCEK")
    return QuoteVerification(
        True,
        reason="no nonce bound (Azure vTPM topology: REPORT_DATA binds the vTPM AK, not the KBS nonce)",
        leaf_subject=vcek.subject.rfc4514_string(),
    )


def _verify_tdx(bundle: dict[str, Any], args: argparse.Namespace) -> QuoteVerification:
    quote = base64.b64decode(bundle["quote_b64"])
    trust = TrustStore()
    if args.root:
        trust.add_root(_load_root_pem(args.root))
    else:
        try:
            q = parse_tdx_quote(quote)
        except QuoteFormatError as exc:
            return QuoteVerification(False, str(exc))
        chain = [q.pck_leaf, *q.pck_intermediates]
        root = next((c for c in chain if c.subject == c.issuer), None)
        if root is None:
            return QuoteVerification(False, "no self-signed root in the quote's PCK chain")
        # The pin is ours, never the bundle's: a bundle that names its own
        # fingerprint would pin whatever root it carries.
        if _fp(root) != INTEL_SGX_ROOT_CA_SHA256:
            return QuoteVerification(
                False,
                f"PCK-chain root fingerprint {_fp(root)} does not match the pinned Intel SGX root",
            )
        trust.add_root(root)
    nonce = args.nonce if args.nonce is not None else bundle.get("expected_nonce")
    return verify_tdx_quote(quote, trust, expected_nonce=nonce)


def _verify_gpu(bundle: dict[str, Any], args: argparse.Namespace) -> QuoteVerification:
    if args.root:
        root_pem = _read_text(args.root)
    else:
        certs = load_pem_certificates(bundle["cert_chain_pem"].encode())
        root = next((c for c in certs if c.subject == c.issuer), None)
        if root is None:
            return QuoteVerification(False, "no self-signed root in the GPU device cert chain")
        if _fp(root) != NVIDIA_DEVICE_ROOT_SHA256:
            return QuoteVerification(
                False,
                f"device-chain root fingerprint {_fp(root)} does not match the pinned NVIDIA root",
            )
        root_pem = root.public_bytes(serialization.Encoding.PEM).decode()
    verifier = build_gpu_verifier(root_pem)
    evidence_b64 = base64.b64encode(
        json.dumps(
            {"report_b64": bundle["report_b64"], "cert_chain_pem": bundle["cert_chain_pem"]}
        ).encode()
    ).decode()
    nonce = args.nonce or bundle.get("nonce")
    if not nonce:
        return QuoteVerification(False, "no nonce given and none in the bundle")
    return verifier.verify(evidence_b64, expected_nonce=nonce)


def cmd_verify_quote(args: argparse.Namespace) -> int:
    bundle = _read_json(args.quote)
    dispatch = {"snp": _verify_snp, "tdx": _verify_tdx, "gpu": _verify_gpu}
    try:
        result = dispatch[args.kind](bundle, args)
    except (KeyError, ValueError, TypeError) as exc:
        print(f"kind      : {args.kind}\nverified  : False\nreason    : unparseable bundle: {exc}")
        return 1
    return _print_quote_result(args.kind, result)


def cmd_verify_provenance(args: argparse.Namespace) -> int:
    from .provenance import verify_provenance

    manifest = _load_manifest(args.manifest)
    try:
        result = verify_provenance(
            manifest, args.model, args.signature, public_key=args.public_key
        )
    except ImportError as exc:
        print(str(exc), file=sys.stderr)
        return 1
    print(f"verified  : {result.verified}")
    if result.reason:
        print(f"reason    : {result.reason}")
    return 0 if result.verified else 1


def cmd_conformance(args: argparse.Namespace) -> int:
    from .conformance import (
        CODES,
        COVERAGE_NOTES,
        DECLARED_ONLY_LEVELS,
        LEVELS,
        NOT_YET_VECTORED_CODES,
        ResultsFormatError,
        load_vectors,
        run_reference,
        score_results,
        vectors_dir,
    )

    if args.json and (args.list_codes or args.list_vectors):
        print("error: --json requires a scored run, not --list-*", file=sys.stderr)
        return 1

    if args.list_codes:
        for code, description in CODES.items():
            print(f"{code}  {description}")
        return 0

    if args.list_vectors:
        for vector in load_vectors(level=args.level):
            print(f"{vector['level']}  {vector['kind']:10} {vector['expect']:6} {vector['id']}")
        return 0

    if args.results:
        payload = _read_json(args.results)
        try:
            report = score_results(payload, level=args.level)
        except ResultsFormatError as exc:
            raise _input_file_error(args.results, exc) from exc
        subject = payload.get("implementation", args.results)
    else:
        report = run_reference(level=args.level)
        subject = "reference implementation (this SDK)"

    if args.json:
        from .conformance_report import report_document
        label = subject if isinstance(subject, str) else "external implementation"
        print(json.dumps(report_document(report, implementation=label,
                         external=bool(args.results), selected_level=args.level),
                         sort_keys=True, indent=2))
        return 0 if report.ok else 1

    print(f"vectors   : {vectors_dir()}")
    print(f"subject   : {subject}")
    print(report.render())
    if not args.results:
        # The reference deriving its own codes is a weaker signal than an
        # independent implementation doing so; say which one this was.
        print("note      : reference self-test; verdicts and WCM-* codes both checked")
    covered = ", ".join(r.level for r in report.levels if r.ok) or "none"
    print(f"levels ok : {covered}")
    if DECLARED_ONLY_LEVELS and args.level is None:
        pending = ", ".join(
            f"{lid} ({LEVELS[lid].title})" for lid in DECLARED_ONLY_LEVELS
        )
        print(
            f"NOT COVERED: {pending}. These levels are specified but have no "
            "vectors yet, so this run says nothing about them."
        )
    if NOT_YET_VECTORED_CODES and args.level is None:
        # A declared code with no vector. Name it, so a green run is not read as
        # covering the whole level.
        pending_codes = ", ".join(sorted(NOT_YET_VECTORED_CODES))
        print(f"NOT COVERED: {pending_codes} (declared, no vector yet).")
    if args.level is None:
        for note in COVERAGE_NOTES:
            print(f"NOT COVERED: {note}")
    return 0 if report.ok else 1


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="wcm", description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)

    p_keygen = sub.add_parser("keygen", help="Generate a manifest signing key pair")
    p_keygen.add_argument("--algorithm", choices=ALGORITHMS, default="Ed25519",
                          help="Explicit signing profile (default: Ed25519)")
    p_keygen.add_argument(
        "--out",
        default=None,
        help="Write PREFIX (private) and PREFIX.pub (public); default: JSON to stdout",
    )
    p_keygen.set_defaults(func=cmd_keygen)

    p_sign = sub.add_parser("sign", help="Append a signature to a manifest")
    p_sign.add_argument("manifest", help="Path to the manifest JSON")
    p_sign.add_argument(
        "--role",
        required=True,
        choices=["builder", "custodian", "sovereign", "additional"],
        help="The signing party's role",
    )
    p_sign.add_argument("--signer", required=True, help="The signer's identity string")
    p_sign.add_argument(
        "--key-file", required=True, help="Private key file: legacy Ed25519 base64url or typed signing-key JSON"
    )
    p_sign.add_argument("--algorithm", choices=ALGORITHMS, default=None,
                        help="Require this algorithm; otherwise use the typed key profile")
    p_sign.add_argument("--out", default=None, help="Output path (default: stdout)")
    p_sign.set_defaults(func=cmd_sign)

    p_verify = sub.add_parser("verify", help="Verify a manifest's joint signatures")
    p_verify.add_argument("manifest", help="Path to the manifest JSON")
    trust = p_verify.add_mutually_exclusive_group(required=True)
    trust.add_argument(
        "--key-file",
        action="append",
        help="File holding a trusted public key (base64url); repeat for multiple",
    )
    trust.add_argument("--trust-key", action="append", nargs=3,
                       metavar=("ROLE", "SIGNER", "FILE"),
                       help="Bind a trusted typed or Ed25519 public key to role and identity; repeat")
    p_verify.set_defaults(func=cmd_verify)

    p_digest = sub.add_parser("digest-artifact", help="Hash a local model file or directory")
    p_digest.add_argument("path", help="Path to a local model file or unpacked snapshot")
    p_digest.add_argument("--json", action="store_true", help="Print the recipe and digest as JSON")
    p_digest.add_argument("--preflight-safetensors", action="store_true",
                          help="Check indexed local shards before hashing")
    p_digest.add_argument("--safetensors-index", help="Explicit relative index path")
    p_digest.set_defaults(func=cmd_digest_artifact)

    p_lineage = sub.add_parser("verify-lineage", help="Verify a local signed ancestry bundle")
    p_lineage.add_argument("bundle")
    p_lineage.add_argument("--trust", required=True, help="Independent trust policy JSON")
    p_lineage.add_argument("--leaf", required=True, help="Leaf weights_hash")
    p_lineage.set_defaults(func=cmd_verify_lineage)

    p_impact = sub.add_parser("lineage-impact", help="Read-only local descendant impact report")
    p_impact.add_argument("directory")
    p_impact.add_argument("--trust", required=True, help="Independent signer-pin array JSON")
    p_impact.add_argument("--affected", required=True, help="Affected weights_hash")
    p_impact.add_argument("--scope", required=True, help="Explicit inventory scope label")
    p_impact.set_defaults(func=cmd_lineage_impact)

    p_inspect = sub.add_parser("inspect", help="Summarize a manifest's fields and policy")
    p_inspect.add_argument("manifest", help="Path to the manifest JSON")
    p_inspect.add_argument("--crypto-inventory", action="store_true",
                           help="Emit a redacted operation-level crypto inventory as JSON")
    p_inspect.add_argument("--transport-profile", default=None,
                           help="Explicit operator configuration; never inferred from signatures")
    p_inspect.add_argument("--trust-key", action="append", nargs=3,
                           metavar=("ROLE", "SIGNER", "FILE"),
                           help="Optional independent role-bound trust for signature verification")
    p_inspect.set_defaults(func=cmd_inspect)

    p_gate = sub.add_parser(
        "gate",
        help="Diagnose a manifest's release policy with a mock (software) attestation",
    )
    p_gate.add_argument("manifest", help="Path to the manifest JSON")
    p_gate.add_argument("--platform", default=None, help="CPU platform to present (default: first required)")
    p_gate.add_argument("--serving-image", default=None, help="Serving-image measurement to present")
    p_gate.add_argument("--gpu-measurement", default=None, help="GPU measurement (RIM) to present")
    p_gate.add_argument(
        "--memory-fingerprint",
        action="store_true",
        help="Include a clean memory-fingerprint response even if the manifest does not require it",
    )
    p_gate.set_defaults(func=cmd_gate)

    p_vq = sub.add_parser("verify-quote", help="Verify a captured attestation quote bundle")
    p_vq.add_argument("--kind", required=True, choices=["snp", "tdx", "gpu"], help="Quote type")
    p_vq.add_argument("quote", help="Path to the quote bundle JSON")
    p_vq.add_argument("--nonce", default=None, help="Expected challenge nonce (hex); overrides the bundle")
    p_vq.add_argument("--root", default=None, help="Trusted root cert (PEM) to override the pinned/bundled root")
    p_vq.set_defaults(func=cmd_verify_quote)

    p_vp = sub.add_parser(
        "verify-provenance",
        help="Cross-verify an OpenSSF model-signing signature against the manifest",
    )
    p_vp.add_argument("manifest", help="Path to the manifest JSON (must carry provenance.model_signing)")
    p_vp.add_argument("--model", required=True, help="Path to the model files that were signed")
    p_vp.add_argument("--signature", required=True, help="Path to the model-signing signature")
    p_vp.add_argument("--public-key", required=True, help="EC public key (PEM) to verify under")
    p_vp.set_defaults(func=cmd_verify_provenance)

    p_conf = sub.add_parser(
        "conformance",
        help="Run the conformance suite, or score another implementation's results",
    )
    p_conf.add_argument(
        "--level",
        choices=sorted(("L1", "L2", "L3", "L4")),
        help="Score one level only (default: every level that has vectors)",
    )
    p_conf.add_argument(
        "--results",
        help="Score this results JSON instead of self-testing the reference "
        "(see conformance/README.md for the shape)",
    )
    p_conf.add_argument(
        "--list-vectors", action="store_true", help="List the vectors and exit"
    )
    p_conf.add_argument(
        "--list-codes", action="store_true", help="List the WCM-* error codes and exit"
    )
    p_conf.add_argument("--json", action="store_true",
                        help="Emit the versioned conformance report as JSON")
    p_conf.set_defaults(func=cmd_conformance)

    return parser


def main(argv: Optional[list[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    func = args.func
    try:
        return int(func(args))
    except _InputFileError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
