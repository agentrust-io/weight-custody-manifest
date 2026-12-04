"""Optional, offline binding of distinct digest recipes to one copied file set.

The approved inventory and source revision are caller-owned policy. Manifest
authorization is checked separately from byte/provenance agreement. A private
temporary copy prevents the normal case of different passes reading different
source versions; detected changes refuse the report. This is not an atomic or
hostile-filesystem snapshot and does not bind a later serving worker.
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import os
import stat
import tempfile
from dataclasses import dataclass
from pathlib import Path

from ._verify import VerificationContext, verify_manifest
from .aibom import InventoryPin, reconcile_aibom
from .artifact_digest import EXCLUDED_NAMES, RECIPE_ID, artifact_digest
from .models import WeightCustodyManifest
from .provenance import model_signing_digest, verify_provenance
from .provisioning_wire import loads_strict

_CHUNK = 1 << 20
_MS_RECIPE = "wcm.provenance.model_signing_digest"
_MS_PREDICATE = "https://model_signing/signature/v1.0"


@dataclass(frozen=True)
class BindingLimits:
    """Caller-selectable ceilings; no model or sidecar is fetched remotely."""

    files: int = 10_000
    entries: int = 50_000
    artifact_bytes: int = 64 * (1 << 30)
    sidecar_bytes: int = 8 << 20

    def __post_init__(self) -> None:
        for value in (self.files, self.entries, self.artifact_bytes, self.sidecar_bytes):
            if type(value) is not int or value < 1 or value > (1 << 63) - 1:
                raise ValueError("binding limits must be positive bounded integers")


@dataclass(frozen=True)
class ArtifactSource:
    """A revision assertion, never proof of a repository checkout or publisher."""

    revision: str
    origin: str = "local-files"

    def __post_init__(self) -> None:
        if not isinstance(self.revision, str) or not isinstance(self.origin, str) or len(self.revision) > 4096 or len(self.origin) > 128:
            raise ValueError("source fields must be bounded strings")


@dataclass(frozen=True)
class DigestObservation:
    subject: str
    algorithm: str
    recipe: str
    value: str
    evidence_source: str


@dataclass(frozen=True)
class ArtifactBindingResult:
    status: str
    scope: str
    files: tuple[str, ...]
    revision: str
    observations: tuple[DigestObservation, ...] = ()
    reason: str | None = None
    revision_assurance: str = "caller-assertion-only"
    filesystem_assurance: str = "trusted-local-copy; detected-changes-refused"

    @property
    def verified(self) -> bool:
        return self.status == "verified"


class _BindingFailure(ValueError):
    def __init__(self, code: str, reason: str):
        super().__init__(reason)
        self.code = code


def _stamp(info: os.stat_result) -> tuple[int, int, int, int, int]:
    # Windows stat/fstat expose legacy ctime inconsistently (creation versus
    # change time). Do not turn a clean file into a detected-change refusal.
    change_time = 0 if os.name == "nt" else info.st_ctime_ns
    return (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, change_time)


def _inventory(root: Path, limits: BindingLimits) -> dict[str, tuple[int, int, int, int, int]]:
    if root.is_symlink() or _reparse_point(root.lstat()) or not root.is_dir():
        raise _BindingFailure("invalid-snapshot", "snapshot input must be a real directory")
    result: dict[str, tuple[int, int, int, int, int]] = {}
    pending = [root]
    seen = 0
    total = 0
    while pending:
        directory = pending.pop()
        with os.scandir(directory) as iterator:
            for entry in iterator:
                seen += 1
                if seen > limits.entries:
                    raise _BindingFailure("resource-limit", "artifact entry budget exceeded")
                if entry.name in EXCLUDED_NAMES:
                    continue
                path = Path(entry.path)
                # DirEntry.stat caches incomplete inode data on Windows.
                info = path.lstat()
                if stat.S_ISLNK(info.st_mode) or _reparse_point(info):
                    raise _BindingFailure("invalid-snapshot", "symlinks are outside this profile")
                if stat.S_ISDIR(info.st_mode):
                    pending.append(path)
                elif stat.S_ISREG(info.st_mode):
                    name = path.relative_to(root).as_posix()
                    result[name] = _stamp(info)
                    total += info.st_size
                    if len(result) > limits.files or total > limits.artifact_bytes:
                        raise _BindingFailure("resource-limit", "artifact file/byte budget exceeded")
                else:
                    raise _BindingFailure("invalid-snapshot", "only regular model files are supported")
    return dict(sorted(result.items()))


def _reparse_point(info: os.stat_result) -> bool:
    """Treat Windows junctions/reparse points as outside the regular-file profile."""
    return bool(getattr(info, "st_file_attributes", 0) & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0))


def _read_regular(path: Path, limit: int) -> bytes:
    """Bound control-file allocation and refuse detected replacement/change."""
    before = path.lstat()
    if not stat.S_ISREG(before.st_mode) or _reparse_point(before) or before.st_size > limit:
        raise _BindingFailure("invalid-evidence", "control file is nonregular or exceeds its byte budget")
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
    with os.fdopen(os.open(path, flags), "rb") as handle:
        if _stamp(os.fstat(handle.fileno())) != _stamp(before):
            raise _BindingFailure("snapshot-changed", "control file changed before reading")
        contents = handle.read(limit + 1)
        after = os.fstat(handle.fileno())
    if len(contents) != before.st_size or _stamp(before) != _stamp(after) or _stamp(path.lstat()) != _stamp(before):
        raise _BindingFailure("snapshot-changed", "control file changed while reading")
    return contents


def _copy_file(source: Path, target: Path, expected: tuple[int, int, int, int, int]) -> str:
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
    target.parent.mkdir(parents=True, exist_ok=True)
    digest = hashlib.sha256()
    with os.fdopen(os.open(source, flags), "rb") as reader, target.open("xb") as writer:
        info = os.fstat(reader.fileno())
        if not stat.S_ISREG(info.st_mode) or _reparse_point(info) or _stamp(info) != expected:
            raise _BindingFailure("snapshot-changed", "model file changed before copying")
        remaining = info.st_size
        while remaining:
            chunk = reader.read(min(_CHUNK, remaining))
            if not chunk:
                raise _BindingFailure("snapshot-changed", "model file shrank while copying")
            writer.write(chunk)
            digest.update(chunk)
            remaining -= len(chunk)
        if reader.read(1) or _stamp(os.fstat(reader.fileno())) != expected:
            raise _BindingFailure("snapshot-changed", "model file changed while copying")
    if _stamp(source.lstat()) != expected:
        raise _BindingFailure("snapshot-changed", "model file was replaced while copying")
    return "sha256:" + digest.hexdigest()


def _signed_resources(signature: bytes, limits: BindingLimits) -> dict[str, str]:
    """Inspect the supported predicate; authenticity is established separately.

    This is the published in-toto/model-signing files/SHA256 predicate, not the
    model-signing package's private verifier API. Never accept this map without
    verify_provenance succeeding on the very same copied bundle.
    """
    bundle = loads_strict(signature)
    if not isinstance(bundle, dict) or bundle.get("mediaType") != "application/vnd.dev.sigstore.bundle.v0.3+json":
        raise _BindingFailure("unsupported-provenance-profile", "unsupported model-signing bundle")
    envelope = bundle.get("dsseEnvelope")
    if not isinstance(envelope, dict) or envelope.get("payloadType") != "application/vnd.in-toto+json":
        raise _BindingFailure("unsupported-provenance-profile", "unsupported signed payload type")
    raw = envelope.get("payload")
    if not isinstance(raw, str) or len(raw) > limits.sidecar_bytes:
        raise _BindingFailure("invalid-evidence", "invalid signed payload encoding")
    statement = loads_strict(base64.b64decode(raw, validate=True))
    if not isinstance(statement, dict) or statement.get("_type") != "https://in-toto.io/Statement/v1" or statement.get("predicateType") != _MS_PREDICATE:
        raise _BindingFailure("unsupported-provenance-profile", "unsupported model-signing predicate")
    predicate = statement.get("predicate")
    if not isinstance(predicate, dict):
        raise _BindingFailure("invalid-evidence", "missing model-signing predicate")
    serialization = predicate.get("serialization")
    if not isinstance(serialization, dict) or serialization.get("method") != "files" or serialization.get("hash_type") != "sha256" or serialization.get("allow_symlinks") is not False:
        raise _BindingFailure("unsupported-provenance-profile", "only files/SHA256 without symlinks is supported")
    resources = predicate.get("resources")
    if not isinstance(resources, list) or not 0 < len(resources) <= limits.files:
        raise _BindingFailure("invalid-evidence", "missing or oversized signed resource set")
    result: dict[str, str] = {}
    for resource in resources:
        if not isinstance(resource, dict) or set(resource) != {"name", "algorithm", "digest"} or resource["algorithm"] != "sha256":
            raise _BindingFailure("unsupported-provenance-profile", "unsupported signed resource descriptor")
        name, value = resource["name"], resource["digest"]
        if not isinstance(name, str) or not isinstance(value, str) or len(value) != 64 or any(c not in "0123456789abcdef" for c in value) or name in result:
            raise _BindingFailure("invalid-evidence", "ambiguous signed resource descriptor")
        result[name] = "sha256:" + value
    return result


def verify_artifact_bindings(
    manifest: WeightCustodyManifest,
    artifact_path: Path,
    bom_path: Path,
    *,
    context: VerificationContext,
    approved: InventoryPin,
    signature_path: Path,
    public_key: Path,
    source: ArtifactSource,
    expected_revision: str,
    recipe: str = RECIPE_ID,
    limits: BindingLimits = BindingLimits(),
    snapshot_parent: Path | None = None,
) -> ArtifactBindingResult:
    """Verify authorization and three byte bindings over one private copy.

    Only the WCM v1 file-set recipe and model-signing files/SHA256 profile are
    supported. Source revision equality is a caller assertion, not network or
    publisher evidence. Public-key and inventory pins must arrive independently
    from the artifacts. The result does not establish model safety, execution,
    immutable host state, or authorization for a later request.
    """
    files: tuple[str, ...] = ()
    try:
        # Evaluate one detached manifest so ordinary caller mutation cannot turn
        # a verified version into the different values consumed below.
        manifest = manifest.model_copy(deep=True)
        if not verify_manifest(manifest, context).ok:
            raise _BindingFailure("authorization-failed", "manifest authorization did not verify")
        if recipe != RECIPE_ID:
            raise _BindingFailure("unsupported-recipe", "unsupported WCM artifact digest recipe")
        if source.origin != "local-files":
            raise _BindingFailure("unsupported-source", "remote metadata or identifiers cannot substitute for local bytes")
        if not source.revision.strip() or not isinstance(expected_revision, str) or not expected_revision.strip() or len(expected_revision) > 4096 or source.revision != expected_revision:
            raise _BindingFailure("revision-mismatch", "source revision assertion differs from the approved revision")
        # Detach the independently approved inventory from mutable caller objects.
        if len(approved.files) > limits.files:
            raise _BindingFailure("resource-limit", "approved file inventory exceeds its budget")
        pin = InventoryPin.model_validate(approved.model_dump())
        expected = {member.path: member.sha256 for member in pin.files}
        files = tuple(sorted(expected))
        if len(files) != len(pin.files) or len({m.bom_ref for m in pin.files}) != len(files) or not pin.scope.strip():
            raise _BindingFailure("invalid-scope", "approved inventory contains ambiguous members")
        if len(files) > limits.files:
            raise _BindingFailure("resource-limit", "approved file inventory exceeds its budget")
        before = _inventory(artifact_path, limits)
        if set(before) != set(files):
            raise _BindingFailure("scope-mismatch", "local and approved file scopes differ")
        controls = {
            "bom.json": _read_regular(bom_path, limits.sidecar_bytes),
            "model.sig": _read_regular(signature_path, limits.sidecar_bytes),
            "public.pem": _read_regular(public_key, limits.sidecar_bytes),
        }
        signed_resources = _signed_resources(controls["model.sig"], limits)
        with tempfile.TemporaryDirectory(prefix="wcm-bindings-", dir=snapshot_parent) as folder:
            work = Path(folder)
            snapshot = work / "model"
            snapshot.mkdir()
            for name in files:
                if _copy_file(artifact_path / name, snapshot / name, before[name]) != expected[name]:
                    raise _BindingFailure("artifact-mismatch", "copied bytes differ from the approved inventory")
            if _inventory(artifact_path, limits) != before:
                raise _BindingFailure("snapshot-changed", "source inventory changed during capture")
            for name, contents in controls.items():
                (work / name).write_bytes(contents)
            reconciliation = reconcile_aibom(work / "bom.json", snapshot, approved=pin)
            if reconciliation.status != "matched":
                raise _BindingFailure("aibom-mismatch", "AIBOM inventory did not match the approved copied bytes")
            weights = str(artifact_digest(snapshot))
            if weights != str(manifest.weights_hash):
                raise _BindingFailure("artifact-mismatch", "WCM weights_hash differs from the copied artifact")
            provenance = verify_provenance(manifest, snapshot, work / "model.sig", public_key=work / "public.pem")
            if not provenance.verified:
                raise _BindingFailure("provenance-failed", "model-signing provenance did not verify")
            # A valid signature may intentionally omit files via ignore_paths.
            # Never call it evidence for the whole approved inventory in that case.
            if signed_resources != expected:
                raise _BindingFailure("scope-mismatch", "authenticated publisher resource scope differs from approved files")
            signed_digest = model_signing_digest(snapshot)
            if manifest.provenance is None or manifest.provenance.model_signing is None or signed_digest != str(manifest.provenance.model_signing.signed_digest):
                raise _BindingFailure("provenance-failed", "model-signing digest changed during verification")
            if str(artifact_digest(snapshot)) != weights or _inventory(artifact_path, limits) != before:
                raise _BindingFailure("snapshot-changed", "detected changes between verification passes")
            observations = (
                DigestObservation("bom-document", "sha256", "exact-file-bytes", "sha256:" + hashlib.sha256(controls["bom.json"]).hexdigest(), "copied-local-evidence"),
                DigestObservation("approved-inventory", "sha256", "wcm.aibom.InventoryPin canonical JSON", reconciliation.inventory_pin_digest, "independently-supplied-policy"),
                DigestObservation("model-file-set", "sha256", RECIPE_ID, weights, "private-local-snapshot"),
                DigestObservation("model-signing-resources", "sha256", _MS_RECIPE, signed_digest, "private-local-snapshot-and-verified-publisher-signature"),
            )
            return ArtifactBindingResult("verified", pin.scope, files, source.revision, observations)
    except _BindingFailure as exc:
        return ArtifactBindingResult(exc.code, approved.scope, files, source.revision, reason=str(exc))
    except ImportError:
        return ArtifactBindingResult("dependency-unavailable", approved.scope, files, source.revision, reason="optional model-signing verification dependency is unavailable")
    except (ValueError, OSError, RecursionError, binascii.Error):
        return ArtifactBindingResult("invalid-evidence", approved.scope, files, source.revision, reason="evidence could not be safely parsed or read")
