"""Real signatures, explicit administrative rotation, persistent refusal cases."""
from __future__ import annotations

import copy
import importlib.util
import json
import sys
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from wcm import Ed25519Signer, generate_ed25519, verify_manifest
from wcm._signing import HybridSigner, generate_hybrid
from wcm.hybrid_seal import HYBRID_TRANSPORT_PROFILE
from wcm.models import SignatureAlgorithm as Algorithm, SignatureRole as Role, WeightCustodyManifest
from wcm.provisioning_state import OwnerEpochStore

MODULE = Path(__file__).resolve().parents[1] / 'examples' / 'hybrid_trust_rotation.py'
spec = importlib.util.spec_from_file_location('wcm_hybrid_trust_rotation_example', MODULE)
assert spec and spec.loader
rotation = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = rotation
spec.loader.exec_module(rotation)
RoleKey, TrustSnapshot, RotationVerifier = rotation.RoleKey, rotation.TrustSnapshot, rotation.RotationVerifier
NOW = datetime(2026, 1, 1, tzinfo=timezone.utc)
ROLES = (Role.builder, Role.custodian)


@pytest.fixture(scope='module')
def keys():
    return {role: {'old': generate_ed25519(), 'new': generate_hybrid()} for role in ROLES}


def identity(raw, role):
    return raw['builder']['identity'] if role == Role.builder else raw['custody']['custodian']


def snapshot(raw, keys, phase='overlap', epoch=2, **kwargs):
    bindings = []
    for role in ROLES:
        if phase != 'retire':
            bindings.append(RoleKey(role, identity(raw, role), Algorithm.ed25519, keys[role]['old'].public_bytes))
        if phase != 'prepare':
            kp = keys[role]['new']
            bindings.append(RoleKey(role, identity(raw, role), Algorithm.hybrid,
                                    kp.ed25519.public_bytes, kp.ml_dsa65.public_bytes))
    return TrustSnapshot(epoch, phase, tuple(bindings), NOW - timedelta(hours=1),
                         NOW + timedelta(hours=1), phase == 'retire', **kwargs)


def signed(raw, keys, profiles=('new', 'new')):
    raw = copy.deepcopy(raw)
    raw['signatures'] = []
    for role, profile in zip(ROLES, profiles):
        signer = Ed25519Signer(keys[role][profile]) if profile == 'old' else HybridSigner(keys[role][profile])
        raw['signatures'].append(signer.sign(raw, role=role.value, signer=identity(raw, role)))
    return WeightCustodyManifest.model_validate(raw)


def verifier(tmp_path, policy, now=NOW, activate=True):
    service = RotationVerifier(policy, OwnerEpochStore(tmp_path / 'epochs.db', 'example-lineage'), now=lambda: now)
    if activate:
        service.activate()
    return service


CONFORMANCE = Path(__file__).resolve().parents[2] / 'conformance'
if not CONFORMANCE.is_dir():  # The sdist places conformance beside tests/.
    CONFORMANCE = Path(__file__).resolve().parents[1] / 'conformance'
MATRIX = json.loads((CONFORMANCE / 'profiles' / 'hybrid-rotation' /
                     'matrix.json').read_text(encoding='utf-8'))


@pytest.mark.parametrize('case', MATRIX['cases'], ids=lambda case: case['id'])
def test_phase_matrix_with_real_signatures(example_dict, keys, tmp_path, case):
    policy = snapshot(example_dict, keys, phase=case['phase'])
    service = verifier(tmp_path, policy)
    result = service.verify(signed(example_dict, keys, tuple(case['signers'])))
    assert result['accepted'] is case['accepted']
    assert result['runtime_revoked'] is False
    assert result['transport_capability_verified'] is False


@pytest.mark.parametrize('role_index', [0, 1])
@pytest.mark.parametrize('component', ['classical_signature', 'pq_signature'])
def test_modified_hybrid_component_refused(example_dict, keys, tmp_path, role_index, component):
    manifest = signed(example_dict, keys)
    block = manifest.signatures[role_index]
    # The two required component signatures are checked independently.
    field = component
    assert field in type(block).model_fields
    changed = block.model_copy(update={field: 'A' * len(getattr(block, field))})
    signatures = list(manifest.signatures)
    signatures[role_index] = changed
    result = verifier(tmp_path, snapshot(example_dict, keys, 'retire')).verify(
        manifest.model_copy(update={'signatures': signatures}))
    assert result['accepted'] is False


@pytest.mark.parametrize('profiles', [('old', 'old'), ('new', 'new')])
def test_changed_artifact_and_missing_holder_refused(example_dict, keys, tmp_path, profiles):
    manifest = signed(example_dict, keys, profiles)
    service = verifier(tmp_path, snapshot(example_dict, keys))
    assert service.verify(manifest)['accepted']
    assert not service.verify(manifest.model_copy(update={'weights_hash': 'sha256:' + '0' * 64}))['accepted']
    assert not service.verify(manifest.model_copy(update={'signatures': manifest.signatures[:1]}))['accepted']


def test_foreign_key_and_wrong_signer_refused(example_dict, keys, tmp_path):
    service = verifier(tmp_path, snapshot(example_dict, keys))
    foreign = dict(keys)
    foreign[Role.builder] = {'old': generate_ed25519(), 'new': generate_hybrid()}
    assert not service.verify(signed(example_dict, foreign))['accepted']
    manifest = signed(example_dict, keys)
    wrong = manifest.signatures[0].model_copy(update={'signer': 'untrusted-publisher'})
    assert not service.verify(manifest.model_copy(update={'signatures': [wrong, manifest.signatures[1]]}))['accepted']


def test_retirement_survives_restart_and_stops_stale_service(example_dict, keys, tmp_path):
    old_policy = snapshot(example_dict, keys, 'overlap', epoch=2)
    old_service = verifier(tmp_path, old_policy)
    old_manifest = signed(example_dict, keys, ('old', 'old'))
    assert old_service.verify(old_manifest)['accepted']
    new_policy = snapshot(example_dict, keys, 'retire', epoch=3)
    current = verifier(tmp_path, new_policy)
    assert old_service.verify(old_manifest)['status'] == 'policy-not-current'
    assert not current.verify(old_manifest)['accepted']
    restarted = verifier(tmp_path, new_policy, activate=False)
    assert restarted.verify(signed(example_dict, keys))['accepted']
    assert not restarted.verify(old_manifest)['accepted']
    with pytest.raises(ValueError, match='rollback'):
        old_service.activate()
    # Historical signature validity remains distinct from current permission.
    assert verify_manifest(old_manifest, old_policy.context()).ok


def test_same_epoch_policy_substitution_and_unadmitted_policy_refused(example_dict, keys, tmp_path):
    policy = snapshot(example_dict, keys)
    service = verifier(tmp_path, policy, activate=False)
    manifest = signed(example_dict, keys)
    assert service.verify(manifest)['status'] == 'policy-not-current'
    service.activate()
    altered = replace(policy, valid_until=policy.valid_until + timedelta(seconds=1))
    with pytest.raises(ValueError, match='same-epoch'):
        verifier(tmp_path, altered)
    future = verifier(tmp_path, replace(policy, epoch=policy.epoch + 1), activate=False)
    assert future.verify(manifest)['status'] == 'policy-not-current'


@pytest.mark.parametrize('offset, accepted', [(-3601, False), (-3600, True), (3599, True), (3600, False)])
def test_policy_window_boundaries(example_dict, keys, tmp_path, offset, accepted):
    service = verifier(tmp_path, snapshot(example_dict, keys), now=NOW + timedelta(seconds=offset))
    assert service.verify(signed(example_dict, keys))['accepted'] is accepted


def test_unknown_clock_refuses(example_dict, keys, tmp_path):
    service = verifier(tmp_path, snapshot(example_dict, keys), now=NOW.replace(tzinfo=None))
    assert service.verify(signed(example_dict, keys))['status'] == 'clock-unestablished'


def test_pq_backend_failure_does_not_fall_back(example_dict, keys, tmp_path, monkeypatch):
    from wcm import _signing
    policy = snapshot(example_dict, keys)
    service = verifier(tmp_path, policy)
    manifest = signed(example_dict, keys)
    def unavailable():
        raise RuntimeError('test: PQ provider unavailable')
    monkeypatch.setattr(_signing, '_mldsa_module', unavailable)
    assert service.verify(manifest)['status'] == 'signature-verification-unavailable'
    assert not service.verify(signed(example_dict, keys, ('old', 'old')))['accepted']


@pytest.mark.parametrize('transport', ['x25519', HYBRID_TRANSPORT_PROFILE])
def test_transport_selection_is_independent(example_dict, keys, tmp_path, transport):
    policy = snapshot(example_dict, keys, 'retire', transport_profile=transport)
    result = verifier(tmp_path, policy).verify(signed(example_dict, keys))
    assert result['accepted']
    assert result['transport_profile'] == transport
    assert result['transport_capability_verified'] is False


@pytest.mark.parametrize('component', ['classical_public', 'pq_public'])
def test_components_cannot_cross_roles(example_dict, keys, component):
    policy = snapshot(example_dict, keys, 'retire')
    builder, custodian = policy.keys
    changed = replace(custodian, **{component: getattr(builder, component)})
    with pytest.raises(ValueError, match='shared across roles'):
        replace(policy, keys=(builder, changed))


@pytest.mark.parametrize('change', [
    {'epoch': True}, {'epoch': -1}, {'phase': 'unknown'}, {'hybrid_only': 1},
    {'valid_from': NOW.replace(tzinfo=None)}, {'valid_until': NOW - timedelta(days=1)},
    {'transport_profile': 'fallback'}, {'hybrid_only': False},
])
def test_malformed_retirement_policy_refused(example_dict, keys, change):
    with pytest.raises(ValueError):
        replace(snapshot(example_dict, keys, 'retire'), **change)


def test_duplicate_binding_missing_role_and_old_key_in_retired_policy_refused(example_dict, keys):
    policy = snapshot(example_dict, keys, 'retire')
    with pytest.raises(ValueError, match='duplicate'):
        replace(policy, keys=policy.keys + (policy.keys[0],))
    with pytest.raises(ValueError, match='builder and custodian'):
        replace(policy, keys=(policy.keys[0], policy.keys[0]))
    old = snapshot(example_dict, keys, 'prepare').keys[0]
    with pytest.raises(ValueError, match='classical-only'):
        replace(policy, keys=policy.keys + (old,))


def test_retirement_refuses_extra_old_signature_even_with_both_new_approvals(example_dict, keys, tmp_path):
    manifest = signed(example_dict, keys)
    old = signed(example_dict, keys, ('old', 'old')).signatures[0]
    result = verifier(tmp_path, snapshot(example_dict, keys, 'retire')).verify(
        manifest.model_copy(update={'signatures': manifest.signatures + [old]}))
    assert not result['accepted']


def test_sovereign_role_remains_required(example_dict, keys, tmp_path):
    example_dict['release_policy']['sovereign_profile']['enabled'] = True
    example_dict['release_policy']['sovereign_profile']['sovereign_signer'] = 'sovereign-owner'
    example_dict['release_policy']['revocation_authority'] = 'quorum'
    policy = snapshot(example_dict, keys, 'retire')
    service = verifier(tmp_path, policy)
    manifest = signed(example_dict, keys)
    assert not service.verify(manifest)['accepted']
    sovereign = generate_hybrid()
    binding = RoleKey(Role.sovereign, 'sovereign-owner', Algorithm.hybrid,
                      sovereign.ed25519.public_bytes, sovereign.ml_dsa65.public_bytes)
    approved = replace(policy, keys=policy.keys + (binding,), epoch=policy.epoch + 1)
    raw = manifest.model_dump(mode='json')
    raw['signatures'].append(HybridSigner(sovereign).sign(raw, role='sovereign', signer='sovereign-owner'))
    assert verifier(tmp_path, approved).verify(WeightCustodyManifest.model_validate(raw))['accepted']
