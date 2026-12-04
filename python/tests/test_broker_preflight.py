from __future__ import annotations

import builtins
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from wcm.broker_config import BrokerConfigSpec, preflight_broker, resolve_public_config
from wcm.hybrid_seal import HYBRID_TRANSPORT_PROFILE


@pytest.fixture
def environment(tmp_path):
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'WCM test root')])
    now = datetime.now(timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
            .public_key(key.public_key()).serial_number(1)
            .not_valid_before(now-timedelta(days=1)).not_valid_after(now+timedelta(days=1))
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
            .sign(key, hashes.SHA256()))
    root = tmp_path/'root.pem'
    root.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    identities = tmp_path/'identities.json'
    identities.write_text(json.dumps(['sha256:'+'ab'*32]))
    instances = tmp_path/'instances.json'
    instances.write_text(json.dumps(['CD'*64]))
    secret = tmp_path/'DO-NOT-READ-KEYS.json'
    secret.write_text('{"canary":"PRIVATE-KEY-CANARY"}')
    return {
        'WCM_CPU_TRUST_ROOT_FILE': str(root), 'WCM_CPU_LAUNCH_MEASUREMENT_OFFSET': '0x90',
        'WCM_TRUSTED_MANIFEST_IDENTITIES_FILE': str(identities),
        'WCM_ALLOWED_PLATFORM_INSTANCES_FILE': str(instances), 'WCM_KEYSTORE_FILE': str(secret),
    }


def test_inspected_public_configuration_does_not_open_keys(environment, monkeypatch):
    real_open = builtins.open
    real_path_open = Path.open
    key_path = Path(environment['WCM_KEYSTORE_FILE'])
    def safe_open(path, *args, **kwargs):
        assert Path(path) != key_path
        return real_open(path, *args, **kwargs)
    def safe_path_open(path, *args, **kwargs):
        assert path != key_path
        return real_path_open(path, *args, **kwargs)
    monkeypatch.setattr(builtins, 'open', safe_open)
    monkeypatch.setattr(Path, 'open', safe_path_open)
    report = preflight_broker(environment, {'recipient_binding': True, 'cpu_verifier': True,
        'trusted_manifest_identities': True, 'allowed_platform_instances': True, 'transport_profile': 'x25519'})
    assert report['accepted']
    assert report['hardware_attested'] is False
    assert report['deployed_configuration_verified'] is False
    assert report['model_keys'] == 'not-inspected'
    encoded = json.dumps(report)
    for value in environment.values():
        assert value not in encoded
    assert 'PRIVATE-KEY-CANARY' not in encoded


def test_configuration_matches_actual_broker_construction(environment, monkeypatch):
    from wcm.server import build_kbs_from_env
    environment = dict(environment, WCM_KEYSTORE_FILE='')
    for name, value in environment.items():
        monkeypatch.setenv(name, value)
    config = resolve_public_config(BrokerConfigSpec.from_environment(environment))
    broker = build_kbs_from_env()
    assert broker._trusted_manifest_identities == config.identities
    assert broker._allowed_platform_instances == config.instances
    assert broker._transport_profile == config.spec.transport_profile
    assert (broker._cpu_quote_verifier is not None) == config.controls()['cpu_verifier']
    assert broker._require_channel_binding == config.controls()['recipient_binding']
    assert broker._require_cpu_quote_verification == config.controls()['cpu_evidence_required']
    assert broker._require_gpu_report_verification == config.controls()['gpu_evidence_required']


@pytest.mark.parametrize('control', ['cpu_verifier', 'gpu_verifier', 'trusted_manifest_identities', 'allowed_platform_instances'])
def test_missing_required_control_is_refused(control):
    report = preflight_broker({}, {control: True})
    assert not report['accepted']
    assert {'control': control, 'status': 'unsatisfied'} in report['checks']


@pytest.mark.parametrize('control', ['host_isolation', 'hardware_location', 'key_erasure'])
def test_unknown_requirement_is_not_silently_ignored(control):
    report = preflight_broker({}, {control: True})
    assert not report['accepted']
    assert {'control': control, 'status': 'unsupported'} in report['checks']


@pytest.mark.parametrize('profile', ['x25519', HYBRID_TRANSPORT_PROFILE])
def test_native_transport_capability(profile):
    report = preflight_broker({'WCM_TRANSPORT_PROFILE': profile}, {'transport_profile': profile})
    assert report['accepted']


def test_hybrid_required_classical_or_unavailable_refuses():
    required = {'transport_profile': HYBRID_TRANSPORT_PROFILE}
    assert not preflight_broker({}, required)['accepted']
    def unavailable(profile):
        raise ValueError('PRIVATE-BACKEND-ERROR')
    result = preflight_broker({'WCM_TRANSPORT_PROFILE': HYBRID_TRANSPORT_PROFILE}, required,
                              capability_probe=unavailable)
    assert not result['accepted']
    assert result['effective_controls']['transport_profile'] == HYBRID_TRANSPORT_PROFILE
    assert 'PRIVATE-BACKEND-ERROR' not in json.dumps(result)


@pytest.mark.parametrize('value', ['', 'wrong', '-1'])
def test_invalid_offset_fails_configuration(environment, value):
    environment['WCM_CPU_LAUNCH_MEASUREMENT_OFFSET'] = value
    assert preflight_broker(environment, {'cpu_verifier': True})['status'] == 'invalid-configuration'


@pytest.mark.parametrize('bad', ['{"a":1,"a":2}', '[1]', '{"not":"an array"}', '[NaN]'])
def test_malformed_public_data_fails_without_secret_reads(environment, bad):
    Path(environment['WCM_TRUSTED_MANIFEST_IDENTITIES_FILE']).write_text(bad)
    result = preflight_broker(environment, {'trusted_manifest_identities': True})
    assert result['status'] == 'invalid-configuration'
    assert 'DO-NOT-READ' not in json.dumps(result)


def test_public_input_alias_to_keystore_refuses_before_open(environment, monkeypatch):
    environment['WCM_TRUSTED_MANIFEST_IDENTITIES_FILE'] = environment['WCM_KEYSTORE_FILE']
    real_open = Path.open
    def guarded(path, *args, **kwargs):
        assert path != Path(environment['WCM_KEYSTORE_FILE'])
        return real_open(path, *args, **kwargs)
    monkeypatch.setattr(Path, 'open', guarded)
    assert preflight_broker(environment, {'recipient_binding': True})['status'] == 'invalid-configuration'


def test_configuration_identity_changes_with_effective_public_policy(environment):
    before = preflight_broker(environment, {'recipient_binding': True})['configuration_identity']
    Path(environment['WCM_TRUSTED_MANIFEST_IDENTITIES_FILE']).write_text(json.dumps(['sha256:'+'fe'*32]))
    after = preflight_broker(environment, {'recipient_binding': True})['configuration_identity']
    assert before and after and before != after


def test_configuration_identity_does_not_depend_on_file_location(environment, tmp_path):
    before = preflight_broker(environment, {'recipient_binding': True})['configuration_identity']
    new_path = tmp_path/'same-policy-elsewhere.json'
    new_path.write_bytes(Path(environment['WCM_TRUSTED_MANIFEST_IDENTITIES_FILE']).read_bytes())
    environment['WCM_TRUSTED_MANIFEST_IDENTITIES_FILE'] = str(new_path)
    assert preflight_broker(environment, {'recipient_binding': True})['configuration_identity'] == before


@pytest.mark.parametrize('required', [{}, {'cpu_verifier': 'true'}, {'transport_profile': True}, {'secret/path': True}])
def test_malformed_required_profile_refuses(required):
    with pytest.raises(ValueError):
        preflight_broker({}, required)


def test_unknown_transport_and_profile_are_refused():
    assert not preflight_broker({}, {'transport_profile': 'future-algorithm'})['accepted']
    assert preflight_broker({'WCM_TRANSPORT_PROFILE': 'future-algorithm'},
                            {'recipient_binding': True})['status'] == 'invalid-configuration'


def test_oversized_public_configuration_is_bounded(environment, monkeypatch):
    import wcm.broker_config as cfg
    monkeypatch.setattr(cfg, 'PUBLIC_CONFIG_BYTES', 8)
    assert preflight_broker(environment, {'recipient_binding': True})['status'] == 'invalid-configuration'


def test_gpu_root_is_validated_before_presence_is_reported(tmp_path):
    root = tmp_path/'not-a-certificate.pem'
    root.write_text('not a certificate')
    assert preflight_broker({'WCM_GPU_TRUST_ROOT_FILE': str(root)},
                            {'gpu_verifier': True})['status'] == 'invalid-configuration'


def test_unresolvable_projected_link_is_configuration_failure(environment, monkeypatch):
    def loop(*args, **kwargs):
        raise RuntimeError('symlink loop with PRIVATE-PATH')
    monkeypatch.setattr(Path, 'resolve', loop)
    report = preflight_broker(environment, {'cpu_verifier': True})
    assert report['status'] == 'invalid-configuration'
    assert 'PRIVATE-PATH' not in json.dumps(report)
