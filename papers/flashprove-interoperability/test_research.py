"""Policy comparisons below are synthetic unit inputs, never measured proofs."""
import dataclasses
import json
from pathlib import Path
import tempfile
import unittest
import research

COMMITMENT='79a5a2bc7a469b40df73dedf40abeb740671e8ae8077738bd3743897aeb22183'
RELEASE='sha256:'+'11'*32
REPRESENTATION='sha256:'+'22'*32
OBS=dict(arithmetic='valid',relation='synthetic-integer-model',commitment=COMMITMENT,
         decoding='integer-greedy-argmax',event_time='unknown')
BINDING=research.Binding('authenticated-admin-record-1',RELEASE,REPRESENTATION,COMMITMENT,'integer-greedy-argmax')
APPROVAL=research.Approval('authenticated-approval-1',100,200,150,151,'synthetic-clock')

class CompatibilityTests(unittest.TestCase):
    def check_case(self,observation=None,**kwargs):
        result=research.assess(observation or OBS,release=RELEASE,representation=REPRESENTATION,
                              decoding=kwargs.pop('decoding','integer-greedy-argmax'),
                              binding=kwargs.pop('binding',BINDING),approval=kwargs.pop('approval',APPROVAL),**kwargs)
        self.assertEqual(result['exact_source_inference'],'unestablished')
        self.assertEqual(result['hardware_execution'],'unestablished')
        self.assertEqual(result['event_time'],'unknown')
        return result
    def test_policy_match_is_comparison_only(self):
        self.assertEqual(self.check_case()['current_use'],'comparison-only')
    def test_no_independent_binding(self):
        result=self.check_case(binding=None)
        self.assertEqual(result['release_binding'],'unestablished')
        self.assertEqual(result['current_use'],'refused')
    def test_no_binding_authority(self):
        self.assertEqual(self.check_case(binding=dataclasses.replace(BINDING,authority_record=''))['release_binding'],'unestablished')
    def test_different_release(self):
        self.assertEqual(self.check_case(binding=dataclasses.replace(BINDING,release='sha256:'+'33'*32))['release_binding'],'unmatched')
    def test_different_representation(self):
        self.assertEqual(self.check_case(binding=dataclasses.replace(BINDING,representation='sha256:'+'33'*32))['release_binding'],'unmatched')
    def test_different_commitment(self):
        self.assertEqual(self.check_case(binding=dataclasses.replace(BINDING,commitment='33'*32))['release_binding'],'unmatched')
    def test_sampling_is_not_greedy(self):
        self.assertEqual(self.check_case(decoding='temperature-sampling')['decoding'],'unmatched')
    def test_binding_decoding_different(self):
        self.assertEqual(self.check_case(binding=dataclasses.replace(BINDING,decoding='sampling'))['decoding'],'unmatched')
    def test_expired_valid_arithmetic(self):
        result=self.check_case(approval=dataclasses.replace(APPROVAL,earliest=200,latest=200))
        self.assertEqual(result['historical_arithmetic'],'valid')
        self.assertEqual(result['acceptance_reason'],'expired-or-uncertain')
        self.assertEqual(result['current_use'],'refused')
    def test_uncertainty_at_expiry(self):
        self.assertEqual(self.check_case(approval=dataclasses.replace(APPROVAL,earliest=199,latest=200))['acceptance_reason'],'expired-or-uncertain')
    def test_before_approval(self):
        self.assertEqual(self.check_case(approval=dataclasses.replace(APPROVAL,earliest=99,latest=100))['acceptance_reason'],'expired-or-uncertain')
    def test_missing_approval(self):
        self.assertEqual(self.check_case(approval=None)['current_use'],'refused')
    def test_missing_clock(self):
        self.assertEqual(self.check_case(approval=dataclasses.replace(APPROVAL,clock_source=''))['current_use'],'refused')
    def test_bad_clock_bounds(self):
        self.assertEqual(self.check_case(approval=dataclasses.replace(APPROVAL,earliest=152))['acceptance_reason'],'trusted-time-unestablished')
    def test_bool_is_not_time(self):
        self.assertEqual(self.check_case(approval=dataclasses.replace(APPROVAL,earliest=True))['acceptance_reason'],'trusted-time-unestablished')
    def test_invalid_arithmetic(self):
        self.assertEqual(self.check_case(dict(OBS,arithmetic='invalid'))['current_use'],'refused')
    def test_unestablished_arithmetic(self):
        self.assertEqual(self.check_case(dict(OBS,arithmetic='unestablished'))['current_use'],'refused')
    def test_toy_relation_not_inference(self):
        result=self.check_case(dict(OBS,relation='toy-product-a_i*b_i=c_i'))
        self.assertEqual(result['acceptance_reason'],'unsupported-inference-relation')
    def test_unverified_float_relation_never_exact(self):
        self.check_case(dict(OBS,source_float_equivalence=True))
    def test_unknown_status(self):
        with self.assertRaises(ValueError):
            self.check_case(dict(OBS,arithmetic='server-says-valid'))
    def test_oversized_read(self):
        with tempfile.TemporaryDirectory() as directory:
            path=Path(directory)/'input';path.write_bytes(b'1234')
            with self.assertRaises(ValueError): research.read(path,3)
    def test_empty_read(self):
        with tempfile.TemporaryDirectory() as directory:
            path=Path(directory)/'input';path.write_bytes(b'')
            with self.assertRaises(ValueError): research.read(path,3)
    def test_pinned_fixture_tampering(self):
        lock=research.pins();name=lock['toy_configuration']
        with tempfile.TemporaryDirectory() as directory:
            path=Path(directory)/name;path.parent.mkdir(parents=True);path.write_bytes(b'changed')
            with self.assertRaises(ValueError): research.check_files(directory,[name])
    def test_missing_pinned_fixture(self):
        with tempfile.TemporaryDirectory() as directory:
            with self.assertRaises(FileNotFoundError): research.check_files(directory,[research.pins()['toy_proof']])

if __name__=='__main__': unittest.main()
