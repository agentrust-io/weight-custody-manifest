"""Offline regression checks for the bounded checkpoint reader."""

import hashlib
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parents[1] / "python" / "src"))

from safetensor_reader import PARENT_FILENAME, read_parent_tensor, read_tensor, write_tensor
from wcm.artifact_digest import artifact_digest


def serialize(header, payload):
    encoded = json.dumps(header, separators=(",", ":")).encode() if isinstance(header, dict) else header
    return len(encoded).to_bytes(8, "little") + encoded + payload


def desc(dtype, shape, start, stop):
    return {"dtype": dtype, "shape": shape, "data_offsets": [start, stop]}


class CheckpointReaderTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.path = Path(temporary.name) / PARENT_FILENAME

    def read(self, **kwargs):
        return read_tensor(self.path, "weight", expected_dtype="F8_E4M3",
                           expected_shape=(4,), **kwargs)

    def test_deterministic_single_tensor_roundtrip(self):
        payload = bytes([0x00, 0x38, 0x80, 0xFE])
        write_tensor(self.path, "weight", dtype="F8_E4M3", shape=(4,), data=payload)
        first = self.path.read_bytes()
        write_tensor(self.path, "weight", dtype="F8_E4M3", shape=(4,), data=payload)
        self.assertEqual(first, self.path.read_bytes())
        tensor = self.read(expected_file_sha256=hashlib.sha256(first).hexdigest(),
                           expected_file_size=len(first))
        self.assertEqual((tensor.name, tensor.dtype, tensor.shape), ("weight", "F8_E4M3", (4,)))
        self.assertEqual(tensor.data, payload)
        self.assertEqual(tensor.file_size, len(first))
        self.assertEqual(tensor.wcm_weights_hash, artifact_digest(self.path))

    def test_selected_tensor_spans_blocks_and_hash_covers_other_tensors(self):
        start = 1024 * 1024 - 2
        end = start + 4
        header = {
            "suffix": desc("F8_E4M3", [1], end, end + 1),
            "weight": desc("F8_E4M3", [4], start, end),
            "prefix": desc("F8_E4M3", [start], 0, start),
        }
        full_file = serialize(header, bytes(start) + b"ABCD" + b"x")
        self.path.write_bytes(full_file)
        selected = self.read()
        self.assertEqual(selected.data, b"ABCD")
        self.assertEqual(selected.file_sha256, hashlib.sha256(full_file).hexdigest())
        self.assertEqual(selected.wcm_weights_hash, artifact_digest(self.path))
        self.path.write_bytes(full_file[:-1] + b"y")
        with self.assertRaisesRegex(ValueError, "SHA-256"):
            self.read(expected_file_sha256=selected.file_sha256)
        changed = self.read()
        self.assertEqual(changed.data, selected.data)
        self.assertNotEqual(changed.wcm_weights_hash, selected.wcm_weights_hash)

    def test_wrong_pins_and_tensor_profile(self):
        self.path.write_bytes(serialize({"weight": desc("F8_E4M3", [4], 0, 4)}, b"1234"))
        with self.assertRaisesRegex(ValueError, "file size"):
            self.read(expected_file_size=self.path.stat().st_size + 1)
        with self.assertRaisesRegex(ValueError, "SHA-256"):
            self.read(expected_file_sha256="0" * 64)
        with self.assertRaisesRegex(ValueError, "dtype or shape"):
            read_tensor(self.path, "weight", expected_dtype="BF16", expected_shape=(2,))
        with self.assertRaisesRegex(ValueError, "lacks tensor"):
            read_tensor(self.path, "other", expected_dtype="F8_E4M3", expected_shape=(4,))

    def test_explicit_logical_name_matches_sdk_on_normalized_copy(self):
        data = serialize({"weight": desc("F8_E4M3", [4], 0, 4)}, b"1234")
        local = self.path.with_name("alias.safetensors")
        local.write_bytes(data)
        self.path.write_bytes(data)
        kwargs = {"expected_dtype": "F8_E4M3", "expected_shape": (4,)}
        self.assertNotEqual(read_tensor(local, "weight", **kwargs).wcm_weights_hash,
                            artifact_digest(self.path))
        measured = read_tensor(local, "weight", inventory_name=self.path.name, **kwargs)
        self.assertEqual(measured.wcm_weights_hash, artifact_digest(self.path))
        with self.assertRaisesRegex(ValueError, "inventory name"):
            read_tensor(local, "weight", inventory_name="../model.safetensors", **kwargs)

    def test_malformed_headers_and_payloads(self):
        valid = desc("F8_E4M3", [4], 0, 4)
        invalid = {
            "huge header": (1 << 40).to_bytes(8, "little") + b" " * 12,
            "duplicate": serialize(b'{"weight":{},"weight":{}}', b""),
            "scalar metadata": serialize({"__metadata__": 7, "weight": valid}, b"1234"),
            "offset beyond file": serialize({"weight": desc("F8_E4M3", [4], 1, 5)}, b"1234"),
            "negative offset": serialize({"weight": desc("F8_E4M3", [4], -1, 3)}, b"1234"),
            "overlap": serialize({"weight": valid, "overlap": desc("BF16", [1], 0, 2)}, b"1234"),
            "gap": serialize({"weight": desc("F8_E4M3", [4], 1, 5)}, b"01234"),
            "trailing payload": serialize({"weight": valid}, b"12345"),
            "wrong shape": serialize({"weight": desc("F8_E4M3", [3], 0, 4)}, b"1234"),
            "boolean shape": serialize({"weight": desc("F8_E4M3", [True], 0, 1)}, b"x"),
            "truncated payload": serialize({"weight": valid}, b"12"),
        }
        for label, contents in invalid.items():
            with self.subTest(label=label):
                self.path.write_bytes(contents)
                with self.assertRaises(ValueError):
                    self.read()

    @unittest.skipUnless(os.environ.get("WCM_SMOLLM2_PARENT"), "set WCM_SMOLLM2_PARENT for upstream file")
    def test_pinned_public_checkpoint(self):
        path = Path(os.environ["WCM_SMOLLM2_PARENT"])
        tensor = read_parent_tensor(path, "model.norm.weight", expected_shape=(576,))
        self.assertEqual(tensor.wcm_weights_hash, artifact_digest(path, follow_symlinks=True))
        self.assertEqual(
            hashlib.sha256(tensor.data).hexdigest(),
            "1e32cc0d52ca78e0d6b33ac0d3e2ab7625d84d2f8a229547b920620463593012",
        )


if __name__ == "__main__":
    unittest.main()
