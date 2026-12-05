import json
import tempfile
import unittest
from pathlib import Path

from release_manifests import verify_releases, write_releases


class ReleaseTests(unittest.TestCase):
    def test_release_approvals_require_distinct_trusted_role_keys_and_exact_artifacts(self):
        parent, child = ("sha256:" + digit * 64 for digit in "12")
        with tempfile.TemporaryDirectory() as temp:
            folder = Path(temp)
            trust = folder / "trust.json"
            write_releases(folder, trust, parent, child)
            verify_releases(folder, trust, parent, child)
            with self.assertRaises(ValueError):
                verify_releases(folder, trust, child, parent)

            original = json.loads(trust.read_bytes())
            substituted = {"builder": original["custodian"], "custodian": original["builder"]}
            other_trust = folder / "swapped.json"
            other_trust.write_text(json.dumps(substituted), encoding="utf-8")
            with self.assertRaises(ValueError):
                verify_releases(folder, other_trust, parent, child)

            manifest_path = folder / "fp8.manifest.json"
            manifest = json.loads(manifest_path.read_bytes())
            del manifest["derived_from"]
            manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
            with self.assertRaises(ValueError):
                verify_releases(folder, trust, parent, child)


if __name__ == "__main__":
    unittest.main()
