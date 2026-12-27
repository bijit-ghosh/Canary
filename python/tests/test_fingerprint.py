import json
import os
import shutil
import tempfile
import unittest
from pathlib import Path

from canary_assurance import fingerprint_weights

VECTOR = json.loads((Path(__file__).resolve().parents[2] / "packages" / "sdk" / "test" / "fingerprint-vectors.json")
                    .read_text(encoding="utf-8"))


class FingerprintTest(unittest.TestCase):
    def materialize(self, files):
        root = tempfile.mkdtemp(prefix="canary-weights-")
        self.addCleanup(shutil.rmtree, root, ignore_errors=True)
        for path, content in files.items():
            full = os.path.join(root, *path.split("/"))
            os.makedirs(os.path.dirname(full), exist_ok=True)
            with open(full, "w", encoding="utf-8", newline="") as handle:
                handle.write(content)
        return root

    def test_matches_the_shared_vector_computed_with_sha256sum(self):
        result = fingerprint_weights(self.materialize(VECTOR["files"]))
        self.assertEqual(result.digest, VECTOR["digest"])
        self.assertEqual(result.file_count, VECTOR["fileCount"])

    def test_changes_are_detected_and_file_links_followed(self):
        root = self.materialize(VECTOR["files"])
        with open(os.path.join(root, "model.safetensors"), "w") as handle:
            handle.write("weights-b")
        self.assertNotEqual(fingerprint_weights(root).digest, VECTOR["digest"])

        files = {path: content for path, content in VECTOR["files"].items() if path != "model.safetensors"}
        linked = self.materialize({"blobs/abc": "weights-a", **files})
        os.symlink(os.path.join(linked, "blobs", "abc"), os.path.join(linked, "model.safetensors"))
        os.symlink(linked, os.path.join(linked, "loop"))
        result = fingerprint_weights(linked, include=lambda path: not path.startswith("blobs/"))
        self.assertEqual(result.digest, VECTOR["digest"])

        with self.assertRaises(ValueError):
            fingerprint_weights(self.materialize({}))
        with self.assertRaises(TypeError):
            fingerprint_weights(os.path.join(root, "model.safetensors"))
