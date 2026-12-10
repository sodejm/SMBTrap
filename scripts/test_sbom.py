"""Exercise SBOM generation and verification with isolated synthetic Git indexes."""

import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

import sbom


class SbomTest(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.git("init", "--quiet", "--template=")
        for name in sbom.SOURCE_FILES:
            target = self.root / name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(b"fixture\n")
        self.script = self.root / "scripts" / "sbom.py"
        self.script.parent.mkdir()
        self.script.write_bytes(Path(sbom.__file__).read_bytes())
        self.git("add", ".")
        self.output = self.root / sbom.SBOM

    def git(self, *args):
        subprocess.run(["git", *args], cwd=self.root, check=True, capture_output=True)

    def run_sbom(self, *args, expect_failure=False):
        result = subprocess.run(
            [sys.executable, str(self.script), *args],
            cwd=self.root,
            capture_output=True,
            text=True,
        )
        self.assertEqual(result.returncode, int(expect_failure), result.stderr)
        return result

    def stage_sbom(self):
        self.run_sbom()
        self.git("add", sbom.SBOM)

    def test_inventory_marks_unresolved_components_and_optional_integration(self):
        self.stage_sbom()
        bom = json.loads(self.output.read_bytes())
        self.assertEqual(bom["specVersion"], "1.6")
        root = bom["metadata"]["component"]
        components = {item["name"]: item for item in bom["components"]}
        self.assertEqual(
            set(components), {"Crypto", "Python", "bitarray", "impacket", "mitmproxy", "netlib", "tornado"}
        )
        self.assertTrue(all("version" not in component for component in components.values()))
        self.assertNotIn("purl", components["Crypto"])
        self.assertEqual(components["impacket"]["purl"], "pkg:pypi/impacket")
        self.assertIn("2.7", components["Python"]["description"])
        self.assertEqual(
            {item["name"] for item in components.values() if item["scope"] == "optional"},
            {"mitmproxy", "netlib"},
        )
        self.assertEqual(
            bom["dependencies"],
            [{"ref": root["bom-ref"], "dependsOn": sorted(item["bom-ref"] for item in components.values())}],
        )
        self.assertEqual(bom["compositions"], [
            {"aggregate": "incomplete", "assemblies": [root["bom-ref"]]},
        ])

    def test_repeatable_output_ignores_unstaged_source_edits(self):
        self.stage_sbom()
        original = self.output.read_bytes()
        (self.root / "smbtrap/quickcrack.py").write_text("unstaged edit\n")
        self.run_sbom()
        self.assertEqual(self.output.read_bytes(), original)
        files = json.loads(original)["metadata"]["component"]["components"]
        self.assertEqual({item["name"] for item in files}, sbom.SOURCE_FILES)
        expected_hash = hashlib.sha256(b"fixture\n").hexdigest()
        self.assertTrue(
            all(item["hashes"] == [{"alg": "SHA-256", "content": expected_hash}] for item in files)
        )
        self.run_sbom("--check")

    def test_missing_or_unstaged_sbom_fails(self):
        self.run_sbom("--check", expect_failure=True)
        self.run_sbom()
        result = self.run_sbom("--check", expect_failure=True)
        self.assertIn("Missing regular, tracked", result.stderr)

    def test_tampered_sbom_fails_even_with_clean_index(self):
        self.stage_sbom()
        self.output.write_bytes(b"{}\n")
        result = self.run_sbom("--check", expect_failure=True)
        self.assertIn("Stale", result.stderr)
        self.git("add", sbom.SBOM)
        self.run_sbom()
        self.run_sbom("--check", expect_failure=True)

    def test_source_change_requires_regenerating_and_staging(self):
        self.stage_sbom()
        relative = "smbtrap/quickcrack.py"
        (self.root / relative).write_bytes(b"changed\n")
        self.git("add", relative)
        result = self.run_sbom("--check", expect_failure=True)
        self.assertIn("Stale", result.stderr)
        self.stage_sbom()
        self.run_sbom("--check")

    def test_unknown_manifest_blocks_verification_and_regeneration(self):
        self.stage_sbom()
        new_file = self.root / "requirements.txt"
        new_file.write_text("fixture-package==1.0\n")
        self.git("add", new_file.name)
        for args in (("--check",), ()):
            with self.subTest(args=args):
                self.assertIn("requirements.txt", self.run_sbom(*args, expect_failure=True).stderr)

    def test_removed_or_nonregular_source_requires_review(self):
        self.stage_sbom()
        name = "smbtrap/quickcrack.py"
        target = self.root / name
        target.unlink()
        self.git("add", "-u")
        self.assertIn("missing SBOM source", self.run_sbom("--check", expect_failure=True).stderr)
        target.symlink_to("redirect_server.py")
        self.git("add", name)
        self.assertIn("regular, resolved", self.run_sbom("--check", expect_failure=True).stderr)


if __name__ == "__main__":
    unittest.main()
