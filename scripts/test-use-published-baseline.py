#!/usr/bin/env python3
"""Exercise the published baseline installer without building or running Rafter."""

import hashlib
from io import BytesIO
import json
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile
import unittest


SCRIPT = Path(__file__).with_name("use-published-baseline.py")
COMPONENTS = ("rafter", "rafter-app", "rafter-runtime", "rafter-starter", "rafter-transport")
REPLICA_FILES = ("application.state", "hard-state", "log", "peer-control.state", "transport-sessions")


def digest(data):
    return hashlib.sha256(data).hexdigest()


class PublishedBaselineTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.bundle = self.root / "rafter-supported-pair-linux-x86_64.tar.gz"
        self.sums = self.root / "SHA256SUMS"
        self.build = self.root / "builds" / "baseline"
        self.evidence = self.root / "published-baseline.json"
        baseline = dict.fromkeys(COMPONENTS, "a" * 40)
        # A transport-only release has the same kernel revision.
        candidate = dict(baseline, **{"rafter-transport": "b" * 40})
        self.manifests = {
            side: {"schema": 1, "wire_format": 1, "storage_format": 1, "revisions": revisions}
            for side, revisions in (("baseline", baseline), ("candidate", candidate))
        }

    def write_bundle(self, *, path_traversal=False, symbolic_binary=False):
        with tarfile.open(self.bundle, "w:gz") as archive:
            def add(name, data):
                member = tarfile.TarInfo(name)
                member.size = len(data)
                archive.addfile(member, BytesIO(data))

            add("qualification/cluster-id", b"a" * 32)
            for side, manifest in self.manifests.items():
                binary = f"{side} executable".encode()
                lockfile = f"{side} lockfile".encode()
                receipt = {
                    **manifest,
                    "variant": side,
                    "binary": "rafter-starter",
                    "binary_sha256": digest(binary),
                    "lockfile_sha256": digest(lockfile),
                }
                add(f"{side}/manifest.json", json.dumps(manifest).encode())
                add(f"{side}/receipt.json", json.dumps(receipt).encode())
                add(f"{side}/Cargo.lock", lockfile)
                if symbolic_binary and side == "baseline":
                    member = tarfile.TarInfo(f"{side}/rafter-starter")
                    member.type = tarfile.SYMTYPE
                    member.linkname = "/dev/null"
                    archive.addfile(member)
                else:
                    add(f"{side}/rafter-starter", binary)
                for number in (1, 2, 3):
                    prefix = f"{side}/replicas/node-{number}"
                    member = tarfile.TarInfo(f"{prefix}/snapshots")
                    member.type = tarfile.DIRTYPE
                    archive.addfile(member)
                    for name in REPLICA_FILES:
                        add(f"{prefix}/{name}", name.encode())
                if path_traversal:
                    add(f"{side}/replicas/node-2/snapshots/../../escaped", b"escape")
        self.sums.write_text(f"{digest(self.bundle.read_bytes())}  {self.bundle.name}\n")

    def install(self, manifest):
        requested = self.root / "manifest.json"
        requested.write_text(json.dumps(manifest))
        return subprocess.run(
            [
                sys.executable, SCRIPT, "--manifest", requested, "--bundle", self.bundle,
                "--checksums", self.sums, "--build-root", self.build, "--evidence", self.evidence,
                "--source-repo", "zraftz/releases", "--source-tag", "v0.0.2-alpha.2",
            ],
            capture_output=True,
            text=True,
        )

    def test_selects_by_full_manifest_and_preserves_exact_build_bytes(self):
        self.write_bundle()
        for side, manifest in self.manifests.items():
            with self.subTest(side=side):
                result = self.install(manifest)
                self.assertEqual(result.returncode, 0, result.stderr)
                evidence = json.loads(self.evidence.read_text())
                self.assertEqual(evidence["source_side"], side)
                self.assertEqual(evidence["manifest"], manifest)
                self.assertEqual(len(evidence["replicas"]), 3)
                self.assertEqual(evidence["replicas"]["node-2"]["log"], digest(b"log"))
                self.assertEqual((self.build / "rafter-starter").read_text(), f"{side} executable")
                lockfile = self.build / "sources" / "rafter-starter" / "Cargo.lock"
                self.assertEqual(lockfile.read_text(), f"{side} lockfile")
                receipt = json.loads((self.build / "receipt.json").read_text())
                self.assertEqual(receipt["variant"], "baseline")
                self.assertEqual(receipt["binary_sha256"], digest(f"{side} executable".encode()))

    def test_checksum_mismatch_leaves_existing_binary_untouched(self):
        self.write_bundle()
        self.sums.write_text(f"{'0' * 64}  {self.bundle.name}\n")
        self.build.mkdir(parents=True)
        binary = self.build / "rafter-starter"
        binary.write_text("existing executable")
        result = self.install(self.manifests["baseline"])
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("SHA256SUMS", result.stderr)
        self.assertEqual(binary.read_text(), "existing executable")
        self.assertFalse(self.evidence.exists())

    def test_refuses_traversal_and_archive_links(self):
        for invalid in ("path_traversal", "symbolic_binary"):
            with self.subTest(invalid=invalid):
                self.write_bundle(**{invalid: True})
                result = self.install(self.manifests["baseline"])
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("fixture member" if invalid == "path_traversal" else "regular file", result.stderr)
                self.assertFalse((self.build / "rafter-starter").exists())


if __name__ == "__main__":
    unittest.main()
