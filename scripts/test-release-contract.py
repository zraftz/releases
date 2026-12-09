#!/usr/bin/env python3
"""Exercise release identity binding and fixture retention."""

import argparse
import contextlib
import hashlib
import importlib.util
import io
import json
from pathlib import Path
import tarfile
import sys
import tempfile
import unittest
from unittest.mock import patch


sys.dont_write_bytecode = True
SPEC = importlib.util.spec_from_file_location(
    "release_contract", Path(__file__).with_name("release-contract.py")
)
CONTRACT = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(CONTRACT)


def manifest(kernel, starter):
    revisions = dict.fromkeys(CONTRACT.COMPONENTS, "c" * 40)
    revisions.update({"rafter": kernel * 40, "rafter-starter": starter * 40})
    return {"schema": 1, "wire_format": 1, "storage_format": 1, "revisions": revisions}


class ManifestTests(unittest.TestCase):
    def test_reject_future_storage_format_and_floating_ref(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "manifest.json"
            newer = manifest("a", "e")
            newer["storage_format"] = 2
            path.write_text(json.dumps(newer))
            with self.assertRaisesRegex(ValueError, "rollback window"):
                CONTRACT.read_manifest(path)
            newer["storage_format"] = 1
            newer["revisions"]["rafter"] = "main"
            path.write_text(json.dumps(newer))
            with self.assertRaisesRegex(ValueError, "full lowercase commit"):
                CONTRACT.read_manifest(path)

    def test_stack_tag_precedence(self):
        order = [
            "v0.0.2-alpha", "v0.0.2-alpha.1", "v0.0.2-alpha.2", "v0.0.2-alpha.10",
            "v0.0.2-alpha.beta", "v0.0.2-beta", "v0.0.2", "v0.1.0-alpha",
        ]
        self.assertEqual(sorted(reversed(order), key=CONTRACT.tag_precedence), order)
        self.assertEqual(CONTRACT.tag_precedence("v0.0.2+build.02"), CONTRACT.tag_precedence("v0.0.2"))
        for tag in ("v00.0.2", "v0.0.2-alpha.01", "v0.0.2-alpha.", "../v0.0.2", "0.0.2"):
            with self.subTest(tag=tag), self.assertRaises(ValueError):
                CONTRACT.tag_precedence(tag)

    def test_prepare_accepts_app_only_stack_change(self):
        with tempfile.TemporaryDirectory() as temp:
            args = argparse.Namespace(
                baseline_tag="v0.0.2-alpha.2",
                candidate_tag="v0.0.3",
                evidence=Path(temp),
            )
            baseline = manifest("a", "d")
            candidate = manifest("a", "d")
            candidate["revisions"]["rafter-app"] = "e" * 40
            with (
                patch.object(CONTRACT, "checked_manifest", side_effect=[baseline, candidate]) as checked,
                contextlib.redirect_stdout(io.StringIO()) as output,
            ):
                CONTRACT.prepare(args)

            self.assertEqual([call.args[0] for call in checked.call_args_list], [
                args.baseline_tag, args.candidate_tag,
            ])
            fields = dict(line.split("=", 1) for line in output.getvalue().splitlines())
            self.assertEqual(fields.keys(), {
                "baseline", "candidate", "baseline_tag", "release_tag", "starter_sha", "pair_sha256",
            })
            self.assertEqual(fields["baseline"], "a" * 40)
            self.assertEqual(fields["candidate"], "a" * 40)
            self.assertEqual(fields["baseline_tag"], args.baseline_tag)
            self.assertEqual(fields["release_tag"], args.candidate_tag)
            self.assertEqual(fields["starter_sha"], "d" * 40)
            self.assertRegex(fields["pair_sha256"], r"^[a-f0-9]{64}$")
            self.assertEqual(CONTRACT.read_manifest(args.evidence / "manifests/baseline.json"), baseline)
            self.assertEqual(CONTRACT.read_manifest(args.evidence / "manifests/candidate.json"), candidate)

    def test_prepare_rejects_equal_stacks_or_reversed_tags(self):
        with tempfile.TemporaryDirectory() as temp:
            args = argparse.Namespace(
                baseline_tag="v0.0.2-alpha.2",
                candidate_tag="v0.0.2-alpha.1",
                evidence=Path(temp),
            )
            with self.assertRaisesRegex(ValueError, "SemVer precedence"):
                CONTRACT.prepare(args)
            args.candidate_tag = "v0.0.2-alpha.2+build"
            with self.assertRaisesRegex(ValueError, "SemVer precedence"):
                CONTRACT.prepare(args)
            args.candidate_tag = "v0.0.2"
            with (
                patch.object(CONTRACT, "checked_manifest", return_value=manifest("a", "d")),
                self.assertRaisesRegex(ValueError, "different component stacks"),
            ):
                CONTRACT.prepare(args)


class InvariantEvidenceTests(unittest.TestCase):
    def test_exact_verdict_and_source_binding(self):
        candidate = manifest("a", "d")
        manifest_bytes = json.dumps(candidate).encode()
        lock_bytes = b"reviewed lock"
        manifest_sha = hashlib.sha256(manifest_bytes).hexdigest()
        lock_sha = hashlib.sha256(lock_bytes).hexdigest()
        report = {
            "profile": "release",
            "source_ref": "e" * 40,
            "summary": {"total": 44, "green": 44, "red": 0},
            "invariants": [{} for _ in range(44)],
        }
        with tempfile.TemporaryDirectory() as temp:
            evidence = Path(temp)
            (evidence / "report").mkdir()
            report_path = evidence / "report" / "release.json"
            report_path.write_text(json.dumps(report))
            args = argparse.Namespace(
                evidence=evidence,
                candidate_tag="v0.0.2-alpha.4",
                release_repo="zraftz/releases",
                release_sha="b" * 40,
                qualification_sha="e" * 40,
                source_tree="f" * 40,
                report_sha256=CONTRACT.digest(report_path),
                starter_graph_sha256="2" * 64,
                run_id="101",
                run_attempt="1",
            )
            receipt = {
                "schema": 1,
                "profile": "release",
                "release_repo": args.release_repo,
                "release_tag": args.candidate_tag,
                "release_sha": args.release_sha,
                "release_manifest_sha256": manifest_sha,
                "composed_lock_sha256": lock_sha,
                "qualification_sha": args.qualification_sha,
                "source_tree": args.source_tree,
                "report_sha256": args.report_sha256,
                "starter_graph_sha256": args.starter_graph_sha256,
                "run_id": args.run_id,
                "run_attempt": args.run_attempt,
            }
            source = {
                "qualification": {"commit": args.qualification_sha},
                "release_manifest": {"sha256": manifest_sha, "manifest": candidate},
                "cargo_lock_sha256": lock_sha,
                "components": {
                    name: {"commit": commit} for name, commit in candidate["revisions"].items()
                },
            }
            receipt_path = evidence / "invariant-gate-receipt.json"
            receipt_path.write_text(json.dumps(receipt))
            source_path = evidence / "invariant-source.json"
            source_path.write_text(json.dumps(source))
            with (
                patch.object(CONTRACT, "checked_manifest", return_value=candidate),
                patch.object(
                    CONTRACT, "checked_release_file",
                    side_effect=lambda path: lock_bytes if path.name == "Cargo.lock" else manifest_bytes,
                ),
            ):
                CONTRACT.verify_invariant_evidence(args)
                receipt["starter_graph_sha256"] = "3" * 64
                receipt_path.write_text(json.dumps(receipt))
                with self.assertRaisesRegex(ValueError, "does not identify this release"):
                    CONTRACT.verify_invariant_evidence(args)
                receipt["starter_graph_sha256"] = args.starter_graph_sha256
                receipt["run_attempt"] = "2"
                receipt_path.write_text(json.dumps(receipt))
                with self.assertRaisesRegex(ValueError, "does not identify this release"):
                    CONTRACT.verify_invariant_evidence(args)
                receipt["run_attempt"] = args.run_attempt
                receipt_path.write_text(json.dumps(receipt))
                source["components"]["rafter-app"]["commit"] = "8" * 40
                source_path.write_text(json.dumps(source))
                with self.assertRaisesRegex(ValueError, "reviewed rafter-app pin"):
                    CONTRACT.verify_invariant_evidence(args)
                source["components"]["rafter-app"]["commit"] = candidate["revisions"]["rafter-app"]
                source_path.write_text(json.dumps(source))
                report["summary"] = {"total": 44, "green": 43, "red": 1}
                report_path.write_text(json.dumps(report))
                args.report_sha256 = CONTRACT.digest(report_path)
                receipt["report_sha256"] = args.report_sha256
                receipt_path.write_text(json.dumps(receipt))
                with self.assertRaisesRegex(ValueError, "44 verified green verdicts"):
                    CONTRACT.verify_invariant_evidence(args)


class RetentionTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        for mode in ("planned", "clean", "crash"):
            self.file(f"{mode}/rolling.log", "passed")
            self.file(f"{mode}/traffic-summary.json", "{}")
        self.file("pair.txt", "baseline fixture pair")
        self.file("planned/startup-compatibility.json", json.dumps({
            "manifest_version": 2, "torn_log_tail_bytes": 3, "exit_code": 1,
            "files_checked": 9, "changed_paths": [],
        }))
        self.file("planned/tls/cluster-id", "a" * 32 + "\n")
        self.file("planned/tls/node-1-key.pem", "private fixture material")
        for side, kernel in (("baseline", "a"), ("candidate", "b")):
            release = manifest(kernel, "d")
            self.file(f"manifests/{side}.json", json.dumps(release))
            binary = self.file(f"builds/{side}/rafter-starter", "test binary")
            lock = self.file(f"builds/{side}/sources/rafter-starter/Cargo.lock", "test lock")
            receipt = {
                "schema": 1, "variant": side, "revisions": release["revisions"],
                "wire_format": 1, "storage_format": 1,
                "binary": binary.name, "binary_sha256": CONTRACT.digest(binary),
                "lockfile_sha256": CONTRACT.digest(lock),
            }
            self.file(f"builds/{side}/receipt.json", json.dumps(receipt))
            for node in range(1, 4):
                fixture = f"fixtures/{side}/node-{node}"
                for name in CONTRACT.REPLICA_REQUIRED - {"snapshots"}:
                    self.file(f"{fixture}/{name}", "synthetic state")
                (self.root / fixture / "snapshots").mkdir()

    def file(self, name, value):
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(value)
        return path

    def test_retains_verified_binaries_and_only_replica_fixtures(self):
        CONTRACT.package(argparse.Namespace(evidence=self.root))
        bundle = self.root / "release-assets" / CONTRACT.BUNDLE_NAME
        with tarfile.open(bundle) as archive:
            names = archive.getnames()
        self.assertNotIn("planned/tls/node-1-key.pem", names)
        self.assertFalse(any(name.endswith(".pem") for name in names))
        self.assertIn("qualification/cluster-id", names)
        self.assertIn("qualification/planned/startup-compatibility.json", names)
        self.assertIn("baseline/rafter-starter", names)
        self.assertIn("candidate/replicas/node-3/application.state", names)
        for side in ("baseline", "candidate"):
            for node in CONTRACT.NODE_NAMES:
                self.assertIn(f"{side}/replicas/{node}/snapshots", names)
        proof = bundle.with_name("startup-compatibility.json")
        self.assertEqual(proof.read_bytes(), (self.root / "planned" / proof.name).read_bytes())
        checksums = bundle.with_name("SHA256SUMS").read_text()
        self.assertIn(CONTRACT.digest(bundle), checksums)
        self.assertIn(CONTRACT.digest(proof), checksums)

    def test_retains_the_verified_published_baseline_provenance(self):
        baseline = self.root / "builds/baseline"
        receipt = json.loads((baseline / "receipt.json").read_text())
        provenance = {
            "schema": 1,
            "manifest": manifest("a", "d"),
            "binary_sha256": "0" * 64,
            "lockfile_sha256": receipt["lockfile_sha256"],
        }
        self.file("published-baseline.json", json.dumps(provenance))
        with self.assertRaisesRegex(ValueError, "provenance does not match"):
            CONTRACT.package(argparse.Namespace(evidence=self.root))

        provenance["binary_sha256"] = receipt["binary_sha256"]
        path = self.file("published-baseline.json", json.dumps(provenance))
        CONTRACT.package(argparse.Namespace(evidence=self.root))
        with tarfile.open(self.root / "release-assets" / CONTRACT.BUNDLE_NAME) as archive:
            with archive.extractfile("qualification/published-baseline.json") as member:
                self.assertEqual(member.read(), path.read_bytes())

    def test_rejects_a_mutating_incompatible_startup(self):
        self.file("planned/startup-compatibility.json", json.dumps({
            "manifest_version": 2, "torn_log_tail_bytes": 3, "exit_code": 1,
            "files_checked": 9, "changed_paths": ["log"],
        }))
        with self.assertRaisesRegex(ValueError, "without changes"):
            CONTRACT.package(argparse.Namespace(evidence=self.root))

    def test_rejects_a_mismatched_build_or_unexpected_replica_file(self):
        self.file("builds/baseline/rafter-starter", "modified")
        with self.assertRaisesRegex(ValueError, "build does not match"):
            CONTRACT.package(argparse.Namespace(evidence=self.root))
        self.file("builds/baseline/rafter-starter", "test binary")
        self.file("fixtures/baseline/node-1/tls.key", "private fixture material")
        with self.assertRaisesRegex(ValueError, "only the v1 replica files"):
            CONTRACT.package(argparse.Namespace(evidence=self.root))


if __name__ == "__main__":
    unittest.main()
