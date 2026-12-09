#!/usr/bin/env python3
"""Validate and retain the evidence for a supported Rafter release pair."""

import argparse
import hashlib
import json
from pathlib import Path
import platform
import re
import shutil
import subprocess
import tarfile


COMPONENTS = {"rafter", "rafter-app", "rafter-runtime", "rafter-starter", "rafter-transport"}
MANIFEST_FIELDS = {"schema", "wire_format", "storage_format", "revisions"}
COMMIT = re.compile(r"[0-9a-f]{40}")
TAG = re.compile(
    r"v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)"
    r"(?:-([A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*))?"
    r"(?:\+([A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*))?"
)
BUNDLE_NAME = f"rafter-supported-pair-{platform.system().lower()}-{platform.machine()}.tar.gz"
NODE_NAMES = {"node-1", "node-2", "node-3"}
REPLICA_REQUIRED = {
    "application.state", "hard-state", "log", "peer-control.state",
    "snapshots", "transport-sessions",
}
REPLICA_OPTIONAL = {"log.compact", ".rafter-storage.lock", "transport-sessions.lock"}
SNAPSHOT_NAME = re.compile(r"(?:current\.snapshot|snapshot-[0-9-]+\.rfsn)")


def read_manifest(path):
    manifest = json.loads(path.read_text())
    if not isinstance(manifest, dict) or manifest.keys() != MANIFEST_FIELDS:
        raise ValueError(f"{path} must contain {', '.join(sorted(MANIFEST_FIELDS))}")
    for field in ("schema", "wire_format", "storage_format"):
        if type(manifest[field]) is not int or manifest[field] != 1:
            raise ValueError(f"{path} must use {field} version 1 during the rollback window")
    revisions = manifest["revisions"]
    if not isinstance(revisions, dict) or revisions.keys() != COMPONENTS or any(
        not isinstance(sha, str) or not COMMIT.fullmatch(sha) for sha in revisions.values()
    ):
        raise ValueError(f"{path} must pin all five components to full lowercase commit SHAs")
    return manifest


def tag_precedence(tag):
    match = TAG.fullmatch(tag)
    if not match:
        raise ValueError(f"{tag!r} must be a v-prefixed SemVer tag")
    major, minor, patch, prerelease, _ = match.groups()
    labels = []
    if prerelease is not None:
        for label in prerelease.split("."):
            if label.isdecimal():
                if len(label) > 1 and label.startswith("0"):
                    raise ValueError(f"{tag!r} has a leading zero in a numeric prerelease identifier")
                labels.append((0, int(label)))
            else:
                labels.append((1, label))
    return (int(major), int(minor), int(patch), prerelease is None, tuple(labels))


def checked_release_file(path):
    if path.resolve() != Path.cwd() / path or not path.is_file():
        raise ValueError(f"{path} must be a regular file in the release checkout")
    raw = path.read_bytes()
    if subprocess.check_output(["git", "show", f"HEAD:{path.as_posix()}"]) != raw:
        raise ValueError(f"{path} differs from the checked-out release input")
    return raw


def checked_manifest(tag):
    path = Path("releases") / f"{tag}.json"
    checked_release_file(path)
    return read_manifest(path)


def invariant_inputs(args):
    tag_precedence(args.candidate_tag)
    manifest = Path("releases") / f"{args.candidate_tag}.json"
    lock = Path("release-locks") / args.candidate_tag / "Cargo.lock"
    for name, path in (("release_manifest_sha256", manifest), ("composed_lock_sha256", lock)):
        print(f"{name}={hashlib.sha256(checked_release_file(path)).hexdigest()}")


def verify_invariant_evidence(args):
    tag_precedence(args.candidate_tag)
    manifest_path = Path("releases") / f"{args.candidate_tag}.json"
    manifest = checked_manifest(args.candidate_tag)
    lock_path = Path("release-locks") / args.candidate_tag / "Cargo.lock"
    manifest_sha256 = hashlib.sha256(checked_release_file(manifest_path)).hexdigest()
    lock_sha256 = hashlib.sha256(checked_release_file(lock_path)).hexdigest()
    report_path = args.evidence / "report" / "release.json"
    report = json.loads(report_path.read_bytes())
    receipt = json.loads((args.evidence / "invariant-gate-receipt.json").read_bytes())
    source = json.loads((args.evidence / "invariant-source.json").read_bytes())
    if not isinstance(report, dict) or not isinstance(source, dict):
        raise ValueError("invalid invariant evidence document")
    if receipt != {
        "schema": 1,
        "profile": "release",
        "release_repo": args.release_repo,
        "release_tag": args.candidate_tag,
        "release_sha": args.release_sha,
        "release_manifest_sha256": manifest_sha256,
        "composed_lock_sha256": lock_sha256,
        "qualification_sha": args.qualification_sha,
        "source_tree": args.source_tree,
        "report_sha256": args.report_sha256,
        "starter_graph_sha256": args.starter_graph_sha256,
        "run_id": args.run_id,
        "run_attempt": args.run_attempt,
    }:
        raise ValueError("invariant receipt does not identify this release, verifier and run")
    if (
        source.get("qualification", {}).get("commit") != args.qualification_sha
        or source.get("release_manifest") != {"sha256": manifest_sha256, "manifest": manifest}
        or source.get("cargo_lock_sha256") != lock_sha256
    ):
        raise ValueError("invariant source receipt does not identify the reviewed stack and lockfile")
    for name, sha in manifest["revisions"].items():
        if source.get("components", {}).get(name, {}).get("commit") != sha:
            raise ValueError(f"invariant evidence did not verify the reviewed {name} pin")
    if (
        digest(report_path) != args.report_sha256
        or report.get("profile") != "release"
        or report.get("source_ref") != args.qualification_sha
        or not isinstance(report.get("invariants"), list)
        or len(report["invariants"]) != 44
        or report.get("summary") != {"total": 44, "green": 44, "red": 0}
    ):
        raise ValueError("the release invariant report does not contain 44 verified green verdicts")


def prepare(args):
    if tag_precedence(args.baseline_tag) >= tag_precedence(args.candidate_tag):
        raise ValueError("candidate stack tag must follow the baseline in SemVer precedence")

    baseline = checked_manifest(args.baseline_tag)
    candidate = checked_manifest(args.candidate_tag)
    if baseline["revisions"] == candidate["revisions"]:
        raise ValueError("a supported pair must name two different component stacks")

    manifests = args.evidence / "manifests"
    manifests.mkdir(parents=True)
    for side, manifest in (("baseline", baseline), ("candidate", candidate)):
        (manifests / f"{side}.json").write_text(json.dumps(manifest, indent=2) + "\n")

    pair = [
        {"tag": args.baseline_tag, "manifest": baseline},
        {"tag": args.candidate_tag, "manifest": candidate},
    ]
    canonical_pair = json.dumps(pair, sort_keys=True, separators=(",", ":"))
    print(f"baseline={baseline['revisions']['rafter']}")
    print(f"candidate={candidate['revisions']['rafter']}")
    print(f"baseline_tag={args.baseline_tag}")
    print(f"release_tag={args.candidate_tag}")
    print(f"starter_sha={candidate['revisions']['rafter-starter']}")
    print(f"pair_sha256={hashlib.sha256(canonical_pair.encode()).hexdigest()}")


def digest(path):
    with path.open("rb") as file:
        return hashlib.file_digest(file, "sha256").hexdigest()


def fixture_files(root):
    if root.is_symlink() or not root.is_dir() or {p.name for p in root.iterdir()} != NODE_NAMES:
        raise ValueError(f"{root} must contain exactly three replica directories")
    for node in sorted(root.iterdir()):
        if node.is_symlink() or not node.is_dir():
            raise ValueError(f"expected a real replica directory at {node}")
        names = {entry.name for entry in node.iterdir()}
        if not REPLICA_REQUIRED <= names or names - REPLICA_REQUIRED - REPLICA_OPTIONAL:
            raise ValueError(f"{node} must contain only the v1 replica files")
        for entry in sorted(node.iterdir()):
            if entry.name == "snapshots":
                if entry.is_symlink() or not entry.is_dir():
                    raise ValueError(f"{entry} must be a snapshot directory")
                yield entry
                for snapshot in sorted(entry.iterdir()):
                    if (not SNAPSHOT_NAME.fullmatch(snapshot.name) or
                            snapshot.is_symlink() or not snapshot.is_file()):
                        raise ValueError(f"{snapshot} is not a retained v1 snapshot file")
                    yield snapshot
            else:
                if entry.is_symlink() or not entry.is_file():
                    raise ValueError(f"{entry} must be a regular replica file")
                yield entry


def pair_files(evidence, side):
    manifest_path = evidence / "manifests" / f"{side}.json"
    manifest = read_manifest(manifest_path)
    build_dir = evidence / "builds" / side
    receipt_path = build_dir / "receipt.json"
    binary_path = build_dir / "rafter-starter"
    lock_path = build_dir / "sources" / "rafter-starter" / "Cargo.lock"
    receipt = json.loads(receipt_path.read_text())
    if (
        not isinstance(receipt, dict)
        or receipt.get("schema") != 1
        or receipt.get("variant") != side
        or receipt.get("wire_format") != manifest["wire_format"]
        or receipt.get("storage_format") != manifest["storage_format"]
        or receipt.get("revisions") != manifest["revisions"]
        or receipt.get("binary") != binary_path.name
        or receipt.get("binary_sha256") != digest(binary_path)
        or receipt.get("lockfile_sha256") != digest(lock_path)
    ):
        raise ValueError(f"{side} build does not match its manifest, binary and lockfile")
    published_baseline_path = evidence / "published-baseline.json"
    if side == "baseline" and published_baseline_path.exists():
        published = json.loads(published_baseline_path.read_text())
        if (
            not isinstance(published, dict)
            or published.get("schema") != 1
            or published.get("manifest") != manifest
            or published.get("binary_sha256") != receipt["binary_sha256"]
            or published.get("lockfile_sha256") != receipt["lockfile_sha256"]
        ):
            raise ValueError("published baseline provenance does not match the qualified baseline")
        yield published_baseline_path, "qualification/published-baseline.json"

    yield manifest_path, f"{side}/manifest.json"
    yield receipt_path, f"{side}/receipt.json"
    yield lock_path, f"{side}/Cargo.lock"
    yield binary_path, f"{side}/rafter-starter"
    fixture_root = evidence / "fixtures" / side
    for fixture in fixture_files(fixture_root):
        yield fixture, f"{side}/replicas/{fixture.relative_to(fixture_root).as_posix()}"


def package(args):
    assets = args.evidence / "release-assets"
    startup_path = args.evidence / "planned" / "startup-compatibility.json"
    startup = json.loads(startup_path.read_text())
    if not isinstance(startup, dict):
        raise ValueError("startup evidence must be a JSON object")
    exit_code = startup.get("exit_code")
    files_checked = startup.get("files_checked")
    if (
        startup.get("manifest_version") != 2
        or startup.get("torn_log_tail_bytes") != 3
        or type(exit_code) is not int
        or exit_code <= 0
        or type(files_checked) is not int
        or files_checked <= 0
        or startup.get("changed_paths") != []
    ):
        raise ValueError("startup evidence must show refusal of v2 without changes to the replica")
    files = [
        ("pair.txt", "qualification/pair.txt"),
        ("planned/tls/cluster-id", "qualification/cluster-id"),
        ("planned/startup-compatibility.json", "qualification/planned/startup-compatibility.json"),
        ("planned/rolling.log", "qualification/planned/rolling.log"),
        ("planned/traffic-summary.json", "qualification/planned/traffic-summary.json"),
        ("clean/rolling.log", "qualification/clean/rolling.log"),
        ("clean/traffic-summary.json", "qualification/clean/traffic-summary.json"),
        ("crash/rolling.log", "qualification/crash/rolling.log"),
        ("crash/traffic-summary.json", "qualification/crash/traffic-summary.json"),
    ]
    cluster_id = args.evidence / "planned" / "tls" / "cluster-id"
    if not re.fullmatch(r"[0-9a-f]{32}\n?", cluster_id.read_text()):
        raise ValueError("expected the synthetic fixture cluster ID")
    entries = [(args.evidence / path, dest) for path, dest in files]
    for side in ("baseline", "candidate"):
        entries.extend(pair_files(args.evidence, side))
    assets.mkdir()
    bundle = assets / BUNDLE_NAME
    with tarfile.open(bundle, "w:gz", dereference=True) as output:
        for source, name in entries:
            snapshot_dir = name.endswith("/snapshots") and source.is_dir()
            if source.is_symlink() or not (source.is_file() or snapshot_dir):
                raise ValueError(f"expected a regular qualification file at {source}")
            output.add(source, arcname=name, recursive=False)
    startup_proof = assets / "startup-compatibility.json"
    shutil.copyfile(startup_path, startup_proof)
    (assets / "SHA256SUMS").write_text(
        "".join(f"{digest(path)}  {path.name}\n" for path in (bundle, startup_proof))
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(required=True)
    prepare_parser = commands.add_parser("prepare", help="validate a pair and resolve its CI inputs")
    prepare_parser.add_argument("--baseline-tag", required=True)
    prepare_parser.add_argument("--candidate-tag", required=True)
    prepare_parser.add_argument("--evidence", type=Path, required=True)
    prepare_parser.set_defaults(run=prepare)
    invariants_parser = commands.add_parser(
        "invariant-inputs", help="bind the candidate manifest and reviewed invariant lock to Git HEAD"
    )
    invariants_parser.add_argument("--candidate-tag", required=True)
    invariants_parser.set_defaults(run=invariant_inputs)
    verify_parser = commands.add_parser(
        "verify-invariants", help="verify the invariant report and its exact release binding"
    )
    verify_parser.add_argument("--candidate-tag", required=True)
    verify_parser.add_argument("--evidence", type=Path, required=True)
    for field in ("release-repo", "release-sha", "qualification-sha", "source-tree",
                  "starter-graph-sha256", "report-sha256", "run-id", "run-attempt"):
        verify_parser.add_argument(f"--{field}", required=True)
    verify_parser.set_defaults(run=verify_invariant_evidence)
    package_parser = commands.add_parser("package", help="retain the qualified binaries and fixtures")
    package_parser.add_argument("--evidence", type=Path, required=True)
    package_parser.set_defaults(run=package)
    args = parser.parse_args()
    try:
        args.run(args)
    except (KeyError, OSError, ValueError, subprocess.CalledProcessError) as error:
        parser.exit(1, f"release-contract: {error}\n")


if __name__ == "__main__":
    main()
