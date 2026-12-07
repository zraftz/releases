#!/usr/bin/env python3
"""Install the exact rollback binary from a qualified Rafter release bundle."""

import argparse
import hashlib
import json
from pathlib import Path
import re
import shutil
import socket
import subprocess
import tarfile
import tempfile
import time


COMPONENTS = {"rafter", "rafter-app", "rafter-runtime", "rafter-starter", "rafter-transport"}
FORMAT_FIELDS = ("schema", "wire_format", "storage_format")
SIDES = ("baseline", "candidate")
NODES = ("node-1", "node-2", "node-3")
REPLICA_REQUIRED = {
    "application.state", "hard-state", "log", "peer-control.state", "snapshots", "transport-sessions",
}
REPLICA_OPTIONAL = {"log.compact", ".rafter-storage.lock", "transport-sessions.lock"}
SNAPSHOT_NAME = re.compile(r"(?:current\.snapshot|snapshot-[0-9-]+\.rfsn)")
STATUS = re.compile(r"OK status role=\w+ term=\d+ commit=\d+ applied=\d+ snapshot=\d+")
ASSET_NAME = "rafter-supported-pair-linux-x86_64.tar.gz"


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def verify_checksum(bundle, sums):
    if bundle.name != ASSET_NAME:
        raise ValueError(f"expected the published asset {ASSET_NAME}")
    pattern = re.compile(rf"([0-9a-f]{{64}})  {re.escape(bundle.name)}")
    expected = [
        match[1] for line in sums.read_text().splitlines() if (match := pattern.fullmatch(line))
    ]
    actual = digest(bundle)
    if expected != [actual]:
        raise ValueError("published bundle does not match a unique SHA256SUMS entry")
    return actual


def verify_manifest(manifest, name):
    if not isinstance(manifest, dict) or manifest.keys() != {*FORMAT_FIELDS, "revisions"}:
        raise ValueError(f"{name} must be a release manifest")
    if any(type(manifest[field]) is not int or manifest[field] != 1 for field in FORMAT_FIELDS):
        raise ValueError(f"{name} must use schema, wire, and storage format 1")
    revisions = manifest["revisions"]
    if not isinstance(revisions, dict) or revisions.keys() != COMPONENTS or any(
        not isinstance(rev, str) or not re.fullmatch(r"[0-9a-f]{40}", rev)
        for rev in revisions.values()
    ):
        raise ValueError(f"{name} must pin all five components to exact revisions")
    return manifest


def regular_file(archive, member):
    if not member.isreg():
        raise ValueError(f"archive member must be a regular file: {member.name}")
    return archive.extractfile(member)


def read_small(archive, member):
    if member.size > 64 * 1024:
        raise ValueError(f"archive metadata exceeds 64 KiB: {member.name}")
    with regular_file(archive, member) as source:
        return source.read()


def copy_member(archive, member, target):
    with regular_file(archive, member) as source, target.open("xb") as output:
        shutil.copyfileobj(source, output)


def restore_fixtures(archive, members, side, directory):
    prefix = f"{side}/replicas/"
    for name in members:
        if name.startswith(prefix) and name.removeprefix(prefix).split("/", 1)[0] not in NODES:
            raise ValueError(f"unexpected fixture member {name}")
    replicas = {}
    for node in NODES:
        node_prefix = prefix + node + "/"
        names = {name.removeprefix(node_prefix) for name in members if name.startswith(node_prefix)}
        top = {name for name in names if "/" not in name}
        if not REPLICA_REQUIRED <= top or top - REPLICA_REQUIRED - REPLICA_OPTIONAL:
            raise ValueError(f"{side}/{node} must contain only v1 replica files")
        if not members[node_prefix + "snapshots"].isdir():
            raise ValueError(f"{side}/{node}/snapshots must be a directory")

        replica = directory / node
        (replica / "snapshots").mkdir(parents=True)
        fingerprints = {}
        for name in sorted(names - {"snapshots"}):
            if name not in top and not (
                name.startswith("snapshots/") and SNAPSHOT_NAME.fullmatch(name.removeprefix("snapshots/"))
            ):
                raise ValueError(f"unexpected fixture member {node_prefix + name}")
            file = replica / name
            copy_member(archive, members[node_prefix + name], file)
            fingerprints[name] = digest(file)
        replicas[node] = fingerprints
    return replicas


def assert_available(base):
    for port in range(base, base + 6):
        with socket.socket() as listener:
            listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            listener.bind(("127.0.0.1", port))


def control(port, command):
    with socket.create_connection(("127.0.0.1", port), timeout=0.5) as stream:
        stream.sendall((command + "\n").encode())
        with stream.makefile("rb") as reader:
            return reader.readline(1024).decode().rstrip("\r\n")


def wait_for_status(process, port, node):
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline and process.poll() is None:
        try:
            status = control(port, "status")
        except OSError:
            time.sleep(0.1)
            continue
        if STATUS.fullmatch(status):
            return status
        raise ValueError(f"{node} did not return a valid status: {status!r}")
    raise ValueError(f"{node} never reached status (exit code {process.poll()})")


def probe_replica(binary, probe_root, node, base, logs):
    node_id = int(node.removeprefix("node-"))
    port = base + node_id + 2
    log = logs / f"{node}.log"
    assert_available(base)
    with log.open("xb") as output:
        process = subprocess.Popen(
            [binary, "serve", probe_root, str(node_id), str(base)],
            stdout=output,
            stderr=subprocess.STDOUT,
        )
        try:
            status = wait_for_status(process, port, node)
            if control(port, "stop") != "OK stop" or process.wait(timeout=8) != 0:
                raise ValueError(f"{node} did not stop cleanly")
        finally:
            if process.poll() is None:
                process.kill()
                process.wait(timeout=5)
    print(f"Published baseline {node} opened and stopped: {status}", flush=True)
    return {"status": status, "exit_code": process.returncode}


def probe_fixtures(binary, staging, cluster_id, args):
    logs = args.evidence.parent / "published-baseline-logs"
    logs.mkdir()
    probe_root = staging / "probe"
    probe_root.mkdir()
    tls = probe_root / "tls"
    with (logs / "tls.log").open("xb") as output:
        subprocess.run(
            [args.tls_script.resolve(), tls],
            stdout=output,
            stderr=subprocess.STDOUT,
            check=True,
            timeout=30,
        )
    (tls / "cluster-id").write_bytes(cluster_id)
    results = {}
    for node in NODES:
        replica = probe_root / node
        (staging / node).replace(replica)
        results[node] = probe_replica(binary, probe_root, node, args.probe_base_port, logs)
        shutil.rmtree(replica)
    return results


def prepare_bundle(args, staging, manifest):
    bundle_sha = verify_checksum(args.bundle, args.checksums)
    with tarfile.open(args.bundle, "r:gz") as archive:
        members = {}
        for member in archive:
            if member.name in members:
                raise ValueError(f"duplicate archive member: {member.name}")
            members[member.name] = member
        matching_sides = []
        for side in SIDES:
            path = f"{side}/manifest.json"
            archived_manifest = verify_manifest(json.loads(read_small(archive, members[path])), path)
            if archived_manifest == manifest:
                matching_sides.append(side)
        if len(matching_sides) != 1:
            raise ValueError("bundle must contain exactly one side matching the full baseline manifest")
        side, = matching_sides

        cluster_id = read_small(archive, members["qualification/cluster-id"])
        if not re.fullmatch(rb"[0-9a-f]{32}\n?", cluster_id):
            raise ValueError("invalid published fixture cluster ID")
        original_receipt = read_small(archive, members[f"{side}/receipt.json"])
        receipt = json.loads(original_receipt)
        if not isinstance(receipt, dict) or (
            any(type(receipt.get(field)) is not int or receipt[field] != manifest[field]
                for field in FORMAT_FIELDS)
            or receipt.get("variant") != side
            or receipt.get("revisions") != manifest["revisions"]
            or receipt.get("binary") != "rafter-starter"
        ):
            raise ValueError("published build receipt does not match its manifest")

        binary = staging / "rafter-starter"
        lockfile = staging / "Cargo.lock"
        copy_member(archive, members[f"{side}/rafter-starter"], binary)
        copy_member(archive, members[f"{side}/Cargo.lock"], lockfile)
        binary_sha = digest(binary)
        lockfile_sha = digest(lockfile)
        if receipt.get("binary_sha256") != binary_sha or receipt.get("lockfile_sha256") != lockfile_sha:
            raise ValueError("published build receipt disagrees with its binary or lockfile")
        binary.chmod(0o700)
        replicas = restore_fixtures(archive, members, side, staging)

    evidence = {
        "schema": 1,
        "source_repo": args.source_repo,
        "source_tag": args.source_tag,
        "source_side": side,
        "bundle_sha256": bundle_sha,
        "binary_sha256": binary_sha,
        "lockfile_sha256": lockfile_sha,
        "receipt_sha256": hashlib.sha256(original_receipt).hexdigest(),
        "manifest": manifest,
        "cluster_id": cluster_id.decode().strip(),
        "replicas": replicas,
        "startup_probes": probe_fixtures(binary, staging, cluster_id, args) if args.tls_script else {},
    }
    # The harness expects a local baseline slot even when that binary was the previously published candidate.
    receipt["variant"] = "baseline"
    (staging / "receipt.json").write_text(json.dumps(receipt, indent=2) + "\n")
    return evidence


def install(args):
    manifest = verify_manifest(json.loads(args.manifest.read_text()), args.manifest)
    args.build_root.mkdir(parents=True, exist_ok=True)
    args.evidence.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix=".published-baseline-", dir=args.build_root) as temp:
        staging = Path(temp)
        evidence = prepare_bundle(args, staging, manifest)
        lockfile = args.build_root / "sources" / "rafter-starter" / "Cargo.lock"
        lockfile.parent.mkdir(parents=True, exist_ok=True)
        (staging / "Cargo.lock").replace(lockfile)
        (staging / "rafter-starter").replace(args.build_root / "rafter-starter")
        (staging / "receipt.json").replace(args.build_root / "receipt.json")
    args.evidence.write_text(json.dumps(evidence, indent=2) + "\n")
    print(
        f"Using {args.source_repo}@{args.source_tag} {evidence['source_side']} binary "
        f"SHA-256 {evidence['binary_sha256']}",
        flush=True,
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", required=True, type=Path)
    parser.add_argument("--bundle", required=True, type=Path)
    parser.add_argument("--checksums", required=True, type=Path)
    parser.add_argument("--build-root", required=True, type=Path)
    parser.add_argument("--evidence", required=True, type=Path)
    parser.add_argument("--source-repo", required=True)
    parser.add_argument("--source-tag", required=True)
    parser.add_argument("--tls-script", type=Path, help="open each archived replica with local synthetic TLS")
    parser.add_argument("--probe-base-port", type=int, default=7400)
    args = parser.parse_args()
    args.build_root = args.build_root.resolve()
    if not 1024 <= args.probe_base_port <= 65530:
        parser.error("--probe-base-port must be between 1024 and 65530")
    try:
        install(args)
    except (KeyError, OSError, ValueError, tarfile.TarError, subprocess.SubprocessError) as error:
        parser.exit(1, f"published baseline: {error}\n")


if __name__ == "__main__":
    main()
