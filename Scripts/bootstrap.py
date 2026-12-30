#!/usr/bin/env python3
"""Fetch an immutable dependency. Never reset or overwrite an existing checkout."""
import io
import json
import hashlib
import shutil
import subprocess
import sys
import urllib.request
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def run(*args, cwd=ROOT):
    return subprocess.run(args, cwd=cwd, check=True, text=True, capture_output=True).stdout.strip()


def prepare_probe_patch(destination, dependency):
    patch = dependency.get("probePatch")
    changed = set(run("git", "diff", "HEAD", "--name-only", cwd=destination).splitlines())
    if not patch:
        if changed:
            raise RuntimeError("Dependency contains edits. No automatic overwrite.")
        return
    patch_path = ROOT / patch["path"]
    if hashlib.sha256(patch_path.read_bytes()).hexdigest() != patch["sha256"]:
        raise RuntimeError("Probe patch checksum differs. No automatic overwrite.")
    expected = set(patch["files"])
    def matches(which):
        return all(hashlib.sha256((destination / name).read_bytes()).hexdigest() == hashes[which]
                   for name, hashes in patch["files"].items())
    if changed:
        if changed != expected or not matches("after"):
            raise RuntimeError("Dependency has edits outside the exact pinned probe patch.")
        return
    if not matches("before"):
        raise RuntimeError("Probe patch source hashes differ.")
    run("git", "apply", "--check", str(patch_path), cwd=destination)
    run("git", "apply", str(patch_path), cwd=destination)
    if not matches("after"):
        raise RuntimeError("Probe patch result hashes differ.")


def prepare_xcframework(destination, spec, fetcher=None):
    marker = destination / ".sha256"
    if (destination / "Info.plist").is_file() and marker.is_file():
        if marker.read_text(encoding="utf-8").strip() == spec["sha256"]:
            return
    if destination.exists():
        shutil.rmtree(destination)
    if fetcher is None:
        with urllib.request.urlopen(spec["url"], timeout=60) as resp:
            archive_bytes = resp.read()
    else:
        archive_bytes = fetcher(spec["url"])
    actual = hashlib.sha256(archive_bytes).hexdigest()
    if actual != spec["sha256"]:
        raise RuntimeError(f"XCFramework checksum differs: expected {spec['sha256']}, got {actual}")
    staging = destination.parent / (destination.name + ".staging")
    if staging.exists():
        shutil.rmtree(staging)
    staging.mkdir(parents=True, exist_ok=True)
    try:
        staging_resolved = staging.resolve()
        with zipfile.ZipFile(io.BytesIO(archive_bytes)) as zf:
            for member in zf.infolist():
                target = (staging / member.filename).resolve()
                if staging_resolved not in target.parents and target != staging_resolved:
                    raise RuntimeError(f"Unsafe path in archive: {member.filename}")
            zf.extractall(staging)
        extracted = staging / destination.name
        if not (extracted / "Info.plist").is_file():
            raise RuntimeError(f"Archive did not contain {destination.name}/Info.plist")
        (extracted / ".sha256").write_text(spec["sha256"] + "\n", encoding="utf-8")
        extracted.rename(destination)
    finally:
        if staging.exists():
            shutil.rmtree(staging)


def main():
    dependencies = json.loads((ROOT / "dependencies.json").read_text())
    dependency = dependencies["deviceHub"]
    destination = ROOT / ".build" / "devicehub"
    destination.parent.mkdir(exist_ok=True)
    if "hevSocks5Tunnel" in dependencies:
        prepare_xcframework(
            ROOT / ".build" / "HevSocks5Tunnel.xcframework",
            dependencies["hevSocks5Tunnel"],
        )
    if not destination.exists():
        run("git", "clone", "--no-checkout", "--filter=blob:none", dependency["repository"], str(destination))
        run("git", "checkout", "--detach", dependency["revision"], cwd=destination)
    if run("git", "rev-parse", "HEAD", cwd=destination) != dependency["revision"]:
        raise RuntimeError("Dependency revision differs. Preserve your checkout and investigate; no automatic reset.")
    prepare_probe_patch(destination, dependency)
    # Upstream verifies both the patch checksum and the resulting source tree.
    # Run on macOS/Linux: that tree digest includes POSIX executable bits.
    if sys.platform == "win32":
        print("Source fetched. Run this script in WSL or macOS to prepare the patched Rust dependency.")
        return
    subprocess.run([sys.executable, str(destination / "BuildSupport/bootstrap_idevice.py")], check=True)
    print("Pinned native transport prepared.")


if __name__ == "__main__":
    try:
        main()
    except (RuntimeError, subprocess.CalledProcessError) as error:
        print(f"Bootstrap failed: {error}", file=sys.stderr)
        sys.exit(1)
