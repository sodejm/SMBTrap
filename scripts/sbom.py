#!/usr/bin/env python3
"""Generate or check the SMBTrap source SBOM without importing the application."""

import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import sys


ROOT = Path(__file__).resolve().parents[1]
SBOM = "sbom.cdx.json"
SOURCE_FILES = {
    "LICENSE",
    "README.md",
    "external_project_modules/mitmproxy/smbtrap-mitmproxy-inline.py",
    "smbtrap/quickcrack.py",
    "smbtrap/redirect_server.py",
    "smbtrap/smb.conf",
    "smbtrap/smbtrap2.py",
}
REPOSITORY_TOOLING = {
    ".github/workflows/sbom.yml",
    ".gitignore",
    SBOM,
    "scripts/sbom.py",
    "scripts/test_sbom.py",
}
ROOT_REF = "application:smbtrap"
PYTHON_PACKAGES = (
    ("bitarray", "required", "Imported by smbtrap/quickcrack.py."),
    ("impacket", "required", "Imported by smbtrap/smbtrap2.py."),
    ("mitmproxy", "optional", "The optional inline integration imports libmproxy."),
    ("netlib", "optional", "Imported by the optional legacy mitmproxy integration."),
    ("tornado", "required", "Imported by smbtrap/redirect_server.py."),
)


def git(*args):
    return subprocess.check_output(["git", *args], cwd=ROOT)


def indexed_blobs():
    blobs = {}
    for entry in git("ls-files", "--stage", "-z").split(b"\0"):
        if not entry:
            continue
        header, file_path = entry.split(b"\t", 1)
        mode, oid, stage = header.decode("ascii").split()
        name = file_path.decode("utf-8")
        if mode not in {"100644", "100755"} or stage != "0":
            raise ValueError(f"Expected a regular, resolved Git index entry for {name!r}.")
        blobs[name] = oid

    unknown = blobs.keys() - SOURCE_FILES - REPOSITORY_TOOLING
    if unknown:
        raise ValueError(f"Review and classify new tracked paths for the SBOM: {sorted(unknown)}")
    missing = SOURCE_FILES - blobs.keys()
    if missing:
        raise ValueError(f"Review missing SBOM source paths: {sorted(missing)}")
    return blobs


def source_component(name, oid):
    content = git("cat-file", "blob", oid)
    return {
        "type": "file",
        "bom-ref": f"file:{name}",
        "name": name,
        "hashes": [{"alg": "SHA-256", "content": hashlib.sha256(content).hexdigest()}],
    }


def dependency_components():
    packages = [
        {
            "type": "library",
            "bom-ref": f"pkg:pypi/{name}",
            "purl": f"pkg:pypi/{name}",
            "name": name,
            "scope": scope,
            "description": description,
        }
        for name, scope, description in PYTHON_PACKAGES
    ]
    packages.extend((
        {
            "type": "platform",
            "bom-ref": "runtime:python",
            "name": "Python",
            "scope": "required",
            "description": "The README specifies the Python 2.7 series.",
        },
        {
            "type": "library",
            "bom-ref": "import:Crypto",
            "name": "Crypto",
            "scope": "required",
            "description": (
                "smbtrap/quickcrack.py imports Crypto.Cipher. "
                "The Python distribution providing this namespace is unspecified."
            ),
        },
    ))
    return sorted(packages, key=lambda item: item["bom-ref"])


def render_sbom(blobs):
    components = dependency_components()
    bom = {
        "$schema": "http://cyclonedx.org/schema/bom-1.6.schema.json",
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "version": 1,
        "metadata": {
            "component": {
                "type": "application",
                "bom-ref": ROOT_REF,
                "name": "SMBTrap",
                "licenses": [{"license": {"id": "MIT"}}],
                "components": [
                    source_component(name, blobs[name]) for name in sorted(SOURCE_FILES)
                ],
            },
        },
        "components": components,
        "dependencies": [{
            "ref": ROOT_REF,
            "dependsOn": [component["bom-ref"] for component in components],
        }],
        "compositions": [{"aggregate": "incomplete", "assemblies": [ROOT_REF]}],
    }
    return (json.dumps(bom, indent=2, sort_keys=True) + "\n").encode("utf-8")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="check the staged and local SBOM")
    args = parser.parse_args()
    try:
        blobs = indexed_blobs()
        expected = render_sbom(blobs)
        output = ROOT / SBOM
        if args.check:
            if SBOM not in blobs or not output.is_file() or output.is_symlink():
                raise ValueError(f"Missing regular, tracked {SBOM}. Generate and stage it.")
            staged = git("cat-file", "blob", blobs[SBOM])
            if staged != expected or output.read_bytes() != expected:
                raise ValueError(f"Stale {SBOM}. Run python3 scripts/sbom.py and stage the result.")
            print(f"{SBOM} matches the Git index.")
        else:
            if output.is_symlink():
                raise ValueError(f"Expected a regular file at {SBOM}.")
            output.write_bytes(expected)
            print(f"Updated {SBOM}.")
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        print(error, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
