#!/usr/bin/env python3
"""Package the closed kit file set and generate its signable release manifest."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import runpy
import shutil
import tarfile


kit = runpy.run_path(str(Path(__file__).with_name("check-install-kit.py")))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tag", required=True)
    parser.add_argument("--digest", required=True)
    parser.add_argument("--sbom", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    args = parser.parse_args()
    root = kit["ROOT"]
    output = args.output_dir
    try:
        kit["require"](re.fullmatch(kit["TAG"], args.tag) and re.fullmatch(r"sha256:[0-9a-f]{64}", args.digest),
                       "The release tag or gateway digest is invalid.")
        kit["check"](root)
        images = {role: os.environ.get(role.upper() + "_IMAGE", "") for role in kit["IMAGE_KEYS"] - {"gateway"}}
        images["gateway"] = kit["GATEWAY_REPO"] + "@" + args.digest
        output.mkdir(parents=True, exist_ok=True)
        staged = output / "kit"
        staged.mkdir()
        for name in kit["FILES"]:
            destination = staged / name
            destination.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(kit["regular_file"](root, name), destination)
        shutil.copyfile(args.sbom, staged / kit["SBOM"])
        files = {name: hashlib.sha256((staged / name).read_bytes()).hexdigest() for name in (*kit["FILES"], kit["SBOM"])}
        archive = output / kit["KIT_ARCHIVE"]
        with tarfile.open(archive, "x:gz") as package:
            for name in sorted(files):
                package.add(staged / name, arcname=name, recursive=False)
        manifest = {
            "schema_version": 2, "kit_version": args.tag[1:], "gateway_version": args.tag[1:],
            "images": images, "files": files, "links": kit["release_links"](args.tag, images["gateway"]),
            "profiles": sorted(os.environ.get("KIT_PROFILES", "").split()),
            "compatibility": json.loads(os.environ.get("KIT_COMPATIBILITY", "{}")),
            "archive_sha256": hashlib.sha256(archive.read_bytes()).hexdigest(),
        }
        kit["validate_manifest"](manifest, args.tag, staged)
        with (output / "kit-manifest.json").open("x") as signed_payload:
            json.dump(manifest, signed_payload, indent=2, sort_keys=True)
            signed_payload.write("\n")
    except kit["ContractError"] as error:
        parser.exit(1, str(error) + "\n")
    except (OSError, ValueError):
        parser.exit(1, "The release kit could not be packaged. Check its inputs and use a fresh output directory.\n")


if __name__ == "__main__":
    main()
