#!/usr/bin/env python3
"""Verify the tag-bound Sigstore bundle, manifest, archive and kit checksums."""
import argparse
import hashlib
from pathlib import Path
import runpy


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", type=Path, required=True)
    parser.add_argument("--bundle", type=Path, required=True)
    parser.add_argument("--release-tag", required=True)
    parser.add_argument("--archive", type=Path)
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[1])
    args = parser.parse_args()
    kit = runpy.run_path(str(Path(__file__).with_name("check-install-kit.py")))
    try:
        release = kit["verified_release"](args.manifest, args.bundle, args.release_tag, args.root)
        if args.archive:
            kit["require"](hashlib.sha256(args.archive.read_bytes()).hexdigest() == release["archive_sha256"],
                           "The archive does not match the signed release.")
        kit["check"](args.root)
    except kit["ContractError"] as error:
        parser.exit(1, str(error) + "\n")
    except (OSError, ValueError, TypeError):
        parser.exit(1, "The release kit could not be verified. Obtain the complete signed kit.\n")
    print("Signed installation kit verified for " + args.release_tag)


if __name__ == "__main__":
    main()
