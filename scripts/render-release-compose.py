#!/usr/bin/env python3
"""Render the digest-pinned standalone Compose or one verified kit profile."""
from pathlib import Path
import re
import runpy
import sys


if __name__ == "__main__":
    if sys.argv[1:2] == ["--kit"]:
        checker = runpy.run_path(str(Path(__file__).with_name("check-install-kit.py")))
        sys.exit(checker["main"]([*sys.argv[2:], "--compose-action", "render"]))
    if len(sys.argv) != 3 or not re.fullmatch(r"sha256:[0-9a-f]{64}", sys.argv[1]):
        sys.exit("usage: render-release-compose.py sha256:<digest> output-path")
    source = Path(__file__).resolve().parents[1].joinpath("compose.yaml").read_text()
    old = "    build: .\n"
    if source.count(old) != 1:
        sys.exit("expected exactly one build: . line")
    output = Path(sys.argv[2])
    output.parent.mkdir(parents=True, exist_ok=True)
    replacement = (f"    image: ghcr.io/aidotmarket/aim-gateway@{sys.argv[1]}\n"
                   f"    environment:\n      AIM_GATEWAY_IMAGE_DIGEST: {sys.argv[1]}\n")
    output.write_text(source.replace(old, replacement))
