#!/usr/bin/env python3
"""Writes the two sample plugins of the image smoke test into the directory given: a clean plugin and one that
holds the EICAR test file. EICAR is built from pieces so this file is not flagged by antivirus software."""
import io
import json
import sys
import tarfile
from pathlib import Path

EICAR = "".join(["X5O!P%@AP[4\\PZX54(P^)7CC)7}", "$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!", "$H+H*"])
MANIFEST = {
    "name": "smoke",
    "version": "1.0.0",
    "description": "A plugin for the scanner smoke test",
    "runtime": "process",
    "command": "node",
    "args": ["plugin.mjs"],
    "permissions": {"network": False, "secrets": False, "env": []},
    "nodes": [{"kind": "smoke.hello", "title": "Hello", "description": "Says hello"}],
}
SOURCE = "export function run(input) {\n  return { greeting: `hello ${input.name}` };\n}\n"


def archive(path: Path, extra: dict) -> None:
    files = {"graphrt-plugin.json": json.dumps(MANIFEST) + "\n", "plugin.mjs": SOURCE, **extra}
    with tarfile.open(path, "w:gz") as tar:
        directory = tarfile.TarInfo("smoke")
        directory.type = tarfile.DIRTYPE
        directory.mode = 0o755
        tar.addfile(directory)
        for name, text in files.items():
            data = text.encode()
            info = tarfile.TarInfo(f"smoke/{name}")
            info.size = len(data)
            info.mode = 0o644
            tar.addfile(info, io.BytesIO(data))


out = Path(sys.argv[1])
out.mkdir(parents=True, exist_ok=True)
archive(out / "clean.tar.gz", {})
archive(out / "eicar.tar.gz", {"data.txt": EICAR})
