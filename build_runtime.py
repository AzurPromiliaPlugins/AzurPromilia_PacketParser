"""Assemble the Windows runtime from the two hash-pinned upstream binary archives."""

import argparse
from hashlib import sha256
import json
import os
from pathlib import Path, PurePosixPath
import shutil
from tempfile import NamedTemporaryFile
from urllib.request import urlopen
from zipfile import ZipFile

PROJECT = Path(__file__).resolve().parent
PYTHON_FILES = (
    "python314.dll", "python3.dll", "python314.zip", "vcruntime140.dll", "vcruntime140_1.dll",
    "_ctypes.pyd", "_decimal.pyd", "_queue.pyd", "_socket.pyd", "_uuid.pyd",
    "libffi-8.dll", "select.pyd", "unicodedata.pyd",
)
PARSER_MODULES = (
    "analyze_capture.py", "hook_source.py", "managed_plugin.py", "packet_parser.py",
    "packet_routes.py", "plugin_host.py", "plugin_bridge.py", "plugin_worker.py",
)


def verified_archive(component, cache):
    url = component["url"]
    destination = cache / url.rsplit("/", 1)[-1]
    expected = component["sha256"]
    if destination.is_file() and sha256(destination.read_bytes()).hexdigest() == expected:
        return destination
    cache.mkdir(parents=True, exist_ok=True)
    temporary = None
    try:
        with NamedTemporaryFile(dir=cache, delete=False) as output:
            temporary = Path(output.name)
            with urlopen(url, timeout=60) as source:
                shutil.copyfileobj(source, output)
        if sha256(temporary.read_bytes()).hexdigest() != expected:
            raise ValueError(f"SHA-256 mismatch for {destination.name}")
        os.replace(temporary, destination)
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)
    return destination


def build_runtime(output, cache):
    pins = json.loads((PROJECT / "runtime-lock.json").read_text(encoding="utf-8"))
    expected = "protobuf==" + pins["protobuf"]["version"]
    if (PROJECT / "requirements.txt").read_text(encoding="ascii").strip() != expected:
        raise ValueError("requirements.txt and runtime-lock.json disagree on the Protobuf version.")
    output.mkdir(exist_ok=False, parents=True)
    with ZipFile(verified_archive(pins["cpython"], cache)) as archive:
        for name in PYTHON_FILES:
            (output / name).write_bytes(archive.read(name))
        (output / "Python-LICENSE.txt").write_bytes(archive.read("LICENSE.txt"))
    (output / "python314._pth").write_bytes(b".\npython314.zip\n")
    (output / "python-runtime.txt").write_bytes(b"python314.dll\n")

    with ZipFile(verified_archive(pins["protobuf"], cache)) as archive:
        for name in archive.namelist():
            if not (name.startswith("google/protobuf/") and name.endswith(".py")):
                continue
            parts = PurePosixPath(name).parts
            if ".." in parts or "\\" in name or ":" in name:
                raise ValueError(f"Invalid wheel path {name}")
            target = output.joinpath(*parts)
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(archive.read(name))
        upb = output / "google" / "_upb"
        upb.mkdir()
        (upb / "_message.pyd").write_bytes(archive.read("google/_upb/_message.pyd"))
        notice = f"protobuf-{pins['protobuf']['version']}.dist-info/LICENSE"
        (output / "Protobuf-LICENSE.txt").write_bytes(archive.read(notice))
    for name in PARSER_MODULES:
        shutil.copyfile(PROJECT / name, output / name)
    protocol = PROJECT / "protocol"
    (output / "protocol").mkdir()
    for name in ("azur_promilia.pb", "message-id-map.csv"):
        shutil.copyfile(protocol / name, output / "protocol" / name)


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("output", type=Path)
    cli.add_argument("--cache", type=Path, default=Path(os.environ.get(
        "AZUR_RELEASE_CACHE", PROJECT / "LocalArtifacts" / "scratch" / "release-dependencies")))
    args = cli.parse_args()
    build_runtime(args.output, args.cache)
