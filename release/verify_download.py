"""Verify a downloaded parser and the Internet-zone policy with a synthetic plugin."""

import argparse
import ctypes
from hashlib import sha256
from io import BytesIO
import json
import os
from pathlib import Path, PurePosixPath
import shutil
import struct
import subprocess
from tempfile import TemporaryDirectory
from zipfile import ZipFile

from verify_boundary import verify as verify_boundary
from verify_boundary import compile_managed_fixture, grant_standard_user_read

SOURCE = Path(__file__).resolve().parents[1]


def extract_download(archive, work):
    download = work / "download.zip"
    contents = archive.read_bytes()
    download.write_bytes(contents)
    Path(str(download) + ":Zone.Identifier").write_bytes(b"[ZoneTransfer]\r\nZoneId=3\r\n")
    destination = work / "extracted"
    destination.mkdir()
    with ZipFile(BytesIO(contents)) as zipped:
        for name in zipped.namelist():
            path = PurePosixPath(name)
            if (not path.parts or path.is_absolute() or ".." in path.parts or "\\" in name or ":" in name
                    or any(part.endswith((" ", ".")) for part in path.parts)):
                raise ValueError(f"Invalid archive path: {name}")
        files = [entry for entry in zipped.infolist() if not entry.is_dir()]
        environment = dict(os.environ, AZUR_TEST_ZIP=str(download), AZUR_TEST_OUT=str(destination),
                           AZUR_TEST_FILES=str(len(files)))
        command = """
$ErrorActionPreference = 'Stop'
$shell = New-Object -ComObject Shell.Application
$source = $shell.NameSpace($env:AZUR_TEST_ZIP)
$target = $shell.NameSpace($env:AZUR_TEST_OUT)
$target.CopyHere($source.Items(), 1556)
$deadline = [DateTime]::UtcNow.AddSeconds(30)
while (@(Get-ChildItem -LiteralPath $env:AZUR_TEST_OUT -File -Recurse).Count -lt [int]$env:AZUR_TEST_FILES) {
    if ([DateTime]::UtcNow -gt $deadline) { throw 'Windows Shell extraction timed out.' }
    Start-Sleep -Milliseconds 150
}
"""
        powershell = Path(os.environ["SystemRoot"]) / "System32/WindowsPowerShell/v1.0/powershell.exe"
        subprocess.run([str(powershell), "-NoProfile", "-NonInteractive", "-STA", "-Command", command],
                       env=environment, check=True, timeout=45)
        for entry in files:
            extracted = destination / entry.filename
            expected = zipped.read(entry)
            if extracted.read_bytes() != expected:
                raise RuntimeError(f"Shell extraction differs for {entry.filename}")
    return destination


def verify(archive, *, boundary=False, require_elevated=False):
    elevated = bool(ctypes.windll.shell32.IsUserAnAdmin())
    if require_elevated and not elevated:
        raise SystemExit("Run this check from an elevated x64 developer shell with UAC enabled.")
    with TemporaryDirectory(prefix="AzurParserDownload-") as directory:
        work = Path(directory)
        dist = extract_download(archive, work)
        for name in ("AzurCapture.dll", "AzurCaptureInjector.exe"):
            if not (dist / name).is_file():
                raise RuntimeError(f"The Windows ZIP must ship the live-capture provider: {name} is missing.")
        if elevated:
            grant_standard_user_read(work)
        sample = work / "sample.capture"
        sample.write_bytes(struct.pack("<IHBBQQII", 34, 1, 1, 1, 1, 1, 503, 0) + bytes.fromhex("2007"))
        parser = dist / "AzurPromilia_PacketParser.exe"
        environment = os.environ.copy()
        csc = Path(os.environ["WINDIR"]) / "Microsoft.NET/Framework64/v4.0.30319/csc.exe"

        def replay(capture, *arguments):
            return subprocess.run([str(parser), "--replay", str(capture), *arguments], cwd=work, env=environment,
                                  capture_output=True, timeout=30)

        raw = replay(sample)
        if raw.returncode or json.loads(raw.stdout)["fields"] != {"ping": 7}:
            raise RuntimeError("Packaged replay failed: " + raw.stderr.decode(errors="replace"))
        zone = Path(str(parser) + ":Zone.Identifier").read_bytes()
        if b"ZoneId=3" not in zone.splitlines():
            raise RuntimeError("The extracted parser did not inherit the Internet-zone mark.")
        if boundary or require_elevated:
            verify_boundary(dist, require_elevated=require_elevated)

        fixture = work / "empty.capture"
        fixture.touch()
        bundled = dist / "plugins" / "BoundaryModel.dll"
        bundled.parent.mkdir()
        compile_managed_fixture(bundled)
        Path(str(bundled) + ":Zone.Identifier").write_bytes(zone)
        digest = sha256(bundled.read_bytes()).hexdigest()
        (dist / "bundled-plugins.sha256").write_text(f"{digest}  {bundled.name}\n", encoding="ascii")
        if elevated:
            grant_standard_user_read(work)
        loaded = replay(fixture, "--plugin", bundled.stem)
        if loaded.returncode or b"Plugin loaded: BoundaryModel" not in loaded.stderr:
            raise RuntimeError("The verified marked plugin failed: " + loaded.stderr.decode(errors="replace"))

        external = work / bundled.name
        shutil.copyfile(bundled, external)
        external_zone = Path(str(external) + ":Zone.Identifier")
        external_zone.write_bytes(zone)
        other_stream = Path(str(external) + ":UnrelatedMetadata")
        other_stream.write_bytes(b"keep this stream")
        if elevated:
            grant_standard_user_read(work)
        probe = work / "PluginDownloadMarkTest.exe"
        subprocess.run([str(csc), "/nologo", "/platform:x64", "/warnaserror+", "/out:" + str(probe),
                        str(SOURCE / "desktop/PluginDownloadMark.cs"),
                        str(SOURCE / "tests/PluginDownloadMarkTest.cs")], cwd=work, check=True)
        subprocess.run([str(probe), str(external), "inspect"], cwd=work, check=True, timeout=10)
        if external_zone.read_bytes() != zone:
            raise RuntimeError("Inspecting the selected DLL must leave its download mark intact.")
        rejected = replay(fixture, "--plugin", str(external))
        if rejected.returncode != 1 or b"0x80131515" not in rejected.stderr:
            raise RuntimeError("The bundled digest must apply only to the installed plugin path.")
        with bundled.open("ab") as modified:
            modified.write(b"\x00")
        rejected = replay(fixture, "--plugin", bundled.stem)
        if rejected.returncode != 1 or b"0x80131515" not in rejected.stderr:
            raise RuntimeError("Expected a marked, modified DLL to be rejected with the loader cause.")

        subprocess.run([str(probe), str(external), "unblock"], cwd=work, check=True, timeout=10)
        try:
            external_zone.read_bytes()
        except FileNotFoundError:
            pass
        else:
            raise RuntimeError("The DLL still has its download mark after unblocking.")
        if sha256(external.read_bytes()).hexdigest() != digest:
            raise RuntimeError("Unblocking must leave the DLL bytes intact.")
        if other_stream.read_bytes() != b"keep this stream":
            raise RuntimeError("Unblocking must preserve other streams on the DLL.")
        if Path(str(bundled) + ":Zone.Identifier").read_bytes() != zone:
            raise RuntimeError("Unblocking must preserve the mark on other DLLs.")
        loaded = replay(fixture, "--plugin", str(external))
        if loaded.returncode or b"Plugin loaded:" not in loaded.stderr:
            raise RuntimeError("The external plugin failed after unblocking: " + loaded.stderr.decode(errors="replace"))
        print("Windows Shell download: replay, marked-plugin policy, and unblocking the selected DLL passed.")


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("archive", type=Path)
    cli.add_argument("--with-boundary", action="store_true", help="also run the compiled publisher and plugin fixtures")
    cli.add_argument("--require-elevated", action="store_true", help="also require the elevated-to-standard UAC check")
    args = cli.parse_args()
    verify(args.archive.resolve(), boundary=args.with_boundary, require_elevated=args.require_elevated)
