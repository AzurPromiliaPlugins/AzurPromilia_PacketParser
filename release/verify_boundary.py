"""Exercise parser-owned publisher startup and both plugin ABIs using an offline fixture."""

import argparse
import ctypes
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
from tempfile import TemporaryDirectory


ROOT = Path(__file__).resolve().parents[1]
TESTS = ROOT / "tests"


def grant_standard_user_read(directory):
    # Files created by an elevated test belong to an administrator. The standard-user
    # plugin worker still has to read them, as it would read a user-extracted ZIP.
    icacls = Path(os.environ["SystemRoot"]) / "System32/icacls.exe"
    subprocess.run([str(icacls), str(directory), "/grant", "*S-1-5-32-545:(OI)(CI)RX", "/T", "/Q"],
                   stdout=subprocess.DEVNULL, check=True)


def compile_managed_fixture(destination):
    csc = Path(os.environ["WINDIR"]) / "Microsoft.NET/Framework64/v4.0.30319/csc.exe"
    subprocess.run([str(csc), "/nologo", "/target:library", "/platform:x64", "/warnaserror+",
                    "/reference:System.Web.Extensions.dll", "/out:" + str(destination),
                    "/resource:" + str(TESTS / "boundary_model.py") + ",model.py",
                    str(TESTS / "BoundaryPlugin.cs")], cwd=destination.parent, check=True)


def verify(distribution, *, require_elevated=False):
    elevated = int(bool(ctypes.windll.shell32.IsUserAnAdmin()))
    if require_elevated and not elevated:
        raise SystemExit("Run this check from an elevated x64 developer shell with UAC enabled.")
    compiler = shutil.which("cl.exe")
    if not compiler:
        raise SystemExit("Run this check from an x64 Visual Studio developer shell.")
    with TemporaryDirectory(prefix="AzurParserVerify-") as directory:
        work = Path(directory)
        # Exercise only a disposable public runtime and our own synthetic provider.
        install = work / "parser"
        install.mkdir()
        parser = install / "AzurPromilia_PacketParser.exe"
        for name in (parser.name, "AzurPacketPluginHost.exe"):
            shutil.copyfile(distribution / name, install / name)
        shutil.copytree(distribution / "_runtime", install / "_runtime", copy_function=shutil.copyfile)
        native, managed = work / "Fixture.dll", work / "BoundaryModel.dll"
        failing = work / "FailingFixture.dll"
        for plugin, flags in ((native, []), (failing, ["/DFIXTURE_FAIL_EVENT"])):
            subprocess.run([compiler, "/nologo", "/LD", "/MT", "/W4", "/WX", *flags,
                            str(TESTS / "boundary_fixture.cpp"), "/link", "/OUT:" + str(plugin), "advapi32.lib"],
                           cwd=work, check=True)
        compile_managed_fixture(managed)
        csc = Path(os.environ["WINDIR"]) / "Microsoft.NET/Framework64/v4.0.30319/csc.exe"
        subprocess.run([str(csc), "/nologo", "/platform:x64", "/warnaserror+",
                        "/out:" + str(install / "AzurCaptureInjector.exe"), str(TESTS / "BoundaryPublisher.cs")],
                       cwd=work, check=True)
        (install / "AzurCapture.dll").touch()  # The synthetic publisher does not load this marker.
        (install / "fixture-publisher.pid").touch()
        if elevated:
            grant_standard_user_read(work)
        environment = dict(os.environ, AZUR_PROMILIA_LANGUAGE="en")
        live_options = ["--watch-timeout", "2"]
        source = live_options
        if not elevated:
            denied = subprocess.run([str(parser), *live_options, "--plugin", str(native), "--diagnostic-capture-dir", str(work)],
                                    env=environment, cwd=work, capture_output=True, timeout=10)
            if (denied.returncode != 740 or b"requires administrator access" not in denied.stderr or denied.stdout
                    or (install / "fixture-publisher.pid").stat().st_size or list(work.glob("diagnostic-*.capture"))):
                raise RuntimeError("Standard-user capture must stop before starting a publisher, plugins or recording.")
            sample = work / "sample.capture"
            sample.write_bytes(b"".join(struct.pack("<IHBBQQII", 34, 1, 1, 2, n, os.getpid(), 503, 0) + b"\x08\x07"
                                        for n in (1, 2)))
            source = ["--replay", str(sample)]
        with subprocess.Popen([str(parser), "--plugin", str(native),
                               "--plugin", str(managed), *source],
                              env=environment, cwd=work, stdout=subprocess.PIPE, stderr=subprocess.PIPE) as proc:
            try:
                stdout, stderr = proc.communicate(timeout=30)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
                raise
            events = [json.loads(line) for line in stdout.splitlines()]
            rows = {e["kind"]: e for e in events}
            if proc.returncode != int(elevated) or (elevated and b"publisher disconnected" not in stderr):
                raise RuntimeError("Unexpected parser termination: " + stderr.decode(errors="replace"))
            native_row, model = rows["native_token"], rows["managed_token"]
            publisher_pid = int((install / "fixture-publisher.pid").read_text(encoding="utf-8-sig")) if elevated else os.getpid()
            if (publisher_pid == proc.pid or native_row["publisher_pid"] != publisher_pid or
                    model["publisher_pid"] != publisher_pid or
                    int(model["publisher_marker"]) != 7 + elevated):
                raise RuntimeError("Unexpected fixture identity or privilege marker in plugin data.")
            if (native_row["elevated"] != 0 or model["elevated"] != 0 or model["host_admin"] != 0 or
                    proc.pid in {native_row["pid"], model["pid"], model["host_pid"]}):
                raise RuntimeError("Plugin privilege or process boundary failed.")
            if [e["kind"] for e in events].count("native_stop") != 1 or events[-1]["kind"] != "native_stop":
                raise RuntimeError("The final native Stop event did not reach the parser.")
            print("Elevated publisher startup passed." if elevated else "Standard-user live capture refused. Offline replay passed.")
            print("Native DLL, managed assembly and Python model ran as a standard user. Native Stop output delivered.")

        if not elevated:
            failed = subprocess.run([str(parser), *source, "--plugin", str(failing), "--packet-log-dir", str(work)],
                                    env=environment, cwd=work, capture_output=True, timeout=30)
            packet_log, = work.glob("packets-*.jsonl")
            entries = [json.loads(line) for line in packet_log.read_text("utf-8").splitlines()]
            if (failed.returncode != 1 or b"Diagnostic recording continues" not in failed.stderr
                    or [row.get("sequence") for row in entries if row["kind"] == "packet"] != [1, 2]):
                raise RuntimeError("Replay logging lost packets after a plugin failure.")
            print("Replay logging preserved both packets after a plugin failure.")
            return

        failed = subprocess.run([str(parser), "--plugin", str(failing),
                                 "--diagnostic-capture-dir", str(work), "--watch-timeout", "2"],
                                env=environment, cwd=work,
                                capture_output=True, timeout=30)
        if failed.returncode != 1 or b"Diagnostic recording continues" not in failed.stderr:
            raise RuntimeError("Expected a reported plugin failure: " + failed.stderr.decode(errors="replace"))
        recording, = work.glob("diagnostic-*.capture")
        replay = subprocess.run([str(parser), "--replay", str(recording)], env=environment, cwd=work,
                                capture_output=True, timeout=30)
        events = [json.loads(line) for line in replay.stdout.splitlines()]
        if (replay.returncode != 1 or [e["kind"] for e in events] != ["packet", "packet", "capture_error"]
                or [e["sequence"] for e in events[:2]] != [1, 2]):
            raise RuntimeError("The recording did not preserve both fixture packets and the publisher disconnect.")
        print("Native Stop output delivered. A plugin failure preserved both packets and replay reported input loss.")


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--dist", type=Path, default=ROOT / "dist")
    cli.add_argument("--require-elevated", action="store_true", help="require the full UAC token transition")
    args = cli.parse_args()
    verify(args.dist.resolve(), require_elevated=args.require_elevated)
