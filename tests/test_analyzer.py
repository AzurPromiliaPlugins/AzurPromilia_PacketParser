"""Verify the typed packet stream and the generic plugin interface."""

import ctypes
import json
import os
import socket
import struct
import subprocess
import sys
import unittest
from base64 import b64decode, b64encode
from contextlib import nullcontext, redirect_stderr, redirect_stdout
from datetime import datetime
from io import BytesIO, StringIO
from itertools import islice
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Event
from unittest.mock import MagicMock, Mock, patch

PROJECT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT))
from analyze_capture import DiagnosticCapture, PluginManager, main, open_window, packet_events
import hook_source
from hook_source import (ATTACH_PIPE_WAIT_MS, FRAME_HEADER, HEARTBEAT, INPUT_LOSS, RECORD,
                         SUBSCRIPTION_APPLIED, Frame, HookStream, open_hook, replay_frames, write_capture_frame)
from managed_plugin import EmbeddedModules
from packet_parser import PacketParser
from plugin_host import NativePlugin, PluginError

PING_7 = bytes.fromhex("1507000000")
PING_9 = bytes.fromhex("1509000000")
SECOND = 1_000_000_000


def record(sequence, message_id, body, timestamp=0, direction=2, kind=RECORD,
           dropped=0, recovery=0):
    return Frame(kind, sequence, dropped, direction, message_id, timestamp, body)


class FakePipe:
    """In-memory stand-in for the publisher pipe used by live-frame tests."""

    def __init__(self, data=b"", error=None, on_read=None):
        self.stream = BytesIO(data)
        self.written = []
        self.error = error
        self.on_read = on_read
        self.closed = False

    def read_exact(self, size):
        if self.on_read is not None:
            callback, self.on_read = self.on_read, None
            callback()
        if self.error is not None:
            error, self.error = self.error, None
            raise OSError(error, "")
        chunk = self.stream.read(size)
        if len(chunk) != size:
            raise OSError(109, "")
        return chunk

    def write(self, data):
        self.written.append(data)

    def close(self):
        self.closed = True


class AnalyzerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.parser = PacketParser()

    def test_source_launcher_opens_the_combined_executable(self):
        with patch.dict(os.environ, {"AZUR_PACKET_PARSER_HOST": ""}), patch("analyze_capture.subprocess.Popen") as launch:
            open_window()
        self.assertEqual(launch.call_args.args[0], [
            str(PROJECT / "dist" / "AzurPromilia_PacketParser.exe"), "--python", sys.executable,
            "--source", str(PROJECT / "analyze_capture.py"),
        ])

    def test_embedded_module_names_do_not_collide_between_plugins(self):
        first = EmbeddedModules({"model.py": b"from .helper import version\nclass Plugin: pass",
                                 "helper.py": b"version = 1"})
        second = EmbeddedModules({"model.py": b"from .helper import version\nclass Plugin: pass",
                                  "helper.py": b"version = 2"})
        try:
            for plugin, expected in ((first, 1), (second, 2)):
                cls = plugin.load("model")
                self.assertEqual(sys.modules[cls.__module__].version, expected)
        finally:
            first.close()
            second.close()

    def test_window_diagnostics_use_utf8(self):
        with TemporaryDirectory() as directory:
            filename = "缺少的回放.capture"
            replay = Path(directory) / filename
            command = [
                sys.executable, "-B", str(PROJECT / "analyze_capture.py"),
                "--stop-on-stdin", "--replay", str(replay),
            ]
            env = dict(os.environ, PYTHONIOENCODING="cp936")
            with subprocess.Popen(command, env=env, stdin=subprocess.PIPE,
                                  stdout=subprocess.PIPE, stderr=subprocess.PIPE) as process:
                try:
                    self.assertEqual(process.wait(timeout=10), 1)
                    self.assertIn(filename, process.stderr.read().decode("utf-8"))
                finally:
                    if process.poll() is None:
                        process.kill()

    def test_desktop_replay_separates_packets_from_diagnostics(self):
        frames = [record(1, 503, PING_7), record(2, 65000, b""),
                  record(4, 503, b"\xff\xff"), record(4, 0, b"", direction=0, kind=INPUT_LOSS)]
        with TemporaryDirectory() as folder:
            replay = Path(folder) / "session.capture"
            with replay.open("wb") as stream:
                for frame in frames:
                    write_capture_frame(stream, frame)
            command = ["analyze_capture", "--desktop-output", "--replay", str(replay)]
            with patch.object(sys, "argv", command), redirect_stdout(StringIO()) as packets, \
                    redirect_stderr(StringIO()) as diagnostics:
                with self.assertRaises(SystemExit) as result:
                    main()
        self.assertEqual(result.exception.code, 1)
        self.assertEqual([json.loads(line)["kind"] for line in packets.getvalue().splitlines()],
                         ["packet", "untyped_packet"])
        self.assertEqual([json.loads(line)["kind"] for line in diagnostics.getvalue().splitlines()],
                         ["capture_gap", "packet_error", "capture_error"])

    @patch("analyze_capture.is_administrator", return_value=True)
    def test_live_capture_failure_retains_details_and_uses_desktop_exit_code(self, admin):
        for desktop, code in ((False, 1), (True, 3)):
            with self.subTest(desktop=desktop):
                command = ["analyze_capture", "--game-pid", "123"]
                if desktop:
                    command.append("--desktop-output")
                with (patch.object(sys, "argv", command), redirect_stdout(StringIO()) as packets,
                      redirect_stderr(StringIO()) as diagnostics,
                      patch("analyze_capture.hook_source.open_hook", side_effect=OSError("fixture capture failure"))):
                    with self.assertRaises(SystemExit) as result:
                        main()
                self.assertEqual(result.exception.code, code)
                self.assertIn("fixture capture failure", diagnostics.getvalue())
                if desktop:
                    self.assertEqual(packets.getvalue(), "")
                else:
                    self.assertEqual(json.loads(packets.getvalue())["kind"], "capture_error")

    def test_closing_a_finished_run_reaps_the_plugin_window(self):
        model = b"""class Plugin:
    packet_routes = {(2, 503)}

    def __init__(self, live, resources, emit, view):
        pass

    def finish(self):
        pass
"""
        manifest = {"version": 1, "model": "counter", "default_window": True,
                    "resources": {"counter.py": b64encode(model).decode("ascii")}}
        process = Mock(stdin=BytesIO(), stdout=BytesIO(json.dumps(manifest).encode("ascii") + b"\n"))
        process.poll.return_value = None

        with TemporaryDirectory() as directory:
            path = Path(directory) / "Counter.dll"
            path.touch()
            manager = PluginManager(directory, live=False, emit=Mock())
            with (patch("analyze_capture.is_managed_plugin", return_value=True),
                  patch("managed_plugin.require_standard_user"),
                  patch("managed_plugin.subprocess.Popen", return_value=process) as launch,
                  redirect_stderr(StringIO())):
                try:
                    manager.load(path)
                    manager.finish()
                finally:
                    manager.close()

        self.assertEqual(launch.call_args.args[0][-1], str(os.getpid()))
        process.terminate.assert_called_once_with()
        process.wait.assert_called_once_with()

    @unittest.skipUnless(os.name == "nt", "Windows token check")
    def test_plugin_loaders_reject_admin_before_opening_a_dll(self):
        from managed_plugin import ManagedPlugin
        with patch("ctypes.windll.shell32.IsUserAnAdmin", return_value=True):
            with self.assertRaisesRegex(PluginError, "standard"):
                NativePlugin("unopened.dll", live=False, emit=Mock())
            with self.assertRaisesRegex(PluginError, "standard"):
                ManagedPlugin("host.exe", "unopened.dll", live=False, emit=Mock(), windows=True)

    def test_worker_cannot_expand_the_parsers_packet_filter(self):
        from plugin_bridge import PluginBoundary
        boundary = PluginBoundary(PROJECT, live=True, emit=Mock(), windows=False, message_ids={503}, capture_all=False)
        boundary.stream = Mock()
        for request in (None, [[1, 504]], [[3, 503]]):
            with self.assertRaises(ValueError):
                boundary._apply_routes(request)
        boundary.stream.set_subscriptions.assert_not_called()
        boundary.stream.subscribe_all.assert_not_called()
        boundary._apply_routes([[1, 503]])
        boundary.stream.set_subscriptions.assert_called_once_with({(1, 503)})
        self.assertEqual(boundary.routes, {(1, 503)})

    def test_an_unresponsive_worker_has_a_bounded_shutdown(self):
        from plugin_bridge import PluginBoundary
        boundary = PluginBoundary(PROJECT, live=False, emit=Mock(), windows=False, message_ids=None, capture_all=False)
        client, worker = socket.socketpair()
        with client, worker, patch("plugin_bridge.SHUTDOWN_TIMEOUT", 0.1):
            boundary.channel = client
            with self.assertRaisesRegex(PluginError, "timed out"):
                boundary.close()
            self.assertIsNone(boundary.channel)
            boundary.close()

    def test_direction_fields_and_untyped_record(self):
        frames = [
            record(1, 503, bytes.fromhex("2007"), direction=1),
            record(2, 503, PING_7),
            record(3, 6021, b"", direction=1),
        ]
        sent, received, ambiguous = packet_events(frames, self.parser)
        self.assertEqual(sent["type"], "Protocal.Cs.CSPing")
        self.assertEqual(sent["fields"], {"ping": 7})
        self.assertEqual(received["type"], "Protocal.Cs.SCPing")
        self.assertEqual(received["fields"], {"time": 7})
        self.assertEqual(ambiguous["kind"], "untyped_packet")
        self.assertNotIn("fields", ambiguous)

    def test_live_plugin_load_and_unload_replaces_the_union(self):
        first = MagicMock(packet_routes={(1, 503), (2, 503)})
        second = MagicMock(packet_routes={(2, 503), (2, 11115)})
        stream = Mock()
        event = {"kind": "packet", "direction": 2, "message_id": 11115}
        manager = PluginManager(PROJECT / "dist", live=True, emit=Mock())
        self.addCleanup(manager.close)
        with patch("analyze_capture.NativePlugin", side_effect=[first, second]), redirect_stderr(StringIO()):
            manager.load("first.dll")
            with manager.subscribe(stream) as accepts:
                self.assertFalse(accepts((2, 11115)))
                manager.load("second.dll")
                self.assertTrue(accepts((2, 11115)))
                manager.dispatch(event)
                first.dispatch.assert_not_called()
                second.dispatch.assert_called_once_with(event)
                manager.unload("first.dll")
                self.assertTrue(accepts((2, 503)))
                self.assertFalse(accepts((1, 503)))
                manager.unload("second.dll")
                self.assertFalse(accepts((2, 11115)))
        self.assertEqual([call.args[0] for call in stream.set_subscriptions.call_args_list], [
            {(1, 503), (2, 503)},
            {(1, 503), (2, 503), (2, 11115)},
            {(2, 503), (2, 11115)},
            set(),
        ])

    def test_failed_subscription_update_keeps_the_existing_plugin(self):
        plugin = MagicMock(packet_routes={(2, 503)})
        stream = Mock()
        manager = PluginManager(PROJECT / "dist", live=True, emit=Mock())
        self.addCleanup(manager.close)
        with patch("analyze_capture.NativePlugin", return_value=plugin), redirect_stderr(StringIO()):
            manager.load("first.dll")
            with manager.subscribe(stream) as accepts:
                stream.set_subscriptions.side_effect = OSError("broken pipe")
                with self.assertRaises(OSError):
                    manager.unload("first.dll")
                self.assertTrue(accepts((2, 503)))
                plugin.__exit__.assert_not_called()

    def test_redirected_live_capture_requires_admin_before_opening_any_resources(self):
        with TemporaryDirectory() as folder:
            command = ["parser", "--game-pid", "10", "--diagnostic-capture-dir", folder, "--plugin", "fixture"]
            with (patch.object(sys, "argv", command), patch("analyze_capture.is_administrator", return_value=False),
                  redirect_stderr(StringIO()) as errors, patch("analyze_capture.hook_source.open_hook") as publisher,
                  patch("analyze_capture.PluginBoundary") as workers, self.assertRaises(SystemExit) as result):
                main()
            self.assertEqual(result.exception.code, 740)
            self.assertIn("administrator", errors.getvalue())
            self.assertEqual(list(Path(folder).iterdir()), [])
            publisher.assert_not_called()
            workers.assert_not_called()

    def test_interactive_live_requests_elevation_and_preserves_arguments_and_exit_code(self):
        with TemporaryDirectory() as folder:
            install = Path(folder)
            launcher = install / "AzurPromilia_PacketParser.exe"
            launcher.touch()
            (install / "plugins").mkdir()
            plugin = install / "plugins/Fixture.dll"
            plugin.touch()
            command = ["parser", "--game-pid", "42", "--message-id", "503", "--plugin", "Fixture",
                       "--packet-log-dir", ".", "--plugin-windows"]
            tty = Mock()
            tty.isatty.return_value = True
            with (patch.object(sys, "argv", command), patch.multiple(sys, stdin=tty, stderr=tty, stdout=tty),
                  patch("analyze_capture.is_administrator", return_value=False),
                  patch("analyze_capture.distribution_directory", return_value=install),
                  patch("analyze_capture.subprocess.run", return_value=Mock(returncode=1)) as start,
                  patch("analyze_capture.hook_source.open_hook") as publisher, self.assertRaises(SystemExit) as result):
                main()
            self.assertEqual(result.exception.code, 1)
            start.assert_called_once_with([str(launcher), "--request-capture-console", "--game-pid", "42",
                                          "--watch-timeout", "600", "--packet-log-dir", str(Path.cwd().resolve()),
                                          "--message-id", "503", "--plugin", str(plugin.resolve()), "--plugin-windows"])
            publisher.assert_not_called()

    @patch("analyze_capture.is_administrator", return_value=True)
    def test_diagnostic_capture_records_unfiltered_frames_and_loss_for_replay(self, admin):
        frames = [
            record(1, 65000, b"\x00\xff", SECOND, direction=1),
            record(2, 503, PING_7, 2 * SECOND),
            record(2, 0, b"", direction=0, kind=HEARTBEAT),
            record(4, 0, b"", direction=0, kind=HEARTBEAT, dropped=2),
            record(4, 0, b"", direction=0, kind=INPUT_LOSS),
            record(5, 503, b"\xff\xff", 3 * SECOND),
        ]
        stream = Mock()
        stream.frames.return_value = iter(frames)
        with TemporaryDirectory() as folder, redirect_stdout(StringIO()) as output, redirect_stderr(StringIO()):
            command = ["analyze_capture", "--diagnostic-capture-dir", folder, "--message-id", "503"]
            with patch.object(sys, "argv", command), patch("analyze_capture.hook_source.open_hook",
                                                          return_value=nullcontext(stream)):
                with self.assertRaises(SystemExit) as result:
                    main()
                self.assertEqual(result.exception.code, 1)
            capture, = Path(folder).glob("diagnostic-*.capture")
            with capture.open("rb") as replay:
                self.assertEqual(list(replay_frames(replay)), frames[:2] + frames[3:])
            messages = [json.loads(line) for line in output.getvalue().splitlines()]
            self.assertEqual([e["kind"] for e in messages],
                             ["packet", "capture_gap", "capture_error", "packet_error"])
        stream.subscribe_all.assert_called_once_with()
        stream.set_subscriptions.assert_not_called()

    @patch("analyze_capture.is_administrator", return_value=True)
    def test_plugin_error_preserves_the_rest_of_a_diagnostic_recording(self, admin):
        frames = [record(1, 503, PING_7), record(2, 503, PING_9)]
        stream = Mock()
        stream.frames.return_value = iter(frames)
        plugin = MagicMock(packet_routes={(2, 503)})
        plugin.dispatch.side_effect = PluginError("fixture failure")
        with TemporaryDirectory() as folder, redirect_stderr(StringIO()) as errors:
            command = ["analyze_capture", "--plugin", "fixture.dll", "--diagnostic-capture-dir", folder]
            with (patch.object(sys, "argv", command), patch("analyze_capture.PluginBoundary", PluginManager),
                  patch("analyze_capture.NativePlugin", return_value=plugin),
                  patch("analyze_capture.hook_source.open_hook", return_value=nullcontext(stream))):
                with self.assertRaises(SystemExit) as result:
                    main()
            self.assertEqual(result.exception.code, 1)
            self.assertIn("Diagnostic recording continues", errors.getvalue())
            capture, = Path(folder).glob("*.capture")
            with capture.open("rb") as replay:
                self.assertEqual(list(replay_frames(replay)), frames)
        plugin.dispatch.assert_called_once()
        plugin.finish.assert_not_called()

    def test_diagnostic_subscription_survives_live_plugin_changes(self):
        stream = Mock()
        manager = PluginManager(PROJECT / "dist", live=True, emit=Mock(), capture_all=True)
        self.addCleanup(manager.close)
        plugin = MagicMock(packet_routes={(2, 503)})
        with patch("analyze_capture.NativePlugin", return_value=plugin), redirect_stderr(StringIO()):
            with manager.subscribe(stream) as accepts:
                manager.load("sample.dll")
                manager.dispatch({"kind": "packet", "direction": 1, "message_id": 65000})
                plugin.dispatch.assert_not_called()
                manager.unload("sample.dll")
                self.assertTrue(accepts((1, 65000)))
        stream.subscribe_all.assert_called_once_with()
        stream.set_subscriptions.assert_not_called()

    def test_live_diagnostic_toggle_records_separate_segments_and_restores_filter(self):
        from plugin_bridge import PluginBoundary

        stream = Mock()
        manager = PluginBoundary(PROJECT, live=True, emit=Mock(), windows=False, message_ids={503}, capture_all=False)
        with TemporaryDirectory() as folder, manager.subscribe(stream) as accepts:
            capture = DiagnosticCapture(Path(folder))
            self.addCleanup(capture.close)
            paths = []

            def frames():
                yield record(40, 503, PING_7)
                capture.set_enabled(True, manager)
                self.assertTrue(accepts((2, 65000)))
                paths.append(Path(capture.path))
                yield record(41, 65000, b"untyped")
                yield record(43, 0, b"", kind=HEARTBEAT, direction=0, dropped=2)
                capture.set_enabled(False, manager)
                self.assertFalse(accepts((2, 65000)))
                yield record(44, 503, PING_9)
                capture.set_enabled(True, manager)
                paths.append(Path(capture.path))
                yield record(45, 65000, b"next")
                capture.set_enabled(False, manager)
                yield record(46, 503, PING_7)

            log = StringIO()
            events = list(packet_events(capture.record(frames()), self.parser,
                                        accepts_route=accepts, packet_log=log, diagnostic=capture))
            self.assertEqual([e["sequence"] for e in events], [40, 41, 43, 44, 45, 46])
            self.assertEqual([json.loads(line)["sequence"] for line in log.getvalue().splitlines()], [40, 44, 46])
            self.assertNotEqual(paths[0], paths[1])
            for path, expected in zip(paths, [
                [record(1, 65000, b"untyped"), record(3, 0, b"", kind=HEARTBEAT, direction=0, dropped=2)],
                [record(1, 65000, b"next")],
            ]):
                with path.open("rb") as replay:
                    self.assertEqual(list(replay_frames(replay)), expected)
        self.assertEqual(stream.subscribe_all.call_count, 2)
        self.assertEqual([c.args[0] for c in stream.set_subscriptions.call_args_list], [{(1, 503), (2, 503)}] * 3)

    def test_failed_diagnostic_enable_keeps_regular_capture(self):
        stream = Mock()
        stream.subscribe_all.side_effect = OSError("publisher refused")
        manager = PluginManager(PROJECT, live=True, emit=Mock(), message_ids={503})
        with TemporaryDirectory() as folder, manager.subscribe(stream) as accepts:
            capture = DiagnosticCapture(Path(folder))
            with self.assertRaisesRegex(OSError, "publisher refused"):
                capture.set_enabled(True, manager)
            self.assertEqual(capture.path, "")
            self.assertTrue(accepts((2, 503)))
            self.assertFalse(accepts((2, 65000)))
            self.assertEqual(list(Path(folder).iterdir()), [])

    def test_malformed_typed_records(self):
        frames = [
            record(1, 503, b"\xff\xff", SECOND),
            record(2, 503, PING_7, 0),
            record(3, 503, PING_9, 0),
        ]
        events = list(packet_events(frames, self.parser))
        self.assertEqual(events[0]["kind"], "packet_error")
        self.assertEqual(events[1]["kind"], "packet")
        self.assertEqual(events[2]["kind"], "packet")

    def test_live_disconnect_is_an_error(self):
        with self.assertRaisesRegex(OSError, "Capture publisher disconnected unexpectedly"):
            list(HookStream(FakePipe(error=109)).frames())

    def test_native_status_does_not_become_an_output_broken_pipe(self):
        with self.assertRaisesRegex(OSError, "Win32 status 32") as error:
            list(HookStream(FakePipe(error=32)).frames())
        self.assertNotIsInstance(error.exception, BrokenPipeError)

    def test_live_disconnect_after_user_stop(self):
        stop = Event()
        pipe = FakePipe(error=109, on_read=stop.set)
        self.assertEqual(list(HookStream(pipe).frames(stop)), [])

    @patch("analyze_capture.is_administrator", return_value=True)
    def test_desktop_rejects_failed_injector_even_when_it_reports_a_pid(self, admin):
        cases = [
            (0, b"pid=1234\nstatus=5\n", "Win32 status 5"),
            (1, b"status=5\n", "Win32 status 5"),
            (1, b"status=2\n", "never became ready"),
            (1, b"pid=1234\n", "exited with code 1 without a failure status"),
            (1, b"status=invalid\n", "returned an invalid startup status"),
        ]
        for exit_code, response, detail in cases:
            with self.subTest(exit_code=exit_code, response=response):
                helper = Mock(pid=4321, returncode=exit_code, stdin=BytesIO(), stdout=BytesIO(response))
                helper.poll.return_value = exit_code
                command = ["analyze_capture", "--desktop-output"]
                with (patch.object(sys, "argv", command), redirect_stdout(StringIO()) as packets,
                      redirect_stderr(StringIO()) as diagnostics,
                      patch("hook_source.find_provider", return_value=(Path("fixture.dll"), Path("fixture.exe"))),
                      patch("hook_source.subprocess.Popen", return_value=helper),
                      patch("hook_source.connect_capture") as connect):
                    with self.assertRaises(SystemExit) as result:
                        main()
                self.assertEqual(result.exception.code, 3)
                self.assertIn(detail, diagnostics.getvalue())
                self.assertNotIn("Connected to the capture publisher", diagnostics.getvalue())
                self.assertEqual(packets.getvalue(), "")
                connect.assert_not_called()

    def test_successful_injector_reports_the_game_pid(self):
        helper = Mock(pid=4321, returncode=0, stdin=BytesIO(), stdout=BytesIO(b"pid=1234\n"))
        helper.poll.return_value = 0
        with patch("hook_source.subprocess.Popen", return_value=helper):
            self.assertEqual(hook_source.launch_injector(Path("fixture.exe"), Path("fixture.dll"), 100), 1234)

    def test_successful_injector_does_not_print_transient_attempt_errors(self):
        helper = Mock(pid=4321, returncode=0, stdin=BytesIO(), stdout=BytesIO(b"pid=1234\n"))
        helper.poll.return_value = 0
        with redirect_stderr(StringIO()) as diagnostics, \
                patch("hook_source.subprocess.Popen", return_value=helper):
            self.assertEqual(hook_source.launch_injector(Path("fixture.exe"), Path("fixture.dll"), 100), 1234)
        self.assertEqual(diagnostics.getvalue(), "")

    def test_injector_failure_includes_the_helper_log(self):
        helper = Mock(pid=4321, returncode=1, stdin=BytesIO(), stdout=BytesIO(b"status=2\n"))
        helper.poll.return_value = 1
        with patch("hook_source.subprocess.Popen", return_value=helper):
            with self.assertRaises(OSError) as error:
                hook_source.launch_injector(Path("fixture.exe"), Path("fixture.dll"), 100)
        self.assertIn("Capture helper log:", str(error.exception))
        self.assertIn("AzurCapture.injector.4321.log", str(error.exception))

    def test_injector_unready_publisher_explains_build_mismatch(self):
        log = Path("AzurCapture.injector.4321.log")
        error = hook_source._publisher_error(hook_source.ERROR_FILE_NOT_FOUND, 600000, log)
        message = str(error)
        self.assertIn("never became ready", message)
        self.assertIn("same release", message)
        self.assertIn(str(log), message)

    @patch("analyze_capture.is_administrator", return_value=True)
    def test_desktop_reports_incomplete_publisher_startup_despite_successful_helper(self, admin):
        heartbeat = FRAME_HEADER.pack(FRAME_HEADER.size, 1, HEARTBEAT, 0, 0, 0, 0, 0)
        pipe = FakePipe(heartbeat)
        helper = Mock(pid=4321, returncode=0, stdin=BytesIO(), stdout=BytesIO(b"pid=1234\n"))
        helper.poll.return_value = 0
        with TemporaryDirectory() as directory:
            root = Path(directory)
            publisher_log = root / "AzurCapture.publisher.1234.log"
            packet_log = root / "packets.jsonl"

            def connect(*args):
                # A reused PID can leave an older successful startup in the same file.
                timestamp = datetime.now().isoformat(sep=" ", timespec="milliseconds")
                publisher_log.write_text("2000-01-01 00:00:00.000  Decode hooks installed: previous run\n"
                                         f"{timestamp}  Capture pipe ready as fixture\n", encoding="utf-8")
                return pipe

            command = ["analyze_capture", "--desktop-output", "--packet-log", str(packet_log)]
            with (patch.object(sys, "argv", command), redirect_stdout(StringIO()) as packets,
                  redirect_stderr(StringIO()) as diagnostics,
                  patch("hook_source.find_provider", return_value=(root / "fixture.dll", root / "fixture.exe")),
                  patch("hook_source.subprocess.Popen", return_value=helper),
                  patch("hook_source.connect_capture", side_effect=connect),
                  patch("hook_source.time.monotonic", side_effect=[0, hook_source.PUBLISHER_STARTUP_TIMEOUT])):
                with self.assertRaises(SystemExit) as result:
                    main()
            self.assertEqual(result.exception.code, 3)
            self.assertEqual(packets.getvalue(), "")
            self.assertIn("Connected to the capture publisher", diagnostics.getvalue())
            self.assertIn("did not report startup complete", diagnostics.getvalue())
            event = json.loads(packet_log.read_text(encoding="utf-8"))
            self.assertEqual(event["kind"], "capture_error")
            self.assertIn(str(publisher_log), event["error"])
        self.assertTrue(pipe.closed)

    def test_idle_initialized_publisher_keeps_waiting_for_packets(self):
        heartbeat = FRAME_HEADER.pack(FRAME_HEADER.size, 1, HEARTBEAT, 0, 0, 0, 0, 0)
        with TemporaryDirectory() as directory:
            publisher_log = Path(directory) / "publisher.log"
            publisher_log.write_text("2026-01-01 00:00:00.000  Capture pipe ready as fixture\n"
                                     "2026-01-01 00:00:01.000  Decode hooks installed: fixture\n", encoding="utf-8")
            stream = HookStream(FakePipe(heartbeat * 2), startup_log=publisher_log,
                                startup_since="2026-01-01 00:00:00.000")
            with patch("hook_source.time.monotonic", side_effect=[0, hook_source.PUBLISHER_STARTUP_TIMEOUT]):
                self.assertEqual([frame.kind for frame in islice(stream.frames(), 2)], [HEARTBEAT, HEARTBEAT])

    def test_live_subscriptions_match_the_publisher_protocol(self):
        pipe = FakePipe()
        stream = HookStream(pipe)
        stream.set_subscriptions({(2, 503), (1, 503)})
        stream.subscribe_all()
        self.assertEqual(pipe.written, [
            b"ABS1" + struct.pack("<I", 2) + struct.pack("<II", 1, 503) + struct.pack("<II", 2, 503),
            b"ABS1" + struct.pack("<I", 1) + struct.pack("<II", 0, 0),
        ])

    def test_live_acknowledgments_and_heartbeats_do_not_become_packets(self):
        body = PING_7
        data = b"".join([
            FRAME_HEADER.pack(FRAME_HEADER.size, 1, SUBSCRIPTION_APPLIED, 0, 0, 0, 0, 0),
            FRAME_HEADER.pack(FRAME_HEADER.size, 1, HEARTBEAT, 0, 0, 0, 0, 0),
            FRAME_HEADER.pack(FRAME_HEADER.size + len(body), 1, RECORD, 2, 1, SECOND, 503, 0),
            body,
            FRAME_HEADER.pack(FRAME_HEADER.size, 1, HEARTBEAT, 0, 1, 0, 0, 0),
        ])
        frames = list(islice(HookStream(FakePipe(data)).frames(), 3))
        self.assertEqual([frame.kind for frame in frames], [HEARTBEAT, RECORD, HEARTBEAT])
        self.assertEqual(frames[1].body, body)
        self.assertEqual(frames[1].timestamp_ns, SECOND)
        self.assertEqual(frames[1].sequence, 1)
        self.assertEqual(frames[2].dropped, 0)

    def test_explicit_pid_attaches_without_loading_the_provider(self):
        pipe = FakePipe()
        with patch("hook_source.connect_capture", return_value=pipe) as connect, \
                patch("hook_source.find_provider", side_effect=AssertionError("provider loaded")):
            with open_hook(game_pid=1234) as stream:
                self.assertIsInstance(stream, HookStream)
        connect.assert_called_once_with(1234, ATTACH_PIPE_WAIT_MS)
        self.assertTrue(pipe.closed)

    def test_publisher_pipe_uses_identification_only_and_checks_server_pid(self):
        def identify(handle, result):
            ctypes.cast(result, ctypes.POINTER(ctypes.c_ulong))[0] = 41
            return True

        with patch.object(hook_source, "_KERNEL32") as api:
            api.CreateFileW.return_value = 17
            api.GetNamedPipeServerProcessId.side_effect = identify
            handle = hook_source.connect_capture(41, 100)
            api.CreateFileW.assert_called_once_with(hook_source.PIPE_PREFIX + "41", 0xc0000000, 0, None,
                                                    3, 0x00110000, None)
            handle.close()
            api.CloseHandle.assert_called_once_with(17)
            with self.assertRaisesRegex(OSError, "belongs to another process"):
                hook_source.connect_capture(42, 100)
            self.assertEqual(api.CloseHandle.call_count, 2)
            self.assertEqual(api.SetNamedPipeHandleState.call_count, 1)

    def test_provider_is_loaded_beside_the_parser(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            dll, helper = root / "AzurCapture.dll", root / hook_source.INJECTOR_NAME
            dll.touch()
            helper.touch()
            with patch.object(hook_source, "__file__", str(root / "analyze_capture.py")):
                self.assertEqual(hook_source.find_provider(), (dll.resolve(), helper.resolve()))
            self.assertEqual(hook_source.find_provider(dll), (dll, helper))
            with self.assertRaises(FileNotFoundError):
                hook_source.find_provider(root / "plugins" / dll.name)

    def test_replay_clean_end_and_truncated_frame(self):
        body = bytes.fromhex("2007")
        header = FRAME_HEADER.pack(FRAME_HEADER.size + len(body), 1, RECORD, 1, 1, SECOND, 503, 0)
        events = list(packet_events(replay_frames(BytesIO(header + body)), self.parser))
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0]["fields"], {"ping": 7})

        for data in (header[:-1], header + body[:-1]):
            with self.subTest(length=len(data)), self.assertRaisesRegex(EOFError, "Replay ended inside"):
                list(replay_frames(BytesIO(data)))

    def test_packet_log_preserves_full_payloads_and_loss_with_plugin_enabled(self):
        timestamp = 9007199254740993
        bodies = [PING_7, bytes(range(256)) * 40, b"\xff\xff", b""]
        routes = [(1, 2, 503), (3, 1, 6021), (4, 2, 503), (5, 1, 503)]
        replay = bytearray()
        for (sequence, direction, message_id), body in zip(routes, bodies):
            replay.extend(FRAME_HEADER.pack(FRAME_HEADER.size + len(body), 1, RECORD,
                                            direction, sequence, timestamp, message_id, 0))
            replay.extend(body)
        replay.extend(FRAME_HEADER.pack(FRAME_HEADER.size, 1, INPUT_LOSS, 0, 0, 0, 0, 0))
        replay.extend(b"\x01")  # A truncated frame after the complete records.

        with TemporaryDirectory() as directory:
            source = Path(directory) / "session.capture"
            source.write_bytes(replay)
            log = Path(directory) / "packets.jsonl"
            command = ["analyze_capture", "--replay", str(source), "--packet-log", str(log),
                       "--plugin", "test-plugin.dll"]
            stdout, stderr = StringIO(), StringIO()
            plugin = MagicMock(packet_routes=None)
            with patch.object(sys, "argv", command), redirect_stdout(stdout), redirect_stderr(stderr), \
                    patch("analyze_capture.PluginBoundary", PluginManager), \
                    patch("analyze_capture.NativePlugin", return_value=plugin):
                with self.assertRaises(SystemExit) as result:
                    main()
            self.assertTrue(any(call.args[0]["kind"] == "capture_error" for call in plugin.dispatch.call_args_list))

            self.assertEqual(result.exception.code, 1)
            self.assertNotIn("body_base64", stdout.getvalue())
            lines = log.read_bytes().splitlines()
            self.assertTrue(lines[0].startswith(b'{"kind":"packet","sequence":1'))
            packets = [json.loads(line) for line in lines]
            self.assertEqual([event["kind"] for event in packets], [
                "packet", "capture_gap", "untyped_packet", "packet_error", "packet",
                "capture_error", "capture_error",
            ])
            rows = [event for event in packets if "body_base64" in event]
            self.assertEqual([b64decode(event["body_base64"], validate=True) for event in rows], bodies)
            self.assertEqual([event["body_size"] for event in rows], list(map(len, bodies)))
            self.assertEqual([(event["sequence"], event["direction"], event["message_id"])
                              for event in rows], routes)
            self.assertEqual(rows[0]["timestamp_ns"], str(timestamp))
            self.assertIn("fields", rows[0])
            self.assertIn("inside a capture frame header", packets[-1]["error"])

    def test_packet_log_preserves_an_existing_file(self):
        with TemporaryDirectory() as directory:
            source = Path(directory) / "session.capture"
            source.write_bytes(b"existing replay")
            command = ["analyze_capture", "--replay", str(source), "--packet-log", str(source)]
            with patch.object(sys, "argv", command), redirect_stderr(StringIO()):
                with self.assertRaises(SystemExit) as result:
                    main()
            self.assertEqual(result.exception.code, 1)
            self.assertEqual(source.read_bytes(), b"existing replay")

    def test_packet_log_directory_creates_a_new_file_for_each_run(self):
        body = bytes.fromhex("2007")
        header = FRAME_HEADER.pack(FRAME_HEADER.size + len(body), 1, RECORD, 1, 1, SECOND, 503, 0)
        with TemporaryDirectory() as directory:
            source = Path(directory) / "session.capture"
            source.write_bytes(header + body)
            output = Path(directory) / "packet logs 测试"
            output.mkdir()
            command = ["analyze_capture", "--replay", str(source), "--packet-log-dir", str(output)]
            paths = set()
            with patch.object(sys, "argv", command), patch("analyze_capture.datetime") as clock:
                clock.now.return_value = datetime(2026, 12, 4, 10, 30)
                for _ in range(2):
                    stderr = StringIO()
                    with redirect_stdout(StringIO()), redirect_stderr(stderr):
                        main()
                    announcement = stderr.getvalue().strip()
                    self.assertTrue(announcement.startswith("Packet log: "))
                    path = Path(announcement.removeprefix("Packet log: "))
                    self.assertEqual(path.parent, output.resolve())
                    self.assertTrue(path.name.startswith("packets-20261204-103000-"))
                    self.assertEqual(path.suffix, ".jsonl")
                    self.assertEqual(b64decode(json.loads(path.read_text())["body_base64"]), body)
                    paths.add(path)
            self.assertEqual(len(paths), 2)
            self.assertEqual(set(output.resolve().iterdir()), paths)

    def test_rejects_dll_without_plugin_exports(self):
        with self.assertRaises(PluginError):
            NativePlugin(Path(os.environ["WINDIR"]) / "System32" / "kernel32.dll",
                         live=True, emit=lambda _: None)


if __name__ == "__main__":
    unittest.main()
