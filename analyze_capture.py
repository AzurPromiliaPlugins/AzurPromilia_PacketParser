"""Parse decoded AzurCapture records and emit a typed JSON Lines stream."""

import argparse
import ctypes
import json
import os
import subprocess
import sys
from base64 import b64encode
from contextlib import closing, contextmanager, nullcontext
from dataclasses import replace
from datetime import datetime
from functools import partial
from pathlib import Path
from tempfile import NamedTemporaryFile
from threading import Event, RLock, Thread

if not getattr(sys, "frozen", False):
    module_directory = Path(__file__).resolve().parent
    local_dependencies = module_directory / "dist" / "python-deps"
    if local_dependencies.is_dir():
        sys.path.insert(0, str(local_dependencies))

from google.protobuf.json_format import MessageToDict
from google.protobuf.message import DecodeError

from packet_parser import PacketParser
from managed_plugin import ManagedPlugin, is_managed_plugin
from plugin_host import NativePlugin, PluginError
from plugin_bridge import PluginBoundary
import hook_source
from hook_source import HEARTBEAT, INPUT_LOSS, RECORD, Frame


DESKTOP_CAPTURE_FAILED = 3
ELEVATION_REQUIRED = 740


def plugin_path(key, directory):
    path = Path(key)
    if not path.is_file() and path.parent == Path("."):
        installed = directory / "plugins" / f"{path.stem}.dll"
        if installed.is_file():
            return installed
    return path


class PluginManager:
    """Owns the live plugin set so load/unload can happen while packets flow."""

    def __init__(self, directory, *, live, emit, windows=False, message_ids=None, capture_all=False, report_loads=True):
        self._directory = Path(directory)
        self._live = live
        self._emit = emit
        self._windows = windows
        self._message_ids = message_ids
        self._capture_all = capture_all
        self._report_loads = report_loads
        self._plugins = {}
        self._stream = None
        self._active_routes = frozenset()
        self._inactive = {}
        self._lock = RLock()
        self._closed = False

    def load(self, key):
        key = self._key(key)
        with self._lock:
            if self._closed:
                raise RuntimeError("Plugin manager is shutting down")
            if key in self._plugins:
                return
            path = Path(key)
            if path.is_file() and is_managed_plugin(path):
                plugin = ManagedPlugin(self._directory / "AzurPacketPluginHost.exe", path,
                                       live=self._live, emit=self._emit, windows=self._windows)
            else:
                plugin = NativePlugin(path, live=self._live, emit=self._emit)
            previous = self._inactive.get(key)
            self._plugins[key] = plugin
            try:
                if self._live and plugin.packet_routes is None:
                    raise PluginError(f"{Path(key).name} does not declare its live packet subscriptions")
                if previous is not None and isinstance(plugin, ManagedPlugin):
                    plugin.restore(previous)
                self._update_subscriptions(self._plugins.values())
            except BaseException:
                del self._plugins[key]
                plugin.__exit__()
                raise
            if previous is not None:
                self._inactive.pop(key).close()
            if self._report_loads:
                print(f"Plugin loaded: {key}", file=sys.stderr, flush=True)

    def unload(self, key):
        key = self._key(key)
        with self._lock:
            plugin = self._plugins.get(key)
            if plugin is None:
                return
            self._update_subscriptions(item for name, item in self._plugins.items() if name != key)
            del self._plugins[key]
            if isinstance(plugin, ManagedPlugin) and plugin.suspend():
                if (self._stream is not None and not self._capture_all
                        and not plugin.packet_routes <= self._active_routes):
                    plugin.dispatch({"kind": "capture_gap", "dropped": 0})
                self._inactive[key] = plugin
                plugin = None
        if plugin is not None:
            plugin.__exit__()
        if self._report_loads:
            print(f"Plugin unloaded: {key}", file=sys.stderr, flush=True)

    def _requested_routes(self, plugins):
        plugins = list(plugins)
        if not plugins:
            return frozenset((direction, number) for number in (self._message_ids or ()) for direction in (1, 2))
        routes = frozenset(route for plugin in plugins for route in plugin.packet_routes)
        if self._message_ids is not None:
            routes = frozenset(route for route in routes if route[1] in self._message_ids)
        return routes

    def _update_subscriptions(self, plugins):
        if self._stream is None or self._capture_all:
            return
        routes = self._requested_routes(plugins)
        if routes == self._active_routes:
            return
        self._stream.set_subscriptions(routes)
        removed = self._active_routes - routes
        self._active_routes = routes
        for plugin in self._inactive.values():
            if removed & plugin.packet_routes:
                plugin.dispatch({"kind": "capture_gap", "dropped": 0})

    def set_capture_all(self, enabled):
        with self._lock:
            if enabled == self._capture_all:
                return
            if self._stream is not None:
                if enabled:
                    self._stream.subscribe_all()
                else:
                    routes = self._requested_routes(self._plugins.values())
                    for plugin in self._inactive.values():
                        if not plugin.packet_routes <= routes:
                            plugin.dispatch({"kind": "capture_gap", "dropped": 0})
                    self._stream.set_subscriptions(routes)
                    self._active_routes = routes
            self._capture_all = enabled

    @contextmanager
    def subscribe(self, stream):
        with self._lock:
            if self._capture_all:
                stream.subscribe_all()
            else:
                routes = self._requested_routes(self._plugins.values())
                stream.set_subscriptions(routes)
                self._active_routes = routes
            self._stream = stream
        try:
            yield self.accepts_route
        finally:
            with self._lock:
                self._stream = None

    def accepts_route(self, route):
        with self._lock:
            return self._capture_all or route in self._active_routes

    def _key(self, key):
        return os.path.normcase(str(plugin_path(key, self._directory).resolve()))

    def dispatch(self, event):
        with self._lock:
            route = event.get("direction"), event.get("message_id")
            for plugin in self._inactive.values():
                if route[0] is None or route in plugin.packet_routes:
                    plugin.dispatch(event)
            plugins = tuple(self._plugins.values())
            if not plugins:
                self._emit(event)
                return
            for plugin in plugins:
                if route[0] is None or plugin.packet_routes is None or route in plugin.packet_routes:
                    plugin.dispatch(event)

    def finish(self):
        with self._lock:
            for plugin in self._plugins.values():
                plugin.finish()

    def close(self):
        with self._lock:
            self._closed = True
            plugins = list(self._plugins.values()) + list(self._inactive.values())
            self._plugins.clear()
            self._inactive.clear()
        errors = []
        for plugin in reversed(plugins):
            try:
                plugin.__exit__()
            except Exception as error:
                errors.append(str(error))
        if errors:
            raise PluginError("Plugin unload failed: " + " | ".join(errors))

    def window_plugins(self):
        with self._lock:
            return tuple(plugin for plugin in self._plugins.values() if isinstance(plugin, ManagedPlugin))


class PacketLogError(Exception):
    """Writing the requested diagnostic file failed."""


class LiveCaptureError(Exception):
    """The live capture source could not be opened or read."""


def open_packet_log(path, directory):
    if directory is not None:
        return NamedTemporaryFile(
            mode="w", encoding="utf-8", newline="\n", buffering=1, delete=False,
            dir=directory.resolve(), prefix=datetime.now().strftime("packets-%Y%m%d-%H%M%S-"),
            suffix=".jsonl",
        )
    if path is not None:
        return path.open("x", encoding="utf-8", newline="\n", buffering=1)
    return nullcontext()


def write_packet_log(stream, event, body=None):
    if stream is None:
        return
    if body is not None:
        event = {**event, "body_size": len(body), "body_base64": b64encode(body).decode("ascii")}
    try:
        stream.write(json.dumps(event, separators=(",", ":")) + "\n")
    except OSError as error:
        raise PacketLogError(f"Could not write packet log: {error}") from error


def open_diagnostic_capture(directory):
    if directory is None:
        return nullcontext()
    return NamedTemporaryFile(mode="wb", dir=directory.resolve(),
                              prefix=datetime.now().strftime("diagnostic-%Y%m%d-%H%M%S-"),
                              suffix=".capture", delete=False)


class DiagnosticCapture:
    def __init__(self, directory):
        self.directory = directory
        self._capture = None
        self._offset = None
        self._lock = RLock()
        self._closed = False

    def set_enabled(self, enabled, manager):
        with self._lock:
            if self._closed or self.directory is None:
                raise ValueError("Choose a packet log folder for the diagnostic capture.")
            if enabled == (self._capture is not None):
                return
            if enabled:
                capture = open_diagnostic_capture(self.directory)
                try:
                    manager.set_capture_all(True)
                except BaseException:
                    capture.close()
                    Path(capture.name).unlink(missing_ok=True)
                    raise
                self._capture = capture
                self._offset = None
            else:
                manager.set_capture_all(False)
                capture, self._capture = self._capture, None
                capture.close()

    @property
    def path(self):
        with self._lock:
            return self._capture.name if self._capture is not None else ""

    def write(self, frame):
        with self._lock:
            if self._capture is None or frame.kind == HEARTBEAT and not frame.dropped:
                return
            # A mid-session recording starts at its first frame without counting
            # packets delivered before recording began as a replay gap.
            if self._offset is None and frame.kind != INPUT_LOSS:
                self._offset = max(0, frame.sequence - frame.dropped - (frame.kind == RECORD))
            if self._offset and frame.kind != INPUT_LOSS:
                frame = Frame(frame.kind, frame.sequence - self._offset, frame.dropped, frame.direction,
                              frame.message_id, frame.timestamp_ns, frame.body)
            try:
                hook_source.write_capture_frame(self._capture, frame)
            except OSError as error:
                raise PacketLogError(f"Could not write diagnostic capture: {error}") from error

    def close(self):
        with self._lock:
            self._closed = True
            if self._capture is not None:
                capture, self._capture = self._capture, None
                capture.close()


def packet_events(source, parser, message_ids=None, stop=None, *, packet_log=None, accepts_route=None,
                  diagnostic=None):
    frames = source.frames(stop) if hasattr(source, "frames") else source
    for frame in hook_source.public_frames(frames):
        if stop is not None and stop.is_set():
            return
        message = None
        if frame.kind == RECORD:
            try:
                body, message = parser.sanitize(frame)
            except DecodeError:
                # Never fall back to raw bytes when a mixed account record is malformed.
                frame = Frame(HEARTBEAT, frame.sequence, frame.dropped + 1, 0, 0, 0, b"")
            else:
                if body is not frame.body:
                    frame = replace(frame, body=body)
        if diagnostic is not None:
            diagnostic.write(frame)
        log = None if diagnostic is not None and diagnostic.path else packet_log
        if frame.kind == INPUT_LOSS:
            event = {
                "kind": "capture_error",
                "error": "Capture input was lost or the recording ended unexpectedly.",
            }
            write_packet_log(log, event)
            yield event
            continue
        if frame.dropped:
            event = {"kind": "capture_gap", "sequence": frame.sequence, "dropped": frame.dropped}
            write_packet_log(log, event)
            yield event
        if frame.kind != RECORD or (message_ids is not None and frame.message_id not in message_ids):
            continue
        if accepts_route is not None and not accepts_route((frame.direction, frame.message_id)):
            continue

        metadata = {
            "sequence": frame.sequence,
            "timestamp_ns": str(frame.timestamp_ns),
            "direction": frame.direction,
            "message_id": frame.message_id,
        }
        try:
            if message is None:
                message = parser.parse(frame)
        except DecodeError as error:
            event = {"kind": "packet_error", **metadata, "error": str(error)}
        else:
            if message is None:
                event = {"kind": "untyped_packet", **metadata, "body_size": len(frame.body)}
            else:
                event = {
                    "kind": "packet",
                    **metadata,
                    "type": message.DESCRIPTOR.full_name,
                    "fields": MessageToDict(message, preserving_proto_field_name=True),
                }
        write_packet_log(log, event, frame.body)
        yield event


def print_event(event, *, file=None):
    print(json.dumps(event), file=file, flush=True)


def source_events(args, message_ids, stop, manager, *, packet_log=None, capture=None):
    parser = PacketParser(args.protocol_dir)
    if args.replay is not None:
        with args.replay.open("rb") as stream:
            yield from packet_events(hook_source.replay_frames(stream), parser, message_ids, stop,
                                     packet_log=packet_log)
        return
    try:
        with hook_source.open_hook(args.game_pid or 0, args.dll,
                                   args.watch_timeout * 1000, stop) as stream, manager.subscribe(stream) as accepts:
            print("Connected to the capture publisher; waiting for packets.", file=sys.stderr, flush=True)
            yield from packet_events(stream, parser, message_ids, stop, packet_log=packet_log,
                                     accepts_route=accepts, diagnostic=capture)
    except (OSError, ValueError) as error:
        if stop is not None and stop.is_set() and getattr(error, "errno", None) == hook_source.ERROR_CANCELLED:
            return
        raise LiveCaptureError(str(error)) from error


def control_lines(finished):
    """Read the launcher's pipe without a pending read at interpreter shutdown."""
    if sys.platform != "win32":
        yield from sys.stdin.buffer
        return

    import ctypes
    import msvcrt
    from ctypes import wintypes

    descriptor = sys.stdin.fileno()
    handle = msvcrt.get_osfhandle(descriptor)
    kernel = ctypes.WinDLL("kernel32")
    kernel.GetFileType.argtypes = [wintypes.HANDLE]
    kernel.GetFileType.restype = wintypes.DWORD
    if kernel.GetFileType(handle) != 3:  # FILE_TYPE_PIPE
        yield from sys.stdin.buffer
        return
    peek = kernel.PeekNamedPipe
    peek.argtypes = [wintypes.HANDLE, ctypes.c_void_p, wintypes.DWORD, ctypes.c_void_p,
                     ctypes.POINTER(wintypes.DWORD), ctypes.c_void_p]
    peek.restype = wintypes.BOOL
    available = wintypes.DWORD()
    pending = bytearray()
    while not finished.is_set() and peek(handle, None, 0, None, ctypes.byref(available), None):
        if not available.value:
            finished.wait(0.05)
            continue
        block = os.read(descriptor, min(available.value, 4096))
        if not block:
            break
        pending.extend(block)
        while (newline := pending.find(b"\n")) >= 0:
            line = pending[:newline]
            del pending[:newline + 1]
            yield line


def control_loop(manager, stop, finished, capture=None):
    """Read plugin, diagnostic capture, and stop commands from the launcher."""
    try:
        for line in control_lines(finished):
            command = line.decode("utf-8", "replace").rstrip("\r\n")
            if command == "stop":
                break
            action, separator, value = command.partition("\t")
            if action == "diagnostic" and value in ("0", "1") and capture is not None:
                try:
                    capture.set_enabled(value == "1", manager)
                except (OSError, PluginError, ValueError) as error:
                    print(f"Could not change diagnostic capture: {error}", file=sys.stderr, flush=True)
                print(f"Diagnostic capture: {capture.path}", file=sys.stderr, flush=True)
                continue
            if not separator or not value:
                print(f"Unknown plugin command: {command}", file=sys.stderr, flush=True)
                continue
            try:
                if action == "load":
                    manager.load(value)
                elif action == "unload":
                    manager.unload(value)
                else:
                    print(f"Unknown plugin action: {action}", file=sys.stderr, flush=True)
            except Exception as error:
                print(f"Plugin {action} failed for {value}: {error}", file=sys.stderr, flush=True)
    except OSError:
        pass
    finally:
        stop.set()
        # A stalled publisher or plugin can prevent cooperative shutdown.
        if not finished.wait(4):
            os._exit(2)


def distribution_directory():
    host = os.environ.get("AZUR_PACKET_PARSER_HOST")
    if host:
        return Path(host).resolve().parent
    return Path(__file__).resolve().parent / "dist"


def open_window():
    directory = distribution_directory()
    command = [str(directory / "AzurPromilia_PacketParser.exe"), "--python", sys.executable,
               "--source", str(Path(__file__).resolve())]
    subprocess.Popen(command, cwd=directory)


def is_administrator():
    return bool(ctypes.windll.shell32.IsUserAnAdmin())


def request_capture_console(args, cli):
    if args.stop_on_stdin or not all(stream.isatty() for stream in (sys.stdin, sys.stdout, sys.stderr)):
        cli.exit(ELEVATION_REQUIRED, "Live capture requires administrator access. For redirected input or output, "
                 "run the Parser from an administrator terminal.\n")
    directory = distribution_directory()
    launcher = directory / "AzurPromilia_PacketParser.exe"
    if not launcher.is_file():
        cli.exit(ELEVATION_REQUIRED, "Live capture requires administrator access. Open the Parser and click Start.\n")
    # UAC starts a separate console in the same folder. Keep paths relative to the original caller.
    command = [str(launcher), "--request-capture-console", "--game-pid", str(args.game_pid),
               "--watch-timeout", str(args.watch_timeout)]
    for name in ("dll", "packet_log", "packet_log_dir", "diagnostic_capture_dir", "protocol_dir"):
        path = getattr(args, name)
        if path is not None:
            command.extend(("--" + name.replace("_", "-"), str(path.resolve())))
    for number in args.message_id or ():
        command.extend(("--message-id", str(number)))
    for key in args.plugin:
        path = plugin_path(key, directory)
        command.extend(("--plugin", str(path.resolve()) if path.is_file() or path.parent != Path(".") else key))
    if args.plugin_windows:
        command.append("--plugin-windows")
    if args.desktop_output:
        command.append("--desktop-output")
    cli.exit(subprocess.run(command).returncode)


def main():
    cli = argparse.ArgumentParser(prog="AzurPromilia_PacketParser", description=__doc__)
    source = cli.add_mutually_exclusive_group()
    source.add_argument("--game-pid", type=int, default=0,
                        help="AzurPromilia process ID; 0 waits for a new game process")
    source.add_argument("--replay", type=Path, help="Read a saved AzurCapture frame stream")
    cli.add_argument("--watch-timeout", type=int, default=600, metavar="SECONDS",
                     help="How long an auto-detect wait may run (default 600)")
    cli.add_argument("--dll", type=Path, help="Explicit path to the AzurCapture.dll capture provider")
    cli.add_argument("--message-id", type=int, action="append", help="Emit only this ID, repeatable")
    log_destination = cli.add_mutually_exclusive_group()
    log_destination.add_argument("--packet-log", type=Path, metavar="FILE",
                                 help="Write compact JSON Lines with full captured payloads to a new file")
    log_destination.add_argument("--packet-log-dir", type=Path, metavar="DIRECTORY",
                                 help="Create a uniquely named packet log in this directory")
    log_destination.add_argument("--diagnostic-capture-dir", type=Path, metavar="DIRECTORY",
                                 help="Record non-account live packets to a binary replay file in this directory")
    cli.add_argument("--protocol-dir", type=Path, help="Descriptor and directional message map directory")
    cli.add_argument("--plugin", action="append", default=[],
                     help="Load an installed plugin name or DLL path, repeatable")
    cli.add_argument("--stop-on-stdin", action="store_true", help=argparse.SUPPRESS)
    cli.add_argument("--desktop-output", action="store_true", help=argparse.SUPPRESS)
    cli.add_argument("--plugin-windows", action="store_true", help="Show all loaded plugins' windows")
    args = cli.parse_args()
    if args.replay is not None and args.diagnostic_capture_dir is not None:
        cli.error("--diagnostic-capture-dir applies only to live capture")
    if args.replay is not None and args.dll is not None:
        cli.error("--dll applies only to live capture")
    if not 0 <= args.game_pid <= 0xFFFFFFFF:
        cli.error("--game-pid must be a 32-bit unsigned process ID")
    if args.watch_timeout <= 0:
        cli.error("--watch-timeout must be positive")
    message_ids = None if args.message_id is None else set(args.message_id)
    if args.replay is None and any(not 1 <= number <= 65535 for number in (message_ids or ())):
        cli.error("live message IDs must be between 1 and 65535")
    if args.replay is None and not is_administrator():
        request_capture_console(args, cli)
    stop = Event() if args.stop_on_stdin else None
    finished = Event()
    control = None

    desktop_diagnostic = partial(print_event, file=sys.stderr)
    manager = PluginBoundary(
        distribution_directory(), live=args.replay is None,
        emit=desktop_diagnostic if args.desktop_output else print_event,
        windows=args.plugin_windows, message_ids=message_ids, capture_all=args.diagnostic_capture_dir is not None,
    )
    dispatch = partial(manager.dispatch, emit_unhandled=False) if args.desktop_output else manager.dispatch
    # Exit codes 1 and 2 retain their CLI error and interrupted-reader meanings.
    capture_failure = DESKTOP_CAPTURE_FAILED if args.desktop_output and args.replay is None else 1
    desktop_live = args.desktop_output and args.stop_on_stdin and args.replay is None
    packet_directory = args.packet_log_dir or (args.diagnostic_capture_dir if desktop_live else None)
    diagnostic_directory = args.diagnostic_capture_dir or (args.packet_log_dir if desktop_live else None)
    status = 0
    try:
        if stop is not None:
            # ParserRun reads both redirected streams as UTF-8.
            sys.stdout.reconfigure(encoding="utf-8")
            sys.stderr.reconfigure(encoding="utf-8")
        dispatching = True
        with (open_packet_log(args.packet_log, packet_directory) as packet_log,
              closing(DiagnosticCapture(diagnostic_directory)) as capture):
            if packet_log is not None:
                # A plugin loaded after capture started rebuilds its state from this file.
                manager.packet_log = str(Path(packet_log.name).resolve())
            for plugin in args.plugin:
                manager.load(plugin)
            if args.diagnostic_capture_dir is not None:
                capture.set_enabled(True, manager)
            if packet_directory is not None or capture.path:
                print(f"Packet log: {packet_log.name if packet_log is not None else capture.path}",
                      file=sys.stderr, flush=True)
            if desktop_live and capture.path:
                print(f"Diagnostic capture: {capture.path}", file=sys.stderr, flush=True)
            if stop is not None:
                control = Thread(target=control_loop,
                                 args=(manager, stop, finished, capture if desktop_live else None), daemon=True)
                control.start()
            try:
                for event in source_events(args, message_ids, stop, manager, packet_log=packet_log, capture=capture):
                    if event["kind"] == "capture_error":
                        status = capture_failure
                    if args.desktop_output:
                        file = sys.stdout if event["kind"] in ("packet", "untyped_packet") else sys.stderr
                        print_event(event, file=file)
                    if dispatching:
                        try:
                            dispatch(event)
                        except PluginError as error:
                            dispatching = False
                            if not capture.path and packet_log is None:
                                raise
                            status = status or 1
                            print(f"Plugin processing stopped. Diagnostic recording continues: {error}",
                                  file=sys.stderr, flush=True)
            except KeyboardInterrupt:
                pass
            except BrokenPipeError:
                capture.write(Frame(INPUT_LOSS, 0, 0, 0, 0, 0, b""))
                raise
            except (DecodeError, EOFError, KeyError, OSError, TypeError, ValueError,
                    LiveCaptureError, PacketLogError, PluginError) as error:
                status = capture_failure if isinstance(error, LiveCaptureError) else status or 1
                event = {"kind": "capture_error", "error": str(error)}
                print(error, file=sys.stderr)
                if not isinstance(error, PacketLogError):
                    write_packet_log(packet_log, event)
                    capture.write(Frame(INPUT_LOSS, 0, 0, 0, 0, 0, b""))
                if dispatching and not isinstance(error, PluginError):
                    dispatch(event)

        if dispatching:
            manager.finish()
        if status:
            cli.exit(status)
        if args.replay is not None:
            try:
                for plugin in manager.window_plugins():
                    plugin.wait_for_review(stop)
            except KeyboardInterrupt:
                pass
    except BrokenPipeError:
        return
    except (OSError, PacketLogError, PluginError) as error:
        cli.exit(status or 1, f"{error}\n")
    finally:
        try:
            manager.close()
        except (PluginError, OSError) as error:
            cli.exit(status or 1, f"Plugin shutdown failed: {error}\n")
        finally:
            finished.set()
            if control is not None:
                control.join(1)


if __name__ == "__main__":
    if len(sys.argv) > 1:
        main()
    else:
        try:
            open_window()
        except OSError as error:
            sys.exit(f"Could not open the main window: {error}")


