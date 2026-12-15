"""Read decoded packets from the AzurCapture publisher or a saved capture stream.

The parser does not load AzurCapture.dll. Like Cabbird's launcher, a separate
helper (AzurCaptureInjector.exe) brings the producer into the game and reports
the game PID. The parser then reads the publisher's byte-mode pipe directly.
"""

import ctypes
import os
import struct
import subprocess
import sys
import threading
import time
from contextlib import contextmanager
from ctypes import wintypes
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

from packet_routes import validate_routes

ERROR_FILE_NOT_FOUND = 2
ERROR_ACCESS_DENIED = 5
ERROR_INVALID_HANDLE = 6
ERROR_NOT_SUPPORTED = 50
ERROR_MOD_NOT_FOUND = 126
ERROR_PROC_NOT_FOUND = 127
ERROR_CANCELLED = 1223
ERROR_TIMEOUT = 1460
ERROR_PIPE_BUSY = 231
ERROR_PIPE_NOT_CONNECTED = 233
ERROR_BROKEN_PIPE = 109
ERROR_NO_DATA = 232
PIPE_END_ERRORS = (ERROR_PIPE_NOT_CONNECTED, ERROR_BROKEN_PIPE, ERROR_NO_DATA)

RECORD = 1
HEARTBEAT = 2
INPUT_LOSS = 3
SUBSCRIPTION_APPLIED = 4
MAX_BODY_SIZE = 8 * 1024 * 1024
FRAME_HEADER = struct.Struct("<IHBBQQII")
STREAM_VERSION = 1
SUBSCRIPTION_MAGIC = b"ABS1"
PIPE_PREFIX = "\\\\.\\pipe\\azur-capture-v2-"
INJECTOR_NAME = "AzurCaptureInjector.exe"
INJECTOR_PIPE_WAIT_MS = 10000
ATTACH_PIPE_WAIT_MS = 1000
PUBLISHER_STARTUP_TIMEOUT = 60

GENERIC_READ = 0x80000000
GENERIC_WRITE = 0x40000000
OPEN_EXISTING = 3
SECURITY_SQOS_PRESENT = 0x00100000
SECURITY_IDENTIFICATION = 0x00010000
PIPE_READMODE_BYTE = 0x00000000
INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value


@dataclass(frozen=True)
class Frame:
    kind: int
    sequence: int
    dropped: int
    direction: int
    message_id: int
    timestamp_ns: int
    body: bytes


# Authentication, session setup, linked accounts and account telemetry.
# Match the publisher even when reading an old capture or using an older provider.
ACCOUNT_PACKET_IDS = frozenset({
    1001, 1002, 5001, 5013, 5014, 5024, 5025, 10911, 10912, 10913, 10914,
})


def public_frames(frames):
    """Exclude private records while preserving genuine loss and contiguous replay numbering."""
    removed = 0
    for frame in frames:
        if frame.kind == RECORD and frame.message_id in ACCOUNT_PACKET_IDS:
            removed += 1
            if frame.dropped:
                yield Frame(HEARTBEAT, frame.sequence - removed, frame.dropped, 0, 0, 0, b"")
            continue
        if removed:
            frame = Frame(frame.kind, frame.sequence - removed, frame.dropped, frame.direction,
                          frame.message_id, frame.timestamp_ns, frame.body)
        yield frame


def replay_frames(stream):
    return public_frames(_replay_frames(stream))


def _replay_frames(stream):
    previous = 0
    while header := stream.read(FRAME_HEADER.size):
        if len(header) != FRAME_HEADER.size:
            raise EOFError("Replay ended inside a capture frame header.")
        size, version, kind, direction, sequence, timestamp, message_id, reserved = (
            FRAME_HEADER.unpack(header)
        )
        body_size = size - FRAME_HEADER.size
        if version != STREAM_VERSION or reserved or not 0 <= body_size <= MAX_BODY_SIZE:
            raise ValueError("Invalid replay frame header.")
        if kind == RECORD:
            if direction not in (1, 2) or not message_id or sequence <= previous:
                raise ValueError("Invalid replay record.")
            body = stream.read(body_size)
            if len(body) != body_size:
                raise EOFError("Replay ended inside a capture frame body.")
            dropped = sequence - previous - 1
        elif kind == HEARTBEAT:
            if body_size or direction or message_id or timestamp or sequence < previous:
                raise ValueError("Invalid replay heartbeat.")
            body = b""
            dropped = sequence - previous
        elif kind == INPUT_LOSS:
            if body_size or direction or message_id or timestamp or sequence:
                raise ValueError("Invalid replay loss notice.")
            yield Frame(INPUT_LOSS, previous, 0, 0, 0, 0, b"")
            continue
        else:
            raise ValueError("Unknown replay frame kind.")
        previous = sequence
        yield Frame(kind, sequence, dropped, direction, message_id, timestamp, body)


def write_capture_frame(stream, frame):
    sequence = 0 if frame.kind == INPUT_LOSS else frame.sequence
    stream.write(FRAME_HEADER.pack(FRAME_HEADER.size + len(frame.body), STREAM_VERSION, frame.kind,
                                   frame.direction, sequence, frame.timestamp_ns, frame.message_id, 0))
    stream.write(frame.body)


_KERNEL32 = ctypes.WinDLL("kernel32", use_last_error=True)
_KERNEL32.CreateFileW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD,
                                  ctypes.c_void_p, wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE]
_KERNEL32.CreateFileW.restype = wintypes.HANDLE
_KERNEL32.ReadFile.argtypes = [wintypes.HANDLE, ctypes.c_void_p, wintypes.DWORD,
                               ctypes.POINTER(wintypes.DWORD), ctypes.c_void_p]
_KERNEL32.ReadFile.restype = wintypes.BOOL
_KERNEL32.WriteFile.argtypes = [wintypes.HANDLE, ctypes.c_void_p, wintypes.DWORD,
                                ctypes.POINTER(wintypes.DWORD), ctypes.c_void_p]
_KERNEL32.WriteFile.restype = wintypes.BOOL
_KERNEL32.SetNamedPipeHandleState.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD),
                                              ctypes.c_void_p, ctypes.c_void_p]
_KERNEL32.SetNamedPipeHandleState.restype = wintypes.BOOL
_KERNEL32.GetNamedPipeServerProcessId.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.ULONG)]
_KERNEL32.GetNamedPipeServerProcessId.restype = wintypes.BOOL
_KERNEL32.CloseHandle.argtypes = [wintypes.HANDLE]
_KERNEL32.CloseHandle.restype = wintypes.BOOL


class CapturePipe:
    """Synchronous byte-mode client for the publisher's named pipe."""

    def __init__(self, handle):
        self._handle = handle
        self._lock = threading.Lock()

    def write(self, data):
        payload = memoryview(data)
        with self._lock:
            if self._handle is None:
                raise OSError(ERROR_INVALID_HANDLE, "The capture publisher is not connected.")
            while payload:
                buffer = ctypes.create_string_buffer(payload.tobytes(), len(payload))
                written = wintypes.DWORD()
                if not _KERNEL32.WriteFile(self._handle, buffer, len(payload),
                                           ctypes.byref(written), None):
                    code = ctypes.get_last_error()
                    raise OSError(code, f"Could not send packet subscriptions (Win32 status {code}).")
                if written.value == 0:
                    raise OSError(ERROR_PIPE_NOT_CONNECTED,
                                  "The capture publisher closed the pipe.")
                payload = payload[written.value:]

    def read_exact(self, size):
        buffer = ctypes.create_string_buffer(size)
        total = 0
        while total < size:
            read = wintypes.DWORD()
            if not _KERNEL32.ReadFile(self._handle, ctypes.byref(buffer, total), size - total,
                                      ctypes.byref(read), None):
                code = ctypes.get_last_error()
                raise OSError(code, f"Reading the capture publisher failed (Win32 status {code}).")
            if read.value == 0:
                raise OSError(ERROR_PIPE_NOT_CONNECTED,
                              "The capture publisher closed the pipe.")
            total += read.value
        return buffer.raw[:size]

    def close(self):
        with self._lock:
            if self._handle is not None:
                _KERNEL32.CloseHandle(self._handle)
                self._handle = None


def find_provider(explicit=None):
    """Locate the capture provider DLL and the injector helper beside it."""
    if explicit is not None:
        dll = Path(explicit)
        if not dll.is_file():
            raise FileNotFoundError(f"AzurCapture.dll was not found at {dll}")
    else:
        if getattr(sys, "frozen", False):
            base = Path(sys.executable).resolve().parent
        else:
            base = Path(__file__).resolve().parent
        candidates = (
            base / "AzurCapture.dll",
            base / "dist" / "AzurCapture.dll",
            base.parent / "AzurCapture.dll",
        )
        dll = next((candidate for candidate in candidates if candidate.is_file()), None)
        if dll is None:
            raise FileNotFoundError(
                "AzurCapture.dll was not found beside the parser. Extract the complete release ZIP."
            )
    injector = dll.with_name(INJECTOR_NAME)
    if not injector.is_file():
        raise FileNotFoundError(
            f"{INJECTOR_NAME} was not found beside {dll.name}. Extract the complete release ZIP."
        )
    return dll, injector


def _publisher_error(status, timeout_ms=None, log_path=None):
    detail = ctypes.FormatError(ctypes.c_int32(status).value).strip()
    log_hint = f" Capture helper log: {log_path}." if log_path is not None else ""
    if status == ERROR_TIMEOUT and timeout_ms is not None:
        return OSError(status, f"No new Azur Promilia game process appeared within {timeout_ms / 1000:g} "
                               f"seconds. Start the parser before launching the game.{log_hint}")
    if status == ERROR_CANCELLED:
        return OSError(status, "Waiting for the Azur Promilia game was cancelled." + log_hint)
    if status == ERROR_NOT_SUPPORTED:
        return OSError(status, "The installed capture provider cannot be mapped: its image uses "
                               "static TLS. Install the provider shipped with this parser release."
                        + log_hint)
    if status == ERROR_PROC_NOT_FOUND:
        return OSError(status, "The installed capture provider is missing its start export. "
                               "Install the provider shipped with this parser release." + log_hint)
    if status == ERROR_FILE_NOT_FOUND:
        return OSError(status, "The capture provider was injected but its publisher never became "
                               "ready. The game build may not match the audited provider, so its "
                               "decode hooks were rejected, or the game is still loading (or exited) "
                               "before GameAssembly.dll appeared. Use the provider and parser from "
                               "the same release, confirm the game version is supported, and keep "
                               "the parser running while the game reaches its login screen."
                        + log_hint)
    hint = ""
    if status == ERROR_ACCESS_DENIED:
        hint = (" AzurPromilia's ACE protection blocks user-mode injection; running the parser "
                "as administrator does not override it. Close other overlays and anti-cheat tools, "
                "then retry.")
    elif status == ERROR_MOD_NOT_FOUND:
        hint = (" A provider dependency could not be loaded in the game process. Install the "
                "provider from the same release as the parser.")
    elif status == ERROR_INVALID_DATA:
        hint = (" The provider image or the game build did not match the audited files. Use the "
                "matching provider and parser release.")
    return OSError(status, f"Could not start the capture publisher through {INJECTOR_NAME} "
                           f"(Win32 status {status}). {detail}{hint}{log_hint}")


def launch_injector(injector, dll, timeout_ms, stop=None):
    """Run the native helper that injects the producer and returns the game PID."""
    executable = Path(injector).resolve()
    command = [str(executable), "--dll", str(Path(dll).resolve()),
               "--timeout-ms", str(int(timeout_ms))]
    process = subprocess.Popen(
        command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
        cwd=str(executable.parent), creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
    )
    log_path = executable.with_name(f"AzurCapture.injector.{process.pid}.log")
    cancelled = False
    try:
        while process.poll() is None:
            if stop is not None and stop.is_set():
                cancelled = True
                try:
                    process.stdin.close()
                except OSError:
                    pass
                try:
                    process.wait(5)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait()
                break
            time.sleep(0.1)
        output = process.stdout.read(4096).decode("utf-8", "replace")
    finally:
        for stream in (process.stdin, process.stdout):
            try:
                stream.close()
            except OSError:
                pass
    if cancelled:
        raise _publisher_error(ERROR_CANCELLED, log_path=log_path)
    fields = {}
    for line in output.splitlines():
        key, separator, value = line.partition("=")
        if separator:
            fields[key.strip()] = value.strip()
    try:
        status = int(fields.get("status", "0"))
    except ValueError:
        status = -1
    if not 0 <= status <= 0xFFFFFFFF:
        raise OSError(f"{INJECTOR_NAME} returned an invalid startup status. "
                      f"Capture helper log: {log_path}.")
    if status:
        raise _publisher_error(status, timeout_ms, log_path)
    if process.returncode != 0:
        raise OSError(f"{INJECTOR_NAME} exited with code {process.returncode} without a failure "
                      f"status. Capture helper log: {log_path}.")
    try:
        pid = int(fields.get("pid", "0"))
    except ValueError:
        pid = 0
    if not 0 < pid <= 0xFFFFFFFF:
        raise OSError(f"{INJECTOR_NAME} did not report a valid game PID.")
    return pid


def _connect_error(pid, status):
    detail = ctypes.FormatError(status).strip()
    hint = ""
    if status == ERROR_ACCESS_DENIED:
        hint = " Run the parser at the same elevation as the game."
    elif status == ERROR_FILE_NOT_FOUND:
        hint = (" The game must already run the capture publisher: start the parser before "
                "the game and keep the parser elevated like the game.")
    return OSError(status, f"Could not open the capture publisher for PID {pid} "
                           f"(Win32 status {status}). {detail}{hint}")


def connect_capture(pid, wait_ms):
    """Open the publisher pipe for pid and switch it to byte-read mode."""
    path = f"{PIPE_PREFIX}{pid}"
    deadline = time.monotonic() + wait_ms / 1000
    while True:
        handle = _KERNEL32.CreateFileW(path, GENERIC_READ | GENERIC_WRITE, 0, None,
                                       OPEN_EXISTING, SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION, None)
        if handle and handle != INVALID_HANDLE_VALUE:
            break
        status = ctypes.get_last_error()
        if status not in (ERROR_FILE_NOT_FOUND, ERROR_PIPE_BUSY) or time.monotonic() >= deadline:
            raise _connect_error(pid, status)
        time.sleep(0.05)

    server = wintypes.ULONG()
    if not _KERNEL32.GetNamedPipeServerProcessId(handle, ctypes.byref(server)) or server.value != pid:
        _KERNEL32.CloseHandle(handle)
        raise OSError(ERROR_INVALID_HANDLE,
                      f"The capture pipe for PID {pid} belongs to another process.")
    mode = wintypes.DWORD(PIPE_READMODE_BYTE)
    if not _KERNEL32.SetNamedPipeHandleState(handle, ctypes.byref(mode), None, None):
        status = ctypes.get_last_error()
        _KERNEL32.CloseHandle(handle)
        raise OSError(status, f"Could not switch the capture pipe to byte mode "
                              f"(Win32 status {status}). {ctypes.FormatError(status).strip()}")
    return CapturePipe(handle)


class HookStream:
    """Reads decoded frames from the publisher's byte-mode pipe."""

    def __init__(self, pipe, *, startup_log=None, startup_since=""):
        self.pipe = pipe
        self._startup_log = startup_log
        self._startup_since = startup_since

    def set_subscriptions(self, routes):
        self._apply_subscriptions(sorted(validate_routes(routes)))

    def subscribe_all(self):
        self._apply_subscriptions(((0, 0),))

    def _apply_subscriptions(self, values):
        request = bytearray(SUBSCRIPTION_MAGIC)
        request += struct.pack("<I", len(values))
        for direction, message_id in values:
            request += struct.pack("<II", direction, message_id)
        self.pipe.write(bytes(request))

    def _read(self, size):
        try:
            return self.pipe.read_exact(size)
        except OSError as error:
            status = error.errno
            if status in PIPE_END_ERRORS:
                raise OSError(f"Capture publisher disconnected unexpectedly (Win32 status {status}).") from error
            raise OSError(f"Reading the capture publisher failed with Win32 status {status}.") from error

    def _check_startup(self):
        saw_pipe_ready = False
        try:
            with self._startup_log.open(encoding="utf-8", errors="replace") as log:
                for line in log:
                    timestamp, separator, message = line.partition("  ")
                    if not separator or timestamp < self._startup_since:
                        continue
                    if message.startswith("Decode hooks installed:"):
                        return
                    if message.startswith("Capture pipe ready as "):
                        saw_pipe_ready = True
        except OSError:
            # Other providers may have no readable startup log.
            return
        if saw_pipe_ready:
            raise OSError(f"The capture publisher did not report startup complete within "
                          f"{PUBLISHER_STARTUP_TIMEOUT} seconds. Publisher log: {self._startup_log}")

    def frames(self, stop=None):
        return public_frames(self._frames(stop))

    def _frames(self, stop):
        previous = 0
        startup_deadline = None if self._startup_log is None else time.monotonic() + PUBLISHER_STARTUP_TIMEOUT
        while True:
            if stop is not None and stop.is_set():
                return
            try:
                header = self._read(FRAME_HEADER.size)
            except OSError:
                if stop is not None and stop.is_set():
                    return
                raise
            size, version, kind, direction, sequence, timestamp, message_id, reserved = (
                FRAME_HEADER.unpack(header)
            )
            body_size = size - FRAME_HEADER.size
            if version != STREAM_VERSION or reserved or not 0 <= body_size <= MAX_BODY_SIZE:
                raise ValueError("The capture publisher returned an invalid frame header.")
            if kind == RECORD:
                body = self._read(body_size) if body_size else b""
                if direction not in (1, 2) or not message_id or sequence <= previous:
                    raise ValueError("The capture publisher returned an invalid record.")
                startup_deadline = None
                dropped = sequence - previous - 1
                previous = sequence
                yield Frame(RECORD, sequence, dropped, direction, message_id, timestamp, body)
                continue
            if kind == HEARTBEAT:
                if body_size or direction or message_id or timestamp or sequence < previous:
                    raise ValueError("The capture publisher returned an invalid heartbeat.")
                if sequence:
                    startup_deadline = None
                elif startup_deadline is not None and time.monotonic() >= startup_deadline:
                    # The transport sends heartbeats even while publisher startup is pending.
                    startup_deadline = None
                    if stop is None or not stop.is_set():
                        self._check_startup()
                dropped = sequence - previous
                previous = sequence
                yield Frame(HEARTBEAT, sequence, dropped, 0, 0, 0, b"")
                continue
            if kind == INPUT_LOSS:
                if body_size or direction or message_id or timestamp or sequence:
                    raise ValueError("The capture publisher returned an invalid loss notice.")
                yield Frame(INPUT_LOSS, previous, 0, 0, 0, 0, b"")
                continue
            if kind == SUBSCRIPTION_APPLIED:
                if body_size or direction or message_id or sequence or timestamp:
                    raise ValueError("The capture publisher returned an invalid acknowledgment.")
                continue
            raise ValueError("The capture publisher returned an unknown frame kind.")


@contextmanager
def open_hook(game_pid=0, dll_path=None, watch_timeout_ms=600000, stop=None):
    startup_log = None
    startup_since = ""
    if game_pid:
        pid = int(game_pid)
        wait_ms = ATTACH_PIPE_WAIT_MS
    else:
        dll, injector = find_provider(dll_path)
        startup_since = datetime.now().isoformat(sep=" ", timespec="milliseconds")
        pid = launch_injector(injector, dll, watch_timeout_ms, stop)
        startup_log = dll.resolve().with_name(f"AzurCapture.publisher.{pid}.log")
        wait_ms = INJECTOR_PIPE_WAIT_MS
    pipe = connect_capture(pid, wait_ms)
    try:
        yield HookStream(pipe, startup_log=startup_log, startup_since=startup_since)
    finally:
        pipe.close()
