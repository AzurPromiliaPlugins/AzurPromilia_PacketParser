"""Load native packet plugins inside the standard-user worker."""

import ctypes
import json
import os
from pathlib import Path

from packet_routes import MAX_ROUTES, PacketRoute, validate_routes


ABI_VERSION = 1
LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR = 0x00000100
LOAD_LIBRARY_SEARCH_SYSTEM32 = 0x00000800
EVENT_KINDS = {
    "packet": 1,
    "untyped_packet": 2,
    "packet_error": 3,
    "capture_gap": 4,
    "capture_error": 5,
}

Emit = ctypes.CFUNCTYPE(ctypes.c_int32, ctypes.c_char_p)
GetUnsigned = ctypes.CFUNCTYPE(ctypes.c_int32, ctypes.c_char_p, ctypes.POINTER(ctypes.c_uint64))


class PacketEvent(ctypes.Structure):
    _fields_ = [
        ("kind", ctypes.c_uint32),
        ("direction", ctypes.c_uint32),
        ("message_id", ctypes.c_uint32),
        ("reserved", ctypes.c_uint32),
        ("sequence", ctypes.c_uint64),
        ("timestamp_ns", ctypes.c_uint64),
        ("dropped", ctypes.c_uint64),
        ("type_name", ctypes.c_char_p),
        ("json", ctypes.c_char_p),
        ("error_json", ctypes.c_char_p),
        ("get_unsigned", GetUnsigned),
    ]


class PluginError(RuntimeError):
    pass


def require_standard_user():
    if os.name == "nt" and ctypes.windll.shell32.IsUserAnAdmin():
        raise PluginError("Plugin code requires a standard, non-elevated Windows token.")


class NativePlugin:
    def __init__(self, path, *, live, emit):
        require_standard_user()
        path = Path(path).resolve(strict=True)
        if path.suffix.lower() != ".dll" or not path.is_file():
            raise PluginError(f"Expected a plugin DLL: {path}")
        self._path = path
        self._emit = emit
        self._fields = {}
        self._callback_error = None
        self._emit_callback = Emit(self._emit_json)
        self._get_unsigned = GetUnsigned(self._read_unsigned)
        self._library = ctypes.CDLL(
            str(path), winmode=LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32
        )
        self._state = None
        try:
            self._start(live)
        except BaseException:
            self.close()
            raise

    def _start(self, live):
        actual_version = self._bind("AbiVersion", ctypes.c_uint32)()
        if actual_version != ABI_VERSION:
            raise PluginError(f"{self._path.name} uses plugin ABI {actual_version}, expected {ABI_VERSION}")
        self.packet_routes = self._read_routes()

        self._start_callback = self._bind("Start", ctypes.c_void_p, ctypes.c_uint32, Emit)
        self._on_event = self._bind(
            "OnEvent", ctypes.c_int32, ctypes.c_void_p, ctypes.POINTER(PacketEvent)
        )
        self._finish = self._bind("Finish", ctypes.c_int32, ctypes.c_void_p)
        self._stop = self._bind("Stop", None, ctypes.c_void_p)
        self._start_state(live)

    def _start_state(self, live):
        self._state = self._start_callback(int(live), self._emit_callback)
        if not self._state:
            self._check(1, "initialization")

    def _read_routes(self):
        declare = getattr(self._library, "AzurPacketPluginRoutes", None)
        if declare is None:
            return None
        declare.argtypes = [ctypes.POINTER(ctypes.c_uint32)]
        declare.restype = ctypes.POINTER(PacketRoute)
        count = ctypes.c_uint32()
        routes = declare(ctypes.byref(count))
        if count.value > MAX_ROUTES or (count.value and not routes):
            raise PluginError(f"{self._path.name} returned an invalid packet declaration")
        try:
            return validate_routes((routes[i].direction, routes[i].message_id) for i in range(count.value))
        except ValueError as error:
            raise PluginError(f"{self._path.name} returned an invalid packet declaration") from error

    def _bind(self, name, result, *arguments):
        symbol = f"AzurPacketPlugin{name}"
        try:
            function = getattr(self._library, symbol)
        except AttributeError as error:
            raise PluginError(f"{self._path.name} is missing {symbol}") from error
        function.argtypes = arguments
        function.restype = result
        return function

    def _emit_json(self, payload):
        try:
            event = json.loads(payload)
            if not isinstance(event, dict):
                raise ValueError("Plugin output must be a JSON object")
            self._emit(event)
            return 0
        except Exception as error:
            self._callback_error = error
            return 1

    def _read_unsigned(self, field_name, output):
        if not field_name or not output:
            return 0
        try:
            value = self._fields.get(field_name.decode("utf-8"))
            if type(value) is str and value.isascii() and value.isdecimal():
                value = int(value)
        except ValueError:
            return 0
        if type(value) is not int or not 0 <= value <= 0xFFFFFFFFFFFFFFFF:
            return 0
        output[0] = value
        return 1

    def _check(self, status, operation):
        if self._callback_error is not None:
            error = self._callback_error
            self._callback_error = None
            if isinstance(error, BrokenPipeError):
                raise error
            raise PluginError(f"{self._path.name} could not emit output: {error}") from error
        if status != 0:
            raise PluginError(f"{self._path.name} failed during {operation} (status {status})")

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()

    def close(self):
        state = self._state
        self._state = None
        error = None
        if state:
            try:
                self._stop(state)
                self._check(0, "shutdown")
            except Exception as failure:
                error = failure
        library = self._library
        self._library = None
        if library is not None:
            kernel32 = ctypes.WinDLL("kernel32")
            kernel32.FreeLibrary.argtypes = [ctypes.c_void_p]
            kernel32.FreeLibrary.restype = ctypes.c_int
            kernel32.FreeLibrary(ctypes.c_void_p(library._handle))
        if error is not None:
            raise error

    def dispatch(self, event):
        type_name = event.get("type")
        error = event.get("error")
        native = PacketEvent(
            EVENT_KINDS[event["kind"]],
            event.get("direction", 0),
            event.get("message_id", 0),
            0,
            event.get("sequence", 0),
            int(event.get("timestamp_ns", 0)),
            event.get("dropped", 0),
            type_name.encode("utf-8") if type_name is not None else None,
            json.dumps(event).encode("utf-8"),
            json.dumps(error).encode("utf-8") if error is not None else None,
            self._get_unsigned,
        )
        self._fields = event.get("fields", {})
        try:
            self._check(self._on_event(self._state, ctypes.byref(native)), "event processing")
        finally:
            self._fields = {}

    def finish(self):
        self._check(self._finish(self._state), "finalization")
