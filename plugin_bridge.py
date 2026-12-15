"""Exchange packet events with the standard-user plugin process using bounded JSON messages."""

from contextlib import contextmanager
import hmac
import json
import os
from pathlib import Path
import secrets
import socket
import struct
import subprocess
import sys
from threading import RLock
import time

from packet_routes import MAX_ROUTES, validate_routes
from plugin_host import PluginError


MAX_MESSAGE = 64 * 1024 * 1024
SHUTDOWN_TIMEOUT = 3


class ChannelError(PluginError):
    pass


def send(channel, value):
    data = json.dumps(value, ensure_ascii=True, separators=(",", ":"), allow_nan=False).encode("ascii")
    if len(data) > MAX_MESSAGE:
        raise PluginError("Plugin IPC message exceeds 64 MiB.")
    channel.sendall(struct.pack("<I", len(data)) + data)


def read_exact(channel, count, deadline=None):
    result = bytearray()
    while len(result) < count:
        if deadline is not None:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise ChannelError("Plugin shutdown timed out.")
            channel.settimeout(remaining)
        chunk = channel.recv(min(65536, count - len(result)))
        if not chunk:
            raise ChannelError("The plugin worker connection closed.")
        result.extend(chunk)
    return bytes(result)


def receive(channel, deadline=None):
    count, = struct.unpack("<I", read_exact(channel, 4, deadline))
    if not 0 < count <= MAX_MESSAGE:
        raise ChannelError("Invalid plugin IPC message length.")
    result = json.loads(read_exact(channel, count, deadline))
    if not isinstance(result, dict):
        raise ChannelError("Expected a plugin IPC object.")
    return result


class PluginBoundary:
    def __init__(self, directory, *, live, emit, windows, message_ids, capture_all):
        self.directory = Path(directory)
        self.emit = emit
        self.packet_log = None
        self.settings = dict(live=live, windows=windows, message_ids=sorted(message_ids or ()),
                             filter_ids=message_ids is not None, capture_all=capture_all, arguments=sys.argv[1:],
                             cwd=os.getcwd(), language=os.environ.get("AZUR_PROMILIA_LANGUAGE"))
        self.capture_all = capture_all
        self.message_ids = None if message_ids is None else frozenset(message_ids)
        self.routes = frozenset((d, n) for n in (message_ids or ()) for d in (1, 2))
        self.stream = None
        self.channel = None
        self.process = None
        self.failure = None
        self.closed = False
        self.lock = RLock()

    def worker_settings(self):
        return dict(self.settings, packet_log=self.packet_log)

    def _start(self):
        self.failure = None
        nonce = secrets.token_hex(32)
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
            listener.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
            listener.bind(("127.0.0.1", 0))
            listener.listen(4)
            listener.settimeout(0.15)
            self.process = subprocess.Popen(
                [str(self.directory / "AzurPacketPluginHost.exe"), "--worker",
                 str(listener.getsockname()[1]), nonce, str(os.getpid())],
                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, creationflags=subprocess.CREATE_NO_WINDOW)
            deadline = time.monotonic() + 12
            while time.monotonic() < deadline and self.process.poll() is None:
                try:
                    candidate, _ = listener.accept()
                except TimeoutError:
                    continue
                candidate.settimeout(1)
                try:
                    if hmac.compare_digest(read_exact(candidate, 64), nonce.encode("ascii")):
                        candidate.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                        candidate.settimeout(15)
                        self.channel = candidate
                        break
                except (OSError, PluginError):
                    pass
                candidate.close()
        if self.channel is None:
            raise PluginError("Could not start a standard-user plugin worker. Check the plugin host's diagnostic output.")
        self._call("init", self.worker_settings())
        if self.stream is not None:
            self._call("subscribe")

    def _call(self, op, value=None, *, deadline=None):
        with self.lock:
            if self.failure:
                raise PluginError(self.failure)
            try:
                send(self.channel, {"op": op, "value": value})
                while True:
                    message = receive(self.channel, deadline)
                    kind, result = message.get("op"), message.get("value")
                    if kind == "ok":
                        return result
                    if kind == "error":
                        raise PluginError(str(result))
                    if kind == "emit" and isinstance(result, dict):
                        self.emit(result)
                        continue
                    if kind == "routes" and self.stream is not None and op in {"subscribe", "load", "unload", "capture_all"}:
                        try:
                            self._apply_routes(result)
                        except (OSError, ValueError, TypeError) as error:
                            send(self.channel, {"op": "error", "value": str(error)})
                        else:
                            send(self.channel, {"op": "ok"})
                        continue
                    raise ChannelError("Invalid message from plugin worker.")
            except (OSError, ValueError, RecursionError, ChannelError) as error:
                self.failure = f"Plugin IPC failed: {error}"
                raise PluginError(self.failure) from error

    def _apply_routes(self, values):
        if values is None and self.capture_all:
            self.stream.subscribe_all()
            return
        if not isinstance(values, list) or len(values) > MAX_ROUTES:
            raise ValueError("Invalid plugin subscription list")
        routes = validate_routes(tuple(pair) for pair in values)
        if self.message_ids is not None and any(number not in self.message_ids for _, number in routes):
            raise ValueError("Plugin requested a packet outside the selected message IDs.")
        self.stream.set_subscriptions(routes)
        self.routes = routes

    def load(self, key):
        with self.lock:
            if self.closed:
                raise PluginError("Plugin worker is shutting down")
            if self.channel is None:
                try:
                    self._start()
                except BaseException:
                    self._disconnect()
                    raise
            self._call("load", str(key))
            print(f"Plugin loaded: {key}", file=sys.stderr, flush=True)

    def unload(self, key):
        with self.lock:
            if self.channel is not None:
                self._call("unload", str(key))
                print(f"Plugin unloaded: {key}", file=sys.stderr, flush=True)

    @contextmanager
    def subscribe(self, stream):
        with self.lock:
            self.stream = stream
            if self.channel is not None:
                self._call("subscribe")
            elif self.capture_all:
                stream.subscribe_all()
            else:
                stream.set_subscriptions(self.routes)
        try:
            yield self.accepts_route
        finally:
            with self.lock:
                self.stream = None
                if self.channel is not None and self.failure is None:
                    self._call("unsubscribe")

    def accepts_route(self, route):
        with self.lock:
            return self.capture_all or route in self.routes

    def set_capture_all(self, enabled):
        with self.lock:
            if enabled == self.capture_all:
                return
            previous, self.capture_all = self.capture_all, enabled
            try:
                if self.channel is not None:
                    self._call("capture_all", enabled)
                elif self.stream is not None:
                    if enabled:
                        self.stream.subscribe_all()
                    else:
                        self.stream.set_subscriptions(self.routes)
            except BaseException:
                self.capture_all = previous
                raise
            self.settings["capture_all"] = enabled

    def dispatch(self, event, *, emit_unhandled=True):
        with self.lock:
            if self.channel is None:
                if emit_unhandled:
                    self.emit(event)
            else:
                self._call("event", event)

    def finish(self):
        with self.lock:
            if self.channel is not None:
                self._call("finish")

    def window_plugins(self):
        return (self,) if self.channel is not None else ()

    def wait_for_review(self, stop):
        while (stop is None or not stop.is_set()) and self._call("review"):
            time.sleep(0.1)

    def close(self):
        with self.lock:
            self.closed = True
            try:
                if self.channel is not None and self.failure is None:
                    self.channel.settimeout(SHUTDOWN_TIMEOUT)
                    self._call("close", deadline=time.monotonic() + SHUTDOWN_TIMEOUT)
            finally:
                self._disconnect()

    def _disconnect(self):
        if self.channel is not None:
            self.channel.close()
            self.channel = None
        if self.process is not None:
            try:
                self.process.wait(timeout=SHUTDOWN_TIMEOUT)
            except subprocess.TimeoutExpired:
                self.process.kill()
                self.process.wait()
            self.process = None
