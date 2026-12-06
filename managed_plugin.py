"""Load a managed plugin's embedded model and host its optional window."""

import json
import os
import subprocess
import sys
from base64 import b64decode
from collections import deque
from importlib import import_module
from importlib.abc import Loader, MetaPathFinder
from importlib.util import spec_from_loader
from queue import Empty, Queue
from struct import unpack_from
from threading import Condition, Thread
from types import ModuleType
from uuid import uuid4

from packet_routes import validate_routes
from plugin_host import PluginError, require_standard_user


def is_managed_plugin(path):
    with path.open("rb") as stream:
        dos = stream.read(64)
        if len(dos) != 64 or dos[:2] != b"MZ":
            return False
        stream.seek(unpack_from("<I", dos, 60)[0])
        pe = stream.read(24)
        if len(pe) != 24 or pe[:4] != b"PE\0\0":
            return False
        optional = stream.read(unpack_from("<H", pe, 20)[0])
    magic = optional[:2]
    offset = {b"\x0b\x01": 96, b"\x0b\x02": 112}.get(magic)
    if offset is None or len(optional) < offset + 15 * 8:
        return False
    count = unpack_from("<I", optional, offset - 4)[0]
    return count >= 15 and unpack_from("<I", optional, offset + 14 * 8)[0] != 0


class EmbeddedModules(MetaPathFinder, Loader):
    def __init__(self, resources):
        self.resources = resources
        self.package = "_packet_plugin_" + uuid4().hex
        package = ModuleType(self.package)
        package.__path__ = []
        sys.modules[self.package] = package
        sys.meta_path.insert(0, self)

    def find_spec(self, fullname, path=None, target=None):
        package, _, module = fullname.partition(".")
        if package == self.package and module + ".py" in self.resources:
            return spec_from_loader(fullname, self)
        return None

    def create_module(self, spec):
        return None

    def exec_module(self, module):
        filename = module.__name__.rsplit(".", 1)[1] + ".py"
        exec(compile(self.resources[filename], filename, "exec"), module.__dict__)

    def load(self, entry):
        return import_module(self.package + "." + entry).Plugin

    def close(self):
        sys.meta_path.remove(self)
        for name in tuple(sys.modules):
            if name == self.package or name.startswith(self.package + "."):
                del sys.modules[name]


class ManagedPlugin:
    def __init__(self, host, path, *, live, emit, windows):
        require_standard_user()
        self._condition = Condition()
        self._pending = deque()
        self._modules = None
        self._writer = None
        self._active = True
        self._window = False
        self._process = subprocess.Popen([str(host), str(path), "live" if live else "replay", str(os.getpid())],
                                         stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                         creationflags=subprocess.CREATE_NO_WINDOW)
        try:
            manifest = self._read_manifest()
            resources = {name: b64decode(value, validate=True) for name, value in manifest["resources"].items()}
            self._modules = EmbeddedModules(resources)
            model_type = self._modules.load(manifest["model"])
            self._window = windows or manifest.get("default_window", False)
            self._process.stdin.write(b"show\n" if self._window else b"headless\n")
            self._process.stdin.flush()
            self._process.stdout.close()
            self.model = model_type(live, resources, lambda event: emit(event) if self._active else None, self._show)
            self.packet_routes = validate_routes(self.model.packet_routes)
            if self._window:
                self._writer = Thread(target=self._write_view, daemon=True)
                self._writer.start()
            else:
                self._process.stdin.close()
                self._process.wait(timeout=5)
        except Exception as error:
            self.close()
            raise PluginError(f"Could not load {path.name}: {error}") from error

    def _read_manifest(self):
        result = Queue(maxsize=1)

        def read():
            try:
                result.put(self._process.stdout.readline(8 * 1024 * 1024))
            except OSError as error:
                result.put(error)

        Thread(target=read, daemon=True).start()
        try:
            line = result.get(timeout=10)
        except Empty as error:
            raise PluginError("Timed out waiting for the plugin descriptor") from error
        if isinstance(line, OSError):
            raise line
        if line.startswith(b"error\t"):
            raise PluginError(line[6:].decode("utf-8", "replace").strip())
        if not line.endswith(b"\n"):
            raise PluginError("Missing or oversized plugin descriptor")
        manifest = json.loads(line)
        if manifest.get("version") != 1:
            raise PluginError("Unsupported managed plugin descriptor")
        return manifest

    def _show(self, event, *, replace=False):
        if not self._window:
            return
        with self._condition:
            if replace and self._pending and self._pending[-1][1]:
                self._pending.pop()
            if len(self._pending) == 128:
                self._pending.popleft()
            self._pending.append((event, replace))
            self._condition.notify()

    def _write_view(self):
        try:
            while True:
                with self._condition:
                    self._condition.wait_for(lambda: self._pending or not self._window)
                    if not self._window:
                        return
                    event, _ = self._pending.popleft()
                self._process.stdin.write(json.dumps(event).encode("ascii") + b"\n")
                self._process.stdin.flush()
        except OSError:
            with self._condition:
                self._window = False
                self._pending.clear()

    def dispatch(self, event):
        self.model.dispatch(event)

    def finish(self):
        self.model.finish()

    @property
    def review_open(self):
        return self._window and self._process.poll() is None

    def wait_for_review(self, stop):
        while self._window and self._process.poll() is None and (stop is None or not stop.is_set()):
            try:
                self._process.wait(timeout=0.1)
            except subprocess.TimeoutExpired:
                pass

    def restore(self, previous):
        restore = getattr(self.model, "restore", None)
        if restore is not None:
            restore(previous.model)

    def suspend(self):
        if getattr(self.model, "retain_on_unload", False):
            self._close_window()
            return True
        return False

    def _close_window(self):
        self._active = False
        with self._condition:
            self._window = False
            self._pending.clear()
            self._condition.notify_all()
        if self._process.poll() is None:
            self._process.terminate()
            self._process.wait()
        if self._writer is not None:
            self._writer.join()
            self._writer = None
        self._process.stdin.close()
        self._process.stdout.close()

    def close(self):
        self._close_window()
        if self._modules is not None:
            self._modules.close()
            self._modules = None

    def __exit__(self, *_):
        self.close()
