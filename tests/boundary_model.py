"""Model embedded only in the integration fixture."""
import ctypes
import os


class Plugin:
    packet_routes = {(2, 503)}

    def __init__(self, live, resources, emit, view):
        self.emit = emit
        self.host = resources["token.txt"].decode("ascii").split(",")

    def dispatch(self, event):
        if event["kind"] == "packet":
            self.emit({"kind": "managed_token", "elevated": ctypes.windll.shell32.IsUserAnAdmin(),
                       "pid": os.getpid(), "host_pid": int(self.host[0]), "host_admin": int(self.host[1]),
                       "publisher_pid": int(event["timestamp_ns"]), "publisher_marker": event["fields"]["time_zone"]})

    def finish(self):
        pass
