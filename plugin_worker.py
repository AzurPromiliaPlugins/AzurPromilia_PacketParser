"""Run all plugin-supplied native, managed and Python code in the standard-user worker."""

import ctypes
import os
import socket
import sys

from analyze_capture import PluginManager, distribution_directory
from plugin_bridge import receive, send
from plugin_host import PluginError


class SubscriptionSink:
    def __init__(self, channel):
        self.channel = channel

    def _request(self, values):
        send(self.channel, {"op": "routes", "value": values})
        reply = receive(self.channel)
        if reply.get("op") != "ok":
            raise PluginError(str(reply.get("value", "Publisher rejected the routes.")))

    def set_subscriptions(self, routes):
        self._request(sorted(routes))

    def subscribe_all(self):
        self._request(None)


def run(channel):
    request = receive(channel)
    if request["op"] != "init":
        raise PluginError("Missing plugin worker configuration.")
    settings = request["value"]
    os.chdir(settings["cwd"])
    if settings["language"] is not None:
        os.environ["AZUR_PROMILIA_LANGUAGE"] = settings["language"]
    # The standard-user worker starts with a fresh desktop environment.
    if settings.get("packet_log"):
        os.environ["AZUR_PACKET_LOG"] = settings["packet_log"]
    else:
        os.environ.pop("AZUR_PACKET_LOG", None)
    sys.argv[1:] = settings["arguments"]
    manager = PluginManager(distribution_directory(), live=settings["live"], windows=settings["windows"],
                            capture_all=settings["capture_all"], report_loads=False,
                            message_ids=set(settings["message_ids"]) if settings["filter_ids"] else None,
                            emit=lambda event: send(channel, {"op": "emit", "value": event}))
    actions = {"load": manager.load, "unload": manager.unload, "event": manager.dispatch,
               "capture_all": manager.set_capture_all}
    subscription = None
    try:
        send(channel, {"op": "ok"})
        while True:
            request = receive(channel)
            op = request["op"]
            if op == "close":
                break
            try:
                result = None
                if op in actions:
                    actions[op](request["value"])
                elif op == "subscribe":
                    subscription = manager.subscribe(SubscriptionSink(channel))
                    subscription.__enter__()
                elif op == "unsubscribe":
                    if subscription is not None:
                        subscription.__exit__(None, None, None)
                        subscription = None
                elif op == "finish":
                    manager.finish()
                elif op == "review":
                    result = any(plugin.review_open for plugin in manager.window_plugins())
                else:
                    raise PluginError("Unknown plugin worker request.")
            except Exception as error:
                send(channel, {"op": "error", "value": str(error)})
            else:
                send(channel, {"op": "ok", "value": result})
    finally:
        try:
            if subscription is not None:
                subscription.__exit__(None, None, None)
        finally:
            try:
                manager.close()
            except PluginError as error:
                send(channel, {"op": "error", "value": str(error)})
                raise
    # Stop callbacks can emit until close() returns. The reply follows their output.
    send(channel, {"op": "ok"})


if __name__ == "__main__":
    if ctypes.windll.shell32.IsUserAnAdmin():
        sys.exit("Refusing to load plugin code with administrator rights.")
    port, nonce = sys.argv[1:]
    with socket.create_connection(("127.0.0.1", int(port)), timeout=10) as sock:
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        sock.settimeout(None)
        sock.sendall(nonce.encode("ascii"))
        try:
            run(sock)
        except (ConnectionError, PluginError):
            pass  # The parser owns this worker's lifetime.
