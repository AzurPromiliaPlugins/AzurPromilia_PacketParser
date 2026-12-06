"""Directional packet declarations shared by plugins and the capture client."""

import ctypes


MAX_ROUTES = 4096


class PacketRoute(ctypes.Structure):
    _fields_ = [("direction", ctypes.c_uint32), ("message_id", ctypes.c_uint32)]


def validate_routes(routes):
    declared = frozenset(routes)
    if len(declared) > MAX_ROUTES or any(
        type(direction) is not int or direction not in (1, 2) or
        type(message_id) is not int or not 1 <= message_id <= 65535
        for direction, message_id in declared
    ):
        raise ValueError("Invalid directional packet declaration")
    return declared
