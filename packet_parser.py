"""Parse decoded AzurCapture records with the shared Protobuf schema."""

import csv
import json
from pathlib import Path

from google.protobuf import descriptor_pb2, descriptor_pool, message_factory
from google.protobuf.message import DecodeError


RECORD = 1
DIRECTIONS = {"client_to_server": 1, "server_to_client": 2}
BUNDLED_PROTOCOL = Path(__file__).resolve().parent / "protocol"


# Mixed gameplay records still need player IDs, names, position and progression.
# Only traverse branches that lead to an account field, even in cyclic schemas.
ACCOUNT_FIELDS = {"account", "is_internal_account", "open_id", "openid",
                  "platform_account_id", "platform_online_id", "platform_account_ids"}


def account_paths(classes):
    descriptors = {cls.DESCRIPTOR for cls in classes if cls}
    todo = list(descriptors)
    parents = {}
    paths = {}
    while todo:
        message = todo.pop()
        for field in message.fields:
            if field.name in ACCOUNT_FIELDS:
                paths.setdefault(message, set()).add(field.name)
            elif field.message_type is not None:
                child = field.message_type
                parents.setdefault(child, []).append((message, field.name))
                if child not in descriptors:
                    descriptors.add(child)
                    todo.append(child)
    todo = list(paths)
    while todo:
        for parent, name in parents.get(todo.pop(), ()):
            if parent not in paths:
                todo.append(parent)
            paths.setdefault(parent, set()).add(name)
    return paths


def clear_accounts(message, paths):
    changed = False
    for name in paths[message.DESCRIPTOR]:
        field = message.DESCRIPTOR.fields_by_name[name]
        if not field.is_repeated and not message.HasField(name):
            continue
        if name in ACCOUNT_FIELDS:
            if not field.is_repeated or getattr(message, name):
                message.ClearField(name)
                changed = True
        elif field.is_repeated:
            for child in getattr(message, name):
                changed |= clear_accounts(child, paths)
        else:
            changed |= clear_accounts(getattr(message, name), paths)
    return changed


class PacketParser:
    def __init__(self, protocol_dir=None):
        protocol_dir = BUNDLED_PROTOCOL if protocol_dir is None else Path(protocol_dir)
        schema = descriptor_pb2.FileDescriptorSet.FromString(
            (protocol_dir / "azur_promilia.pb").read_bytes()
        )
        pool = descriptor_pool.DescriptorPool()
        for file_descriptor in schema.file:
            pool.Add(file_descriptor)

        self._classes = {}
        variants = {}
        with (protocol_dir / "message-id-map.csv").open(encoding="utf-8-sig", newline="") as source:
            for row in csv.DictReader(source):
                if row["direction"] == "unknown":
                    continue
                key = DIRECTIONS[row["direction"]], int(row["id"])
                if key in self._classes:
                    raise ValueError(f"Duplicate packet mapping for direction {key[0]}, ID {key[1]}")
                name = row["payload_type"]
                # Older maps only flag ambiguity. Newer maps list the candidate types.
                candidates = row["payload_variants"]
                if candidates and candidates.lstrip().startswith("["):
                    variants[key] = [message_factory.GetMessageClass(pool.FindMessageTypeByName(t))
                                     for t in json.loads(candidates) if t]
                self._classes[key] = (
                    message_factory.GetMessageClass(pool.FindMessageTypeByName(name))
                    if name and not candidates else None
                )

        self._account_paths = account_paths([*self._classes.values(),
                                             *(c for group in variants.values() for c in group)])
        # Ambiguous routes still need privacy filtering, but must remain untyped.
        self._private_variants = {key: [c for c in group if c.DESCRIPTOR in self._account_paths]
                                  for key, group in variants.items()}

    def sanitize(self, frame):
        """Return a safe body and any already decoded message for the event pipeline."""
        cls = self.message_class(frame.direction, frame.message_id)
        body = frame.body
        if cls is None:
            for variant in self._private_variants.get((frame.direction, frame.message_id), ()):
                candidate = variant.FromString(body)
                if clear_accounts(candidate, self._account_paths):
                    body = candidate.SerializePartialToString()
        elif cls.DESCRIPTOR in self._account_paths:
            message = self.parse(frame)
            if clear_accounts(message, self._account_paths):
                body = message.SerializeToString()
            return body, message
        return body, None

    def message_class(self, direction, message_id):
        return self._classes.get((direction, message_id))

    def parse(self, frame):
        """Return a Protobuf message for a uniquely typed record, or None."""
        if frame.kind != RECORD:
            return None
        message_class = self.message_class(frame.direction, frame.message_id)
        if message_class is None:
            return None
        packet = message_class.FromString(frame.body)
        if not packet.IsInitialized():
            raise DecodeError(f"Incomplete {packet.DESCRIPTOR.full_name} record")
        return packet
