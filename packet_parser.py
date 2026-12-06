"""Parse decoded AzurCapture records with the mainland Protobuf schema."""

import csv
from pathlib import Path

from google.protobuf import descriptor_pb2, descriptor_pool, message_factory
from google.protobuf.message import DecodeError


RECORD = 1
DIRECTIONS = {"client_to_server": 1, "server_to_client": 2}
BUNDLED_PROTOCOL = Path(__file__).resolve().parent / "protocol"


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
        with (protocol_dir / "message-id-map.csv").open(encoding="utf-8-sig", newline="") as source:
            for row in csv.DictReader(source):
                if row["direction"] == "unknown":
                    continue
                key = DIRECTIONS[row["direction"]], int(row["id"])
                if key in self._classes:
                    raise ValueError(f"Duplicate packet mapping for direction {key[0]}, ID {key[1]}")
                name = row["payload_type"]
                self._classes[key] = (
                    message_factory.GetMessageClass(pool.FindMessageTypeByName(name))
                    if name and not row["payload_variants"] else None
                )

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
