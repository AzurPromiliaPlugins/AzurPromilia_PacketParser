#include "protocol.h"

#include <algorithm>
#include <cstring>

namespace azur {
namespace {

constexpr size_t kHeaderSize = 25;
constexpr size_t kMaximumRecord = 1024 * 1024;
constexpr uint8_t kFlagCompress = 0x01;
constexpr uint8_t kFlagRc4 = 0x02;
constexpr uint8_t kFlagGcm = 0x04;
constexpr uint8_t kKnownFlags = 0x07;

// Private account/session traffic never enters the publisher, even for all-record subscribers.
// Keep in sync with ACCOUNT_PACKET_IDS in hook_source.py (checked by the parser tests).
constexpr uint16_t kAccountPacketIds[] = {
    1001, 1002, 5001, 5013, 5014, 5024, 5025, 10911, 10912, 10913, 10914,
};

bool IsAccountPacket(uint16_t id) {
    for (const auto candidate : kAccountPacketIds) {
        if (id == candidate) return true;
    }
    return false;
}

uint16_t ReadBig16(const uint8_t* data) {
    return static_cast<uint16_t>((static_cast<uint16_t>(data[0]) << 8) | data[1]);
}

bool ValidateRecord(const uint8_t* record, size_t length, uint16_t& message_id, uint8_t& flags) {
    if (record == nullptr || length < kHeaderSize || length > kMaximumRecord) {
        return false;
    }
    flags = record[4];
    message_id = ReadBig16(record + 5);
    if ((flags & ~kKnownFlags) != 0 || message_id == 0) {
        return false;
    }
    return (flags & kFlagRc4) == 0 || (flags & kFlagGcm) == 0;
}

}  // namespace

Decoder::Decoder(PublishFn publish, void* context, const Options& options)
    : publish_(publish), context_(context), options_(options) {}

bool Decoder::PublishInbound(const uint8_t* record, size_t length, uint64_t timestamp_ns) {
    ++stats_.inbound_records;
    uint16_t message_id = 0;
    uint8_t flags = 0;
    if (!ValidateRecord(record, length, message_id, flags)) {
        ++stats_.invalid;
        return false;
    }
    if (IsAccountPacket(message_id)) return true;
    // UnPackHeader already authenticated, decrypted and expanded the body, so
    // the compression bit is historical and the bytes at offset 25 are final.
    const uint8_t* body = record + kHeaderSize;
    const size_t body_size = length - kHeaderSize;
    if (body_size > options_.maximum_body) {
        ++stats_.invalid;
        return false;
    }
    return Publish(Direction::ServerToClient, message_id, timestamp_ns, body, body_size);
}

bool Decoder::PublishOutbound(const uint8_t* record, size_t length, uint64_t timestamp_ns) {
    ++stats_.outbound_records;
    uint16_t message_id = 0;
    uint8_t flags = 0;
    if (!ValidateRecord(record, length, message_id, flags)) {
        ++stats_.invalid;
        return false;
    }

    if (IsAccountPacket(message_id)) return true;
    const uint8_t protection = flags & (kFlagRc4 | kFlagGcm);
    const uint8_t* body = record + kHeaderSize;
    size_t body_size = length - kHeaderSize;

    if (protection == 0) {
        // The serializer applied the repeating XOR to bytes 7..end. The table
        // is a fixed public constant, not a session key.
        scratch_.assign(record, record + length);
        XorRecord(scratch_.data(), scratch_.size(), options_.xor_table);
        body = scratch_.data() + kHeaderSize;
        ++stats_.xor_decoded;
    } else if (protection == kFlagGcm) {
        // SerializeMessage leaves GCM records in plaintext; Pack seals them
        // afterwards, so this copy is already decoded.
    } else {
        // Legacy RC4 is transformed inside the serializer. The retained live
        // captures contain no RC4 records, so they are not reconstructed here.
        ++stats_.rc4_skipped;
        return false;
    }

    if ((flags & kFlagCompress) != 0) {
        ++stats_.compressed;
        std::vector<uint8_t> expanded;
        if (!Inflate(body, body_size, expanded)) {
            ++stats_.lz4_failed;
            return false;
        }
        return Publish(Direction::ClientToServer, message_id, timestamp_ns, expanded.data(),
                       expanded.size());
    }
    return Publish(Direction::ClientToServer, message_id, timestamp_ns, body, body_size);
}

bool Decoder::Publish(Direction direction, uint16_t message_id, uint64_t timestamp_ns,
                      const uint8_t* body, size_t body_size) {
    if (body_size > options_.maximum_body) {
        ++stats_.invalid;
        return false;
    }
    if (publish_ != nullptr) {
        publish_(context_, direction, message_id, timestamp_ns, body, body_size);
    }
    ++stats_.published;
    return true;
}

bool Decoder::Inflate(const uint8_t* source, size_t size, std::vector<uint8_t>& output) {
    if (source == nullptr || size == 0) {
        return false;
    }
    output.resize(options_.maximum_body);
    size_t produced = 0;
    if (!Lz4BlockDecode(source, size, output.data(), output.size(), produced)) {
        output.clear();
        return false;
    }
    output.resize(produced);
    return true;
}

}  // namespace azur
