#pragma once

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <vector>

#include "crypto.h"

namespace azur {

enum class Direction : uint8_t {
    ClientToServer = 1,
    ServerToClient = 2,
};

using PublishFn = void (*)(void* context, Direction direction, uint16_t message_id,
                           uint64_t timestamp_ns, const uint8_t* body, size_t body_size);

struct RecordStats {
    std::atomic<uint64_t> inbound_records{0};
    std::atomic<uint64_t> outbound_records{0};
    std::atomic<uint64_t> published{0};
    std::atomic<uint64_t> invalid{0};
    std::atomic<uint64_t> xor_decoded{0};
    std::atomic<uint64_t> compressed{0};
    std::atomic<uint64_t> lz4_failed{0};
    std::atomic<uint64_t> rc4_skipped{0};
    std::atomic<uint64_t> dropped{0};
};

struct Options {
    XorTable xor_table{};
    size_t maximum_body = 8u * 1024u * 1024u;
};

// Converts the game's already-decoded application records into publisher calls.
// No session key or wire transport is involved. Thread usage: one decoder
// thread; the publish callback runs synchronously on that thread.
class Decoder {
public:
    Decoder(PublishFn publish, void* context, const Options& options);

    // Inbound: Translator.UnPackPacket entry. UnPackHeader has already removed
    // the protection and any LZ4 compression.
    bool PublishInbound(const uint8_t* record, size_t length, uint64_t timestamp_ns);

    // Outbound: after Translator.SerializeMessage. GCM records are plaintext and
    // are sealed later. Flag-zero records have the repeating XOR applied inside
    // the serializer; compressed bodies are still raw LZ4 blocks.
    bool PublishOutbound(const uint8_t* record, size_t length, uint64_t timestamp_ns);

    const RecordStats& stats() const { return stats_; }

private:
    bool Publish(Direction direction, uint16_t message_id, uint64_t timestamp_ns,
                 const uint8_t* body, size_t body_size);
    bool Inflate(const uint8_t* source, size_t size, std::vector<uint8_t>& output);

    PublishFn publish_ = nullptr;
    void* context_ = nullptr;
    Options options_;
    std::vector<uint8_t> scratch_;
    RecordStats stats_;
};

}  // namespace azur
