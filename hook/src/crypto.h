#pragma once

#include <cstddef>
#include <cstdint>

namespace azur {

// The repeating XOR table used by the flag-zero startup path.
struct XorTable {
    const uint8_t* bytes = nullptr;
    size_t size = 0;
};

// Applies the repeating XOR to record bytes 7 through the end in place.
void XorRecord(uint8_t* record, size_t length, const XorTable& table);

// Raw LZ4 block decoder used for outbound records the client compressed before
// sealing. Inbound records arrive already expanded.
bool Lz4BlockDecode(const uint8_t* source, size_t source_size, uint8_t* destination,
                    size_t destination_capacity, size_t& output_size);

}  // namespace azur
