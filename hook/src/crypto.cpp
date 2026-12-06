#include "crypto.h"

#include <algorithm>
#include <cstring>

namespace azur {
namespace {

constexpr uint8_t kUnencryptedHead = 7;

}  // namespace

void XorRecord(uint8_t* record, size_t length, const XorTable& table) {
    if (record == nullptr || table.bytes == nullptr || table.size == 0 ||
        length <= kUnencryptedHead) {
        return;
    }
    // The lookup starts at floor(record length / 3) and advances once per byte.
    size_t index = (length / 3) % table.size;
    for (size_t offset = kUnencryptedHead; offset < length; ++offset) {
        record[offset] ^= table.bytes[index];
        index = (index + 1) % table.size;
    }
}

bool Lz4BlockDecode(const uint8_t* source, size_t source_size, uint8_t* destination,
                    size_t destination_capacity, size_t& output_size) {
    output_size = 0;
    if (source == nullptr || destination == nullptr) {
        return false;
    }
    size_t input = 0;
    size_t output = 0;
    while (input < source_size) {
        const uint8_t token = source[input++];
        size_t literals = token >> 4;
        if (literals == 15) {
            uint8_t extension = 0;
            do {
                if (input >= source_size) {
                    return false;
                }
                extension = source[input++];
                literals += extension;
            } while (extension == 255);
        }
        if (literals > source_size - input || literals > destination_capacity - output) {
            return false;
        }
        if (literals != 0) {
            std::memcpy(destination + output, source + input, literals);
            input += literals;
            output += literals;
        }
        if (input == source_size) {
            break;
        }
        if (source_size - input < 2) {
            return false;
        }
        const size_t offset = static_cast<size_t>(source[input]) |
                              (static_cast<size_t>(source[input + 1]) << 8);
        input += 2;
        if (offset == 0 || offset > output) {
            return false;
        }
        size_t match = token & 0x0F;
        if (match == 15) {
            uint8_t extension = 0;
            do {
                if (input >= source_size) {
                    return false;
                }
                extension = source[input++];
                match += extension;
            } while (extension == 255);
        }
        match += 4;
        if (match > destination_capacity - output) {
            return false;
        }
        const uint8_t* from = destination + output - offset;
        if (offset >= match) {
            std::memcpy(destination + output, from, match);
        } else {
            for (size_t index = 0; index < match; ++index) {
                destination[output + index] = from[index];
            }
        }
        output += match;
    }
    output_size = output;
    return true;
}

}  // namespace azur
