#pragma once

#include <windows.h>

#include <cstddef>
#include <cstdint>

namespace azur {

struct InlineHook {
    void* target = nullptr;
    void* trampoline = nullptr;
    void* relay = nullptr;
    uint8_t original[8] = {};
    size_t copied = 0;
    bool installed = false;
};

// Installs a five-byte E9 detour at the target. The first instruction at the
// target must be exactly five bytes long; that instruction is copied to a
// trampoline allocated within +-2 GiB of the target, followed by a jump back to
// target + 5. continue_slot receives the trampoline address before the detour
// becomes reachable.
bool InstallInlineHook(InlineHook& hook, void* target, const uint8_t* expected,
                       size_t expected_size, void* replacement, void** continue_slot);

// Restores the original bytes while all other process threads are suspended.
// Returns false and leaves the hook marked installed when the write fails or a
// thread is executing inside the patched region.
bool RemoveInlineHook(InlineHook& hook);

// Human-readable reason for the most recent InstallInlineHook failure.
const char* LastHookError();

}  // namespace azur
