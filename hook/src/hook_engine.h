#pragma once

#include <windows.h>

#include <cstddef>
#include <cstdint>

namespace azur {

struct InlineHook {
    void* target = nullptr;
    void* trampoline = nullptr;
    void* relay = nullptr;
    uint8_t original[16] = {};
    size_t copied = 0;
    bool installed = false;
};

// Installs an E9 detour over the target's first expected_size bytes. Those
// bytes must cover whole instructions (at least one instruction, at least five
// bytes) and are copied to a trampoline within +-2 GiB of the target, followed
// by a jump back to target + expected_size. The remaining detour bytes after
// the E9+rel32 are NOPs. continue_slot receives the trampoline address before
// the detour becomes reachable.
bool InstallInlineHook(InlineHook& hook, void* target, const uint8_t* expected,
                       size_t expected_size, void* replacement, void** continue_slot);

// Restores the original bytes while all other process threads are suspended.
// Returns false and leaves the hook marked installed when the write fails or a
// thread is executing inside the patched region.
bool RemoveInlineHook(InlineHook& hook);

// Human-readable reason for the most recent InstallInlineHook failure.
const char* LastHookError();

}  // namespace azur
