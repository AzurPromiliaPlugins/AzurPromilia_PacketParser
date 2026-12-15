#include "hook_engine.h"

#include <tlhelp32.h>

#include <algorithm>
#include <cstring>
#include <vector>

namespace azur {
namespace {

constexpr size_t kMinimumPatchSize = 5;

const char* g_last_error = "no hook attempt";

void SetError(const char* reason) {
    g_last_error = reason;
}

void* AllocateNear(void* target, size_t size) {
    SYSTEM_INFO info;
    GetSystemInfo(&info);
    const uintptr_t granularity =
        info.dwAllocationGranularity != 0 ? info.dwAllocationGranularity : 0x10000;
    const uintptr_t base = reinterpret_cast<uintptr_t>(target) & ~(granularity - 1);
    constexpr uintptr_t max_distance = 0x60000000ull;
    for (uintptr_t delta = granularity; delta < max_distance; delta += granularity) {
        const uintptr_t candidates[2] = {base + delta, base - delta};
        for (uintptr_t candidate : candidates) {
            if (candidate < 0x10000) {
                continue;
            }
            void* memory = VirtualAlloc(reinterpret_cast<void*>(candidate), size,
                                        MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
            if (memory != nullptr) {
                return memory;
            }
        }
    }
    return nullptr;
}

bool WriteCode(void* destination, const void* source, size_t size) {
    DWORD old_protection = 0;
    if (!VirtualProtect(destination, size, PAGE_EXECUTE_READWRITE, &old_protection)) {
        return false;
    }
    std::memcpy(destination, source, size);
    FlushInstructionCache(GetCurrentProcess(), destination, size);
    DWORD ignored = 0;
    VirtualProtect(destination, size, old_protection, &ignored);
    return std::memcmp(destination, source, size) == 0;
}

// Suspends every other thread in the process while an entry point is rewritten.
// New threads are picked up on a second pass so a starting worker cannot execute
// a half-written instruction.
class ThreadFreezer {
public:
    ThreadFreezer() = default;
    ~ThreadFreezer() { ResumeAll(); }

    bool SuspendAll() {
        const DWORD current = GetCurrentThreadId();
        // Reserve before any thread is suspended: push_back must not allocate
        // while another thread could be holding the process heap lock.
        entries_.reserve(1024);
        for (int pass = 0; pass < 16; ++pass) {
            HANDLE snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
            if (snapshot == INVALID_HANDLE_VALUE) {
                ResumeAll();
                return false;
            }
            bool added = false;
            THREADENTRY32 entry{};
            entry.dwSize = sizeof(entry);
            if (Thread32First(snapshot, &entry)) {
                do {
                    if (entry.th32OwnerProcessID != GetCurrentProcessId() ||
                        entry.th32ThreadID == current) {
                        continue;
                    }
                    if (std::any_of(entries_.begin(), entries_.end(),
                                    [&](const Entry& item) {
                                        return item.id == entry.th32ThreadID;
                                    })) {
                        continue;
                    }
                    HANDLE thread = OpenThread(
                        THREAD_SUSPEND_RESUME | THREAD_GET_CONTEXT | THREAD_QUERY_INFORMATION,
                        FALSE, entry.th32ThreadID);
                    if (thread == nullptr) {
                        // The snapshot can list a thread that just exited, and
                        // anti-cheat-owned threads can deny even THREAD_QUERY.
                        // Skip them instead of refusing the hook entirely.
                        continue;
                    }
                    if (SuspendThread(thread) == static_cast<DWORD>(-1)) {
                        CloseHandle(thread);
                        continue;
                    }
                    if (entries_.size() == entries_.capacity()) {
                        ResumeThread(thread);
                        CloseHandle(thread);
                        ResumeAll();
                        return false;
                    }
                    entries_.push_back(Entry{entry.th32ThreadID, thread});
                    added = true;
                } while (Thread32Next(snapshot, &entry));
            }
            CloseHandle(snapshot);
            if (!added) {
                return true;
            }
        }
        // Four passes still found new threads: do not patch while a worker may
        // have escaped suspension.
        ResumeAll();
        return false;
    }

    void ResumeAll() {
        for (auto it = entries_.rbegin(); it != entries_.rend(); ++it) {
            ResumeThread(it->handle);
            CloseHandle(it->handle);
        }
        entries_.clear();
    }

    // A thread suspended with its instruction pointer inside the bytes being
    // replaced would resume on changed code.
    bool AnyInside(uintptr_t start, size_t size) const {
        for (const Entry& item : entries_) {
            CONTEXT context{};
            context.ContextFlags = CONTEXT_CONTROL;
            if (!GetThreadContext(item.handle, &context)) {
                // Access-denied system/anti-cheat threads are skipped.
                continue;
            }
            const uintptr_t instruction = static_cast<uintptr_t>(context.Rip);
            if (instruction >= start && instruction < start + size) {
                return true;
            }
        }
        return false;
    }

private:
    struct Entry {
        DWORD id;
        HANDLE handle;
    };
    std::vector<Entry> entries_;
};

bool PatchCode(void* destination, const void* source, size_t size) {
    ThreadFreezer freezer;
    if (!freezer.SuspendAll()) {
        SetError("could not suspend game threads");
        return false;
    }
    if (freezer.AnyInside(reinterpret_cast<uintptr_t>(destination), size)) {
        SetError("a game thread is executing inside the entry point");
        return false;
    }
    if (!WriteCode(destination, source, size)) {
        SetError("writing or verifying the entry point failed");
        return false;
    }
    return true;
}

}  // namespace

bool InstallInlineHook(InlineHook& hook, void* target, const uint8_t* expected,
                       size_t expected_size, void* replacement, void** continue_slot) {
    if (hook.installed || target == nullptr || replacement == nullptr || continue_slot == nullptr) {
        SetError("invalid hook arguments");
        return false;
    }
    if (expected == nullptr || expected_size < kMinimumPatchSize ||
        expected_size > sizeof(hook.original) ||
        std::memcmp(target, expected, expected_size) != 0) {
        SetError("entry-point prologue does not match the audited build");
        return false;
    }

    void* trampoline = AllocateNear(target, 64);
    if (trampoline == nullptr) {
        SetError("could not allocate a trampoline within 2 GiB");
        return false;
    }

    auto* code = static_cast<uint8_t*>(trampoline);
    std::memcpy(code, target, expected_size);
    code[expected_size] = 0xE9;
    const int64_t back_distance =
        reinterpret_cast<int64_t>(static_cast<uint8_t*>(target) + expected_size) -
        reinterpret_cast<int64_t>(static_cast<uint8_t*>(trampoline) + expected_size + 5);
    if (back_distance < INT32_MIN || back_distance > INT32_MAX) {
        SetError("trampoline is outside the rel32 range");
        VirtualFree(trampoline, 0, MEM_RELEASE);
        return false;
    }
    const int32_t back32 = static_cast<int32_t>(back_distance);
    std::memcpy(code + expected_size + 1, &back32, sizeof(back32));
    FlushInstructionCache(GetCurrentProcess(), trampoline, 32);

    uint8_t patch[sizeof(hook.original)] = {};
    std::memset(patch, 0x90, expected_size);
    patch[0] = 0xE9;
    int64_t distance =
        reinterpret_cast<int64_t>(replacement) -
        reinterpret_cast<int64_t>(static_cast<uint8_t*>(target) + 5);
    void* relay = nullptr;
    if (distance < INT32_MIN || distance > INT32_MAX) {
        // The DLL can be loaded far outside GameAssembly's rel32 range. Put a
        // small absolute-jump relay near the target and point E9 at that.
        relay = AllocateNear(target, 32);
        if (relay == nullptr) {
            SetError("could not allocate a relay stub within 2 GiB");
            VirtualFree(trampoline, 0, MEM_RELEASE);
            return false;
        }
        uint8_t absolute[12] = {0x48, 0xB8, 0, 0, 0, 0, 0, 0, 0, 0, 0xFF, 0xE0};
        std::memcpy(absolute + 2, &replacement, sizeof(replacement));
        std::memcpy(relay, absolute, sizeof(absolute));
        FlushInstructionCache(GetCurrentProcess(), relay, sizeof(absolute));
        distance = reinterpret_cast<int64_t>(relay) -
                   reinterpret_cast<int64_t>(static_cast<uint8_t*>(target) + 5);
        if (distance < INT32_MIN || distance > INT32_MAX) {
            SetError("relay stub is outside the rel32 range");
            VirtualFree(relay, 0, MEM_RELEASE);
            VirtualFree(trampoline, 0, MEM_RELEASE);
            return false;
        }
    }
    const int32_t patch32 = static_cast<int32_t>(distance);
    std::memcpy(patch + 1, &patch32, sizeof(patch32));

    std::memcpy(hook.original, target, expected_size);
    // Publish the continuation before the detour becomes reachable.
    *continue_slot = trampoline;
    if (!PatchCode(target, patch, expected_size)) {
        // If the failed write did not leave the entry point untouched, restore
        // it before releasing the trampoline.
        if (PatchCode(target, hook.original, expected_size)) {
            *continue_slot = nullptr;
            if (relay != nullptr) {
                VirtualFree(relay, 0, MEM_RELEASE);
            }
            VirtualFree(trampoline, 0, MEM_RELEASE);
        }
        return false;
    }
    hook.target = target;
    hook.trampoline = trampoline;
    hook.relay = relay;
    hook.copied = expected_size;
    hook.installed = true;
    return true;
}

bool RemoveInlineHook(InlineHook& hook) {
    if (!hook.installed) {
        return true;
    }
    if (!PatchCode(hook.target, hook.original, hook.copied)) {
        return false;
    }
    // Keep the trampoline mapped: a thread already inside it must finish.
    hook.installed = false;
    hook.target = nullptr;
    hook.trampoline = nullptr;
    hook.relay = nullptr;
    return true;
}

const char* LastHookError() {
    return g_last_error;
}

}  // namespace azur
