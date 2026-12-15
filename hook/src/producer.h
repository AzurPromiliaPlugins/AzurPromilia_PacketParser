#pragma once

#include <windows.h>

#include <atomic>
#include <condition_variable>
#include <cstdint>
#include <deque>
#include <memory>
#include <mutex>
#include <thread>
#include <vector>

#include "hook_engine.h"
#include "pipe_server.h"
#include "protocol.h"
#include "targets.h"

namespace azur {

enum : uint32_t {
    kStatusPipeStarted = 1u << 0,
    kStatusGameAssemblyFound = 1u << 1,
    kStatusHooksInstalled = 1u << 2,
    kStatusHashVerified = 1u << 3,
};

struct HookStatus {
    uint32_t version;
    uint32_t flags;
    uint64_t queued;
    uint64_t captured;
    uint64_t published;
    uint64_t dropped;
    uint64_t records;
    uint64_t pending;
    uint64_t auth_failed;
    uint64_t invalid;
    uint32_t last_error;
};

class Producer {
public:
    static Producer& Instance();

    // module_path is the provider file this image was mapped from; it only
    // selects the diagnostic log directory.
    DWORD Start(const wchar_t* module_path);
    void Stop();
    void RequestStop();
    void FillStatus(HookStatus& status);
    void ReportInputLoss();
    const targets::Profile* Target() const {
        return target_.load(std::memory_order_acquire);
    }

    // Called from the game threads through the decode-point hooks. Safe to call
    // after Stop.
    void QueueDecodedRecord(Direction direction, const uint8_t* record, size_t length,
                            uint64_t timestamp_ns);

private:
    Producer() = default;
    Producer(const Producer&) = delete;
    Producer& operator=(const Producer&) = delete;

    struct Item {
        Direction direction = Direction::ServerToClient;
        uint64_t timestamp_ns = 0;
        std::vector<uint8_t> record;
    };

    void SetupThreadMain();
    bool InstallHooks();
    bool RemoveHooks();
    void DecodeThreadMain();
    bool VerifyModuleHash();
    void LogStats();
    void Enqueue(Item&& item);

    HMODULE game_ = nullptr;
    std::atomic<bool> running_{false};
    std::atomic<bool> pipe_started_{false};
    std::atomic<bool> game_found_{false};
    std::atomic<bool> hooks_installed_{false};
    std::atomic<bool> hash_verified_{false};
    std::atomic<const targets::Profile*> target_{nullptr};
    std::atomic<uint64_t> loss_generation_{0};
    std::atomic<uint64_t> loss_reported_{0};
    std::atomic<uint32_t> last_error_{0};
    std::atomic<uint64_t> captured_{0};
    std::atomic<uint64_t> published_{0};
    std::atomic<uint64_t> dropped_{0};

    PipeServer pipe_;
    std::atomic<Decoder*> decoder_{nullptr};

    std::thread setup_thread_;
    std::thread decode_thread_;

    std::mutex queue_mutex_;
    std::condition_variable queue_ready_;
    std::deque<Item> queue_;
    size_t queue_bytes_ = 0;

    InlineHook unpack_packet_hook_;
    InlineHook serialize_message_hook_;

    static void PublishCallback(void* context, Direction direction, uint16_t message_id,
                                uint64_t timestamp_ns, const uint8_t* body, size_t body_size);
};

}  // namespace azur
