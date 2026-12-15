#include <windows.h>
#include <bcrypt.h>

#include <algorithm>
#include <chrono>
#include <cstring>
#include <iterator>
#include <new>
#include <set>
#include <string>

#include "common.h"
#include "producer.h"
#include "targets.h"

extern "C" void AzurUnPackPacketStub();
extern "C" void AzurSerializeMessageStub();
extern "C" void* g_azur_unpack_continue = nullptr;
extern "C" void* g_azur_serialize_continue = nullptr;

namespace azur {
namespace {

constexpr size_t kMaximumQueueItems = 8192;
constexpr size_t kMaximumQueueBytes = 32 * 1024 * 1024;
constexpr DWORD kGameAssemblyWaitMs = 200;

using StreamArrayFn = void*(__fastcall*)(void* buffer, int32_t argument);
using StreamLengthFn = int32_t(__fastcall*)(void* buffer, int32_t argument);

std::atomic<Producer*> g_producer{nullptr};
StreamArrayFn g_stream_array = nullptr;
StreamLengthFn g_stream_length = nullptr;

// Reads the decoded application record out of a Translator StreamBuffer.
// offset selects the send (0x60) or receive (0x68) buffer. known_length is the
// serializer return value for outbound records; inbound records use the
// stream's logical length.
bool ReadStreamRecord(void* translator, uint32_t offset, int32_t known_length,
                      std::vector<uint8_t>& record) {
    if (translator == nullptr || g_stream_array == nullptr || g_stream_length == nullptr) {
        return false;
    }
    __try {
        void* buffer = *reinterpret_cast<void**>(static_cast<uint8_t*>(translator) + offset);
        if (buffer == nullptr) {
            return false;
        }
        void* array = g_stream_array(buffer, 0);
        if (array == nullptr) {
            return false;
        }
        const int32_t array_length =
            *reinterpret_cast<int32_t*>(static_cast<uint8_t*>(array) +
                                        targets::kIl2CppArrayLength);
        int32_t length = known_length;
        if (length < 0) {
            length = g_stream_length(buffer, 0);
        }
        if (length < static_cast<int32_t>(targets::kHeaderSize) ||
            length > static_cast<int32_t>(targets::kMaximumRecord) || array_length < length) {
            return false;
        }
        const auto* data = static_cast<uint8_t*>(array) + targets::kIl2CppArrayData;
        record.assign(data, data + length);
        return true;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return false;
    }
}

}  // namespace

extern "C" void AzurObserveDecodedReceive(void* translator) {
    auto* producer = g_producer.load(std::memory_order_acquire);
    if (producer == nullptr) {
        return;
    }
    std::vector<uint8_t> record;
    const targets::Profile* target = producer->Target();
    if (target == nullptr ||
        !ReadStreamRecord(translator, target->receive_stream_offset, -1, record)) {
        producer->ReportInputLoss();
        return;
    }
    producer->QueueDecodedRecord(Direction::ServerToClient, record.data(), record.size(),
                                 UnixTimeNs());
}

extern "C" void AzurObserveDecodedSend(void* translator, int32_t length) {
    auto* producer = g_producer.load(std::memory_order_acquire);
    if (producer == nullptr) {
        return;
    }
    std::vector<uint8_t> record;
    const targets::Profile* target = producer->Target();
    if (target == nullptr ||
        !ReadStreamRecord(translator, target->send_stream_offset, length, record)) {
        producer->ReportInputLoss();
        return;
    }
    producer->QueueDecodedRecord(Direction::ClientToServer, record.data(), record.size(),
                                 UnixTimeNs());
}

namespace {

bool IsGameProcessHost() {
    wchar_t path[MAX_PATH * 2] = {};
    const DWORD length = GetModuleFileNameW(nullptr, path, static_cast<DWORD>(std::size(path)));
    const wchar_t* name = path;
    if (length != 0) {
        const wchar_t* separator = wcsrchr(path, L'\\');
        if (separator != nullptr) {
            name = separator + 1;
        }
        if (targets::IsGameExecutable(name)) {
            return true;
        }
    }
    // A renamed game executable still hosts the IL2CPP module.
    return GetModuleHandleW(targets::kGameAssemblyNameWide) != nullptr;
}

std::string Sha256File(const wchar_t* path) {
    BCRYPT_ALG_HANDLE algorithm = nullptr;
    if (BCryptOpenAlgorithmProvider(&algorithm, BCRYPT_SHA256_ALGORITHM, nullptr, 0) < 0) {
        return std::string();
    }
    BCRYPT_HASH_HANDLE hash = nullptr;
    std::string result;
    if (BCryptCreateHash(algorithm, &hash, nullptr, 0, nullptr, 0, 0) >= 0) {
        HANDLE file = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING,
                                  FILE_ATTRIBUTE_NORMAL | FILE_FLAG_SEQUENTIAL_SCAN, nullptr);
        if (file != INVALID_HANDLE_VALUE) {
            std::vector<uint8_t> buffer(1024 * 1024);
            bool ok = true;
            for (;;) {
                DWORD read = 0;
                if (!ReadFile(file, buffer.data(), static_cast<DWORD>(buffer.size()), &read,
                              nullptr)) {
                    ok = false;
                    break;
                }
                if (read == 0) {
                    break;
                }
                if (BCryptHashData(hash, buffer.data(), read, 0) < 0) {
                    ok = false;
                    break;
                }
            }
            CloseHandle(file);
            uint8_t digest[32] = {};
            if (ok && BCryptFinishHash(hash, digest, sizeof(digest), 0) >= 0) {
                static const char* digits = "0123456789abcdef";
                result.resize(64);
                for (size_t index = 0; index < sizeof(digest); ++index) {
                    result[index * 2] = digits[digest[index] >> 4];
                    result[index * 2 + 1] = digits[digest[index] & 0x0F];
                }
            }
        }
        BCryptDestroyHash(hash);
    }
    BCryptCloseAlgorithmProvider(algorithm, 0);
    return result;
}

}  // namespace

Producer& Producer::Instance() {
    // Intentionally leaked: worker threads and the pipe server must never be torn
    // down by a CRT exit-time destructor while the process is terminating.
    static Producer* instance = new Producer();
    return *instance;
}

DWORD Producer::Start(const wchar_t* module_path) {
    LogInit(module_path, LogRole::Publisher);
    if (!IsGameProcessHost()) {
        Log("AzurCapture started outside AzurPromilia; producer disabled");
        return ERROR_SUCCESS;
    }
    if (running_.exchange(true)) {
        return ERROR_SUCCESS;
    }
    Log("AzurCapture starting in process %lu", GetCurrentProcessId());
    g_producer = this;

    Options options;
    options.xor_table = XorTable{targets::kXorTable, sizeof(targets::kXorTable)};
    auto* decoder = new (std::nothrow) Decoder(&Producer::PublishCallback, this, options);
    if (decoder == nullptr) {
        last_error_ = ERROR_NOT_ENOUGH_MEMORY;
        running_ = false;
        g_producer = nullptr;
        Log("Could not allocate the packet decoder");
        return ERROR_NOT_ENOUGH_MEMORY;
    }
    decoder_.store(decoder, std::memory_order_release);

    // The publisher pipe is created only after both decode hooks are installed.
    // The injector treats the pipe as proof of success, so exposing it earlier
    // would report an attach even when the audited hooks were rejected.
    setup_thread_ = std::thread(&Producer::SetupThreadMain, this);
    decode_thread_ = std::thread(&Producer::DecodeThreadMain, this);
    return ERROR_SUCCESS;
}

void Producer::Stop() {
    const bool was_running = running_.exchange(false);
    queue_ready_.notify_all();
    // Stop accepting new records, then finish any in-progress installation
    // before restoring the patched entry points.
    g_producer = nullptr;
    if (setup_thread_.joinable()) {
        setup_thread_.join();
    }
    const bool restored = RemoveHooks();
    if (decode_thread_.joinable()) {
        decode_thread_.join();
    }
    if (!restored) {
        Log("AzurCapture stopped, but one or more decode detours could not be restored");
    } else if (was_running) {
        Log("AzurCapture stopped; decode hooks restored");
    }
}

void Producer::RequestStop() {
    g_producer = nullptr;
    running_ = false;
    queue_ready_.notify_all();
}

void Producer::ReportInputLoss() { ++loss_generation_; }

void Producer::SetupThreadMain() {
    while (running_) {
        game_ = GetModuleHandleW(targets::kGameAssemblyNameWide);
        if (game_ != nullptr) {
            game_found_ = true;
            break;
        }
        Sleep(kGameAssemblyWaitMs);
    }
    if (!running_ || game_ == nullptr) {
        return;
    }
    Log("GameAssembly.dll at %p", game_);
    if (!VerifyModuleHash()) {
        last_error_ = ERROR_INVALID_DATA;
        Log("GameAssembly.dll does not match a supported regional build; hooks not installed");
        RequestStop();
        return;
    }
    if (!InstallHooks()) {
        RequestStop();
        return;
    }
    const DWORD pipe_status = pipe_.Start();
    if (pipe_status != ERROR_SUCCESS) {
        last_error_ = pipe_status;
        Log("Capture pipe startup failed status=%lu", pipe_status);
        RequestStop();
        // Hooks are already installed; leave the game with its original code.
        RemoveHooks();
        return;
    }
    pipe_started_ = true;
    Log("Capture pipe ready as \\\\.\\pipe\\azur-capture-v2-%lu", GetCurrentProcessId());
}

bool Producer::InstallHooks() {
    if (game_ == nullptr || !running_) {
        return false;
    }

    const targets::Profile* target = target_.load(std::memory_order_acquire);
    if (target == nullptr) {
        Log("No regional target profile is selected; no hooks installed");
        last_error_ = ERROR_INVALID_DATA;
        return false;
    }

    auto* unpack = reinterpret_cast<uint8_t*>(game_) + target->unpack_packet_rva;
    auto* serialize = reinterpret_cast<uint8_t*>(game_) + target->serialize_message_rva;
    if (std::memcmp(unpack, target->unpack_packet_prologue,
                    target->unpack_packet_prologue_size) != 0 ||
        std::memcmp(serialize, target->serialize_message_prologue,
                    target->serialize_message_prologue_size) != 0) {
        Log("Decode-point prologue does not match the selected regional build; no hooks installed");
        last_error_ = ERROR_INVALID_DATA;
        return false;
    }

    g_stream_array = reinterpret_cast<StreamArrayFn>(
        reinterpret_cast<uint8_t*>(game_) + target->stream_buffer_rva);
    g_stream_length = reinterpret_cast<StreamLengthFn>(
        reinterpret_cast<uint8_t*>(game_) + target->stream_length_rva);

    bool receive_ok = false;
    for (int attempt = 0; attempt < 4; ++attempt) {
        receive_ok = InstallInlineHook(
            unpack_packet_hook_, unpack, target->unpack_packet_prologue,
            target->unpack_packet_prologue_size,
            reinterpret_cast<void*>(&AzurUnPackPacketStub), &g_azur_unpack_continue);
        if (receive_ok) {
            break;
        }
        Sleep(2);
    }
    if (!receive_ok) {
        const auto* bytes = static_cast<const uint8_t*>(unpack);
        last_error_ = ERROR_INVALID_FUNCTION;
        Log("UnPackPacket detour failed: %s; target bytes=%02X %02X %02X %02X %02X %02X %02X %02X",
            LastHookError(), bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5],
            bytes[6], bytes[7]);
        return false;
    }
    bool send_ok = false;
    for (int attempt = 0; attempt < 4; ++attempt) {
        send_ok = InstallInlineHook(
            serialize_message_hook_, serialize, target->serialize_message_prologue,
            target->serialize_message_prologue_size,
            reinterpret_cast<void*>(&AzurSerializeMessageStub), &g_azur_serialize_continue);
        if (send_ok) {
            break;
        }
        Sleep(2);
    }
    if (!send_ok) {
        // Do not leave a half-installed pair behind.
        last_error_ = ERROR_INVALID_FUNCTION;
        Log("SerializeMessage detour failed: %s", LastHookError());
        if (RemoveInlineHook(unpack_packet_hook_)) {
            Log("SerializeMessage detour failed; UnPackPacket detour rolled back");
        } else {
            last_error_ = ERROR_WRITE_FAULT;
            // The inbound detour is still live; report that honestly rather than
            // claiming a clean rollback.
            hooks_installed_ = unpack_packet_hook_.installed;
            Log("SerializeMessage detour failed and the UnPackPacket rollback failed; "
                "the inbound detour remains active");
        }
        return false;
    }

    hooks_installed_ = true;
    Log("Decode hooks installed for %s: UnPackPacket=1 SerializeMessage=1", target->name);
    return true;
}

bool Producer::RemoveHooks() {
    auto restore = [](InlineHook& hook) {
        for (int attempt = 0; attempt < 3; ++attempt) {
            if (RemoveInlineHook(hook)) {
                return true;
            }
            // A game thread may have been suspended with its instruction
            // pointer inside the patched entry bytes. Let it move on and retry.
            Sleep(1);
        }
        return false;
    };
    bool restored = true;
    if (unpack_packet_hook_.installed && !restore(unpack_packet_hook_)) {
        restored = false;
        last_error_ = ERROR_WRITE_FAULT;
        Log("Could not restore the UnPackPacket entry point");
    }
    if (serialize_message_hook_.installed && !restore(serialize_message_hook_)) {
        restored = false;
        last_error_ = ERROR_WRITE_FAULT;
        Log("Could not restore the SerializeMessage entry point");
    }
    hooks_installed_ = unpack_packet_hook_.installed || serialize_message_hook_.installed;
    return restored;
}

bool Producer::VerifyModuleHash() {
    wchar_t path[MAX_PATH * 2] = {};
    if (GetModuleFileNameW(game_, path, static_cast<DWORD>(std::size(path))) == 0) {
        return false;
    }
    const std::string hash = Sha256File(path);
    if (hash.empty()) {
        Log("Could not hash %s", ToUtf8(path).c_str());
        return false;
    }
    const targets::Profile* profile = targets::FindProfile(hash.c_str());
    hash_verified_ = profile != nullptr;
    target_.store(profile, std::memory_order_release);
    Log("GameAssembly.dll SHA-256 %s (%s)", hash.c_str(),
        profile != nullptr ? profile->name : "matches no supported regional build");
    return profile != nullptr;
}

void Producer::QueueDecodedRecord(Direction direction, const uint8_t* record, size_t length,
                                  uint64_t timestamp_ns) {
    if (!running_) {
        return;
    }
    if (record == nullptr || length < targets::kHeaderSize ||
        length > targets::kMaximumRecord) {
        ++dropped_;
        ReportInputLoss();
        return;
    }
    Item item;
    item.direction = direction;
    item.timestamp_ns = timestamp_ns;
    item.record.assign(record, record + length);
    Enqueue(std::move(item));
}

void Producer::Enqueue(Item&& item) {
    std::lock_guard guard(queue_mutex_);
    while (!queue_.empty() &&
           (queue_.size() >= kMaximumQueueItems ||
            queue_bytes_ + item.record.size() > kMaximumQueueBytes)) {
        queue_bytes_ -= queue_.front().record.size();
        queue_.pop_front();
        ++dropped_;
        ReportInputLoss();
    }
    queue_bytes_ += item.record.size();
    queue_.push_back(std::move(item));
    ++captured_;
    queue_ready_.notify_one();
}

void Producer::DecodeThreadMain() {
    Decoder* const decoder = decoder_.load(std::memory_order_acquire);
    if (decoder == nullptr) {
        return;
    }
    auto publish = [&](const Item& item) {
        const bool published =
            item.direction == Direction::ServerToClient
                ? decoder->PublishInbound(item.record.data(), item.record.size(),
                                          item.timestamp_ns)
                : decoder->PublishOutbound(item.record.data(), item.record.size(),
                                           item.timestamp_ns);
        if (!published) {
            // Invalid, skipped or unexpandable records must not look like a
            // gap-free stream to the analyzer.
            ReportInputLoss();
        }
    };
    auto report_loss = [this] {
        const uint64_t generation = loss_generation_.load(std::memory_order_acquire);
        if (generation == loss_reported_.load(std::memory_order_acquire) || !pipe_started_) {
            return;
        }
        // Only clear the pending generation once the pipe accepted the notice.
        // A loss that arrives while reporting increments the generation again.
        if (pipe_.ReportInputLoss() == ERROR_SUCCESS) {
            loss_reported_.store(generation, std::memory_order_release);
        }
    };

    uint64_t last_stats = GetTickCount64();
    while (running_) {
        std::deque<Item> items;
        {
            std::unique_lock lock(queue_mutex_);
            queue_ready_.wait_for(lock, std::chrono::milliseconds(200),
                                  [this] { return !queue_.empty() || !running_; });
            items.swap(queue_);
            queue_bytes_ = 0;
        }
        for (const Item& item : items) {
            publish(item);
        }
        report_loss();
        const uint64_t now = GetTickCount64();
        if (now - last_stats >= 10000) {
            last_stats = now;
            LogStats();
        }
    }
    std::deque<Item> remaining;
    {
        std::lock_guard guard(queue_mutex_);
        remaining.swap(queue_);
        queue_bytes_ = 0;
    }
    for (const Item& item : remaining) {
        publish(item);
    }
    report_loss();
    pipe_.Stop();
    pipe_started_ = false;
}

void Producer::LogStats() {
    Decoder* const decoder = decoder_.load(std::memory_order_acquire);
    if (decoder == nullptr) {
        return;
    }
    const RecordStats& stats = decoder->stats();
    Log("stats inbound=%llu outbound=%llu published=%llu xor=%llu compressed=%llu "
        "lz4_failed=%llu rc4_skipped=%llu invalid=%llu dropped=%llu",
        static_cast<unsigned long long>(stats.inbound_records.load()),
        static_cast<unsigned long long>(stats.outbound_records.load()),
        static_cast<unsigned long long>(stats.published.load()),
        static_cast<unsigned long long>(stats.xor_decoded.load()),
        static_cast<unsigned long long>(stats.compressed.load()),
        static_cast<unsigned long long>(stats.lz4_failed.load()),
        static_cast<unsigned long long>(stats.rc4_skipped.load()),
        static_cast<unsigned long long>(stats.invalid.load()),
        static_cast<unsigned long long>(stats.dropped.load()));
}

void Producer::PublishCallback(void* context, Direction direction, uint16_t message_id,
                               uint64_t timestamp_ns, const uint8_t* body, size_t body_size) {
    auto* self = static_cast<Producer*>(context);
    if (self == nullptr) {
        return;
    }
    const DWORD status = self->pipe_.Publish(static_cast<uint32_t>(direction), message_id,
                                             timestamp_ns, body, static_cast<uint32_t>(body_size));
    if (status == ERROR_SUCCESS) {
        static std::set<uint64_t> logged_ids;
        const uint64_t key = (static_cast<uint64_t>(direction) << 32) | message_id;
        if (logged_ids.insert(key).second) {
            Log("first publish direction=%u message_id=%u", static_cast<uint32_t>(direction),
                message_id);
        }
        ++self->published_;
    } else if (status == ERROR_NOT_ENOUGH_QUOTA) {
        // The publisher queue dropped this record; the analyzer must see a loss
        // notice rather than an apparently complete stream.
        self->ReportInputLoss();
    } else if (status == ERROR_ACCESS_DENIED) {
        static std::set<uint64_t> denied_ids;
        const uint64_t key = (static_cast<uint64_t>(direction) << 32) | message_id;
        if (denied_ids.insert(key).second) {
            Log("no subscribers direction=%u message_id=%u", static_cast<uint32_t>(direction),
                message_id);
        }
    } else if (status != ERROR_PIPE_NOT_CONNECTED) {
        self->last_error_ = status;
    }
}

void Producer::FillStatus(HookStatus& status) {
    status.version = 1;
    status.flags = 0;
    if (pipe_started_) {
        status.flags |= kStatusPipeStarted;
    }
    if (game_found_) {
        status.flags |= kStatusGameAssemblyFound;
    }
    if (hooks_installed_) {
        status.flags |= kStatusHooksInstalled;
    }
    if (hash_verified_) {
        status.flags |= kStatusHashVerified;
    }
    {
        std::lock_guard guard(queue_mutex_);
        status.queued = queue_.size();
    }
    status.captured = captured_.load();
    status.published = published_.load();
    status.dropped = dropped_.load();
    if (Decoder* const decoder = decoder_.load(std::memory_order_acquire)) {
        const RecordStats& stats = decoder->stats();
        status.records = stats.inbound_records.load() + stats.outbound_records.load();
        status.pending = 0;
        status.auth_failed = 0;
        status.invalid = stats.invalid.load();
        status.dropped += stats.dropped.load();
    }
    status.last_error = last_error_.load();
}

}  // namespace azur





