#include "pipe_server.h"
#include "capture_stream.h"

#include <sddl.h>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdio>
#include <cstring>
#include <deque>
#include <functional>
#include <memory>
#include <mutex>
#include <string>
#include <system_error>
#include <thread>
#include <utility>
#include <vector>

namespace azur {
namespace {

constexpr size_t kMaximumQueueSize = 16 * 1024 * 1024;
constexpr size_t kMaximumQueuedRecords = 256;
constexpr DWORD kMaximumReaders = 8;
constexpr DWORD kHeartbeatIntervalMs = 250;
constexpr uint16_t kStreamVersion = 1;
constexpr uint8_t kRecordKind = 1;
constexpr uint8_t kHeartbeatKind = 2;
constexpr uint8_t kInputLossKind = 3;

struct FrameHeader {
    uint32_t size;
    uint16_t version;
    uint8_t kind;
    uint8_t direction;
    uint64_t sequence;
    uint64_t timestamp_ns;
    uint32_t message_id;
    uint32_t reserved;
};

static_assert(sizeof(FrameHeader) == 32);

struct CloseHandleDeleter {
    void operator()(HANDLE handle) const noexcept {
        if (handle != nullptr) {
            CloseHandle(handle);
        }
    }
};

struct LocalFreeDeleter {
    void operator()(void* memory) const noexcept {
        if (memory != nullptr) {
            LocalFree(memory);
        }
    }
};

using Handle = std::unique_ptr<void, CloseHandleDeleter>;
using LocalMemory = std::unique_ptr<void, LocalFreeDeleter>;

struct PacketRecord {
    uint32_t message_id;
    uint8_t direction;
    uint64_t timestamp_ns;
    std::vector<std::byte> body;
};

struct PipeReader {
    Handle pipe;
    Handle ready;
    Handle io_complete;
    Handle subscription_ready;
    std::thread worker;
    bool connected = false;  // Guarded by the publisher mutex.
    bool all_packets = false;
    std::vector<uint32_t> routes;
    std::deque<std::shared_ptr<const PacketRecord>> records;
    size_t retained_bytes = 0;
    uint64_t sequence = 0;
    bool input_loss = false;
};

uint32_t RouteKey(uint32_t direction, uint32_t message_id) {
    return (direction << 16) | message_id;
}

DWORD CreateCapturePipes(std::array<PipeReader, kMaximumReaders>& readers) {
    HANDLE token_handle = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token_handle)) {
        return GetLastError();
    }
    Handle token(token_handle);

    DWORD token_size = 0;
    if (!GetTokenInformation(token.get(), TokenUser, nullptr, 0, &token_size) &&
        GetLastError() != ERROR_INSUFFICIENT_BUFFER) {
        return GetLastError();
    }
    std::vector<std::byte> token_buffer(token_size);
    if (!GetTokenInformation(token.get(), TokenUser, token_buffer.data(), token_size, &token_size)) {
        return GetLastError();
    }

    const auto* user = reinterpret_cast<const TOKEN_USER*>(token_buffer.data());
    wchar_t* sid = nullptr;
    if (!ConvertSidToStringSidW(user->User.Sid, &sid)) {
        return GetLastError();
    }
    LocalMemory sid_storage(sid);
    const std::wstring sddl = std::wstring(L"D:P(A;;GA;;;") + sid + L")";
    PSECURITY_DESCRIPTOR descriptor = nullptr;
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl.c_str(), SDDL_REVISION_1,
                                                             &descriptor, nullptr)) {
        return GetLastError();
    }
    LocalMemory descriptor_storage(descriptor);
    SECURITY_ATTRIBUTES security{sizeof(SECURITY_ATTRIBUTES), descriptor, FALSE};

    wchar_t path[64];
    swprintf_s(path, L"\\\\.\\pipe\\azur-capture-v2-%lu", GetCurrentProcessId());
    DWORD open_mode = PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED | FILE_FLAG_FIRST_PIPE_INSTANCE;
    for (auto& reader : readers) {
        HANDLE created = CreateNamedPipeW(
            path, open_mode, PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
            kMaximumReaders, 64 * 1024, sizeof(Subscription), 0, &security);
        if (created == INVALID_HANDLE_VALUE) {
            return GetLastError();
        }
        reader.pipe.reset(created);
        open_mode &= ~FILE_FLAG_FIRST_PIPE_INSTANCE;
    }
    return ERROR_SUCCESS;
}

}  // namespace

struct PipeServer::Impl {
    DWORD Start();
    void Stop();
    DWORD ReportInputLoss();
    DWORD Publish(uint32_t direction, uint32_t message_id, uint64_t timestamp_ns, const void* body,
                  uint32_t body_size);

private:
    bool AwaitIo(PipeReader& reader, OVERLAPPED& request, DWORD& size);
    bool Write(PipeReader& reader, const void* data, DWORD size);
    bool ApplySubscriptions(PipeReader& reader, const Subscription& command, DWORD size);
    void ServeClient(PipeReader& reader);
    void Run(PipeReader& reader);

    Handle stop_;
    std::array<PipeReader, kMaximumReaders> readers_;
    std::mutex mutex_;
};

DWORD PipeServer::Impl::Start() {
    DWORD status = CreateCapturePipes(readers_);
    if (status != ERROR_SUCCESS) {
        return status;
    }
    stop_.reset(CreateEventW(nullptr, TRUE, FALSE, nullptr));
    if (!stop_) {
        return GetLastError();
    }
    for (auto& reader : readers_) {
        reader.ready.reset(CreateEventW(nullptr, FALSE, FALSE, nullptr));
        if (!reader.ready) {
            return GetLastError();
        }
        reader.io_complete.reset(CreateEventW(nullptr, TRUE, FALSE, nullptr));
        if (!reader.io_complete) {
            return GetLastError();
        }
        reader.subscription_ready.reset(CreateEventW(nullptr, TRUE, FALSE, nullptr));
        if (!reader.subscription_ready) {
            return GetLastError();
        }
    }
    try {
        for (auto& reader : readers_) {
            reader.worker = std::thread(&PipeServer::Impl::Run, this, std::ref(reader));
        }
    } catch (const std::system_error&) {
        Stop();
        return ERROR_NOT_ENOUGH_MEMORY;
    }
    return ERROR_SUCCESS;
}

void PipeServer::Impl::Stop() {
    if (stop_) {
        SetEvent(stop_.get());
    }
    for (auto& reader : readers_) {
        if (reader.worker.joinable()) {
            reader.worker.join();
        }
    }
}

DWORD PipeServer::Impl::Publish(uint32_t direction, uint32_t message_id, uint64_t timestamp_ns,
                                const void* body, uint32_t body_size) {
    std::lock_guard guard(mutex_);
    const uint32_t key = RouteKey(direction, message_id);
    std::shared_ptr<const PacketRecord> shared;
    bool connected = false;
    try {
        for (auto& reader : readers_) {
            connected |= reader.connected;
            if (!reader.connected ||
                (!reader.all_packets && !std::binary_search(reader.routes.begin(), reader.routes.end(), key))) {
                continue;
            }
            if (!shared) {
                auto record = std::make_shared<PacketRecord>();
                record->message_id = message_id;
                record->direction = static_cast<uint8_t>(direction);
                record->timestamp_ns = timestamp_ns;
                record->body.resize(body_size);
                if (body_size != 0) {
                    std::memcpy(record->body.data(), body, body_size);
                }
                shared = std::move(record);
            }
            reader.records.push_back(shared);
            ++reader.sequence;
            reader.retained_bytes += sizeof(FrameHeader) + body_size;
            while (reader.retained_bytes > kMaximumQueueSize || reader.records.size() > kMaximumQueuedRecords) {
                reader.retained_bytes -= sizeof(FrameHeader) + reader.records.front()->body.size();
                reader.records.pop_front();
            }
            SetEvent(reader.ready.get());
        }
    } catch (const std::bad_alloc&) {
        return ERROR_NOT_ENOUGH_QUOTA;
    }
    return shared ? ERROR_SUCCESS : connected ? ERROR_ACCESS_DENIED : ERROR_PIPE_NOT_CONNECTED;
}

DWORD PipeServer::Impl::ReportInputLoss() {
    std::lock_guard guard(mutex_);
    bool notified = false;
    for (auto& reader : readers_) {
        if (reader.connected && (reader.all_packets || !reader.routes.empty())) {
            reader.input_loss = true;
            SetEvent(reader.ready.get());
            notified = true;
        }
    }
    return notified ? ERROR_SUCCESS : ERROR_PIPE_NOT_CONNECTED;
}

bool PipeServer::Impl::AwaitIo(PipeReader& reader, OVERLAPPED& request, DWORD& size) {
    HANDLE events[] = {stop_.get(), reader.io_complete.get()};
    if (WaitForMultipleObjects(2, events, FALSE, INFINITE) == WAIT_OBJECT_0 + 1) {
        return GetOverlappedResult(reader.pipe.get(), &request, &size, FALSE) != FALSE;
    }
    CancelIoEx(reader.pipe.get(), &request);
    GetOverlappedResult(reader.pipe.get(), &request, &size, TRUE);
    SetLastError(ERROR_OPERATION_ABORTED);
    return false;
}

bool PipeServer::Impl::Write(PipeReader& reader, const void* data, DWORD size) {
    const auto* position = static_cast<const std::byte*>(data);
    while (size != 0 && WaitForSingleObject(stop_.get(), 0) == WAIT_TIMEOUT) {
        OVERLAPPED request{};
        request.hEvent = reader.io_complete.get();
        ResetEvent(request.hEvent);
        DWORD sent = 0;
        if (!WriteFile(reader.pipe.get(), position, size, &sent, &request) &&
            (GetLastError() != ERROR_IO_PENDING || !AwaitIo(reader, request, sent))) {
            return false;
        }
        if (sent == 0) {
            return false;
        }
        position += sent;
        size -= sent;
    }
    return size == 0;
}

bool PipeServer::Impl::ApplySubscriptions(PipeReader& reader, const Subscription& command, DWORD size) {
    if (size < SubscriptionSize(0) || command.magic != kSubscriptionMagic ||
        command.count > kMaximumRoutes || size != SubscriptionSize(command.count)) {
        return false;
    }
    const bool all_packets = IsAllPacketsSubscription(command.routes, command.count);
    try {
        std::vector<uint32_t> routes;
        routes.reserve(command.count);
        for (uint32_t index = 0; !all_packets && index < command.count; ++index) {
            const auto& route = command.routes[index];
            if (!ValidRoute(route)) {
                return false;
            }
            routes.push_back(RouteKey(route.direction, route.message_id));
        }
        std::sort(routes.begin(), routes.end());
        std::lock_guard guard(mutex_);
        reader.routes.swap(routes);
        reader.all_packets = all_packets;
    } catch (const std::bad_alloc&) {
        return false;
    }
    const FrameHeader acknowledgment{sizeof(FrameHeader), kStreamVersion, kSubscriptionApplied, 0, 0, 0, 0, 0};
    return Write(reader, &acknowledgment, sizeof(acknowledgment));
}

void PipeServer::Impl::ServeClient(PipeReader& reader) {
    HANDLE events[] = {stop_.get(), reader.ready.get(), reader.subscription_ready.get()};
    Subscription command{};
    OVERLAPPED subscription{};
    subscription.hEvent = reader.subscription_ready.get();
    bool subscription_pending = false;
    auto heartbeat_time = GetTickCount64() + kHeartbeatIntervalMs;
    while (WaitForSingleObject(stop_.get(), 0) == WAIT_TIMEOUT) {
        DWORD size = 0;
        if (!subscription_pending) {
            ResetEvent(subscription.hEvent);
            if (ReadFile(reader.pipe.get(), &command, sizeof(command), &size, &subscription)) {
                if (!ApplySubscriptions(reader, command, size)) {
                    break;
                }
                continue;
            }
            if (GetLastError() != ERROR_IO_PENDING) {
                break;
            }
            subscription_pending = true;
        }
        if (WaitForSingleObject(subscription.hEvent, 0) == WAIT_OBJECT_0) {
            subscription_pending = false;
            if (!GetOverlappedResult(reader.pipe.get(), &subscription, &size, FALSE) ||
                !ApplySubscriptions(reader, command, size)) {
                break;
            }
            continue;
        }

        std::shared_ptr<const PacketRecord> record;
        uint64_t sequence;
        bool input_loss;
        {
            std::lock_guard guard(mutex_);
            sequence = reader.sequence;
            input_loss = std::exchange(reader.input_loss, false);
            if (!input_loss && !reader.records.empty()) {
                sequence -= reader.records.size() - 1;
                record = std::move(reader.records.front());
                reader.records.pop_front();
                reader.retained_bytes -= sizeof(FrameHeader) + record->body.size();
            }
        }

        if (input_loss) {
            const FrameHeader notice{sizeof(FrameHeader), kStreamVersion, kInputLossKind, 0, 0, 0, 0, 0};
            if (!Write(reader, &notice, sizeof(notice))) {
                break;
            }
            continue;
        }

        if (record) {
            const auto body_size = static_cast<DWORD>(record->body.size());
            const FrameHeader header{static_cast<uint32_t>(sizeof(FrameHeader)) + body_size,
                                     kStreamVersion, kRecordKind, record->direction,
                                     sequence, record->timestamp_ns, record->message_id, 0};
            if (!Write(reader, &header, sizeof(header)) || !Write(reader, record->body.data(), body_size)) {
                break;
            }
            heartbeat_time = GetTickCount64() + kHeartbeatIntervalMs;
            continue;
        }

        const auto now = GetTickCount64();
        if (now >= heartbeat_time) {
            const FrameHeader heartbeat{sizeof(FrameHeader), kStreamVersion, kHeartbeatKind, 0,
                                        sequence, 0, 0, 0};
            if (!Write(reader, &heartbeat, sizeof(heartbeat))) {
                break;
            }
            heartbeat_time = GetTickCount64() + kHeartbeatIntervalMs;
            continue;
        }
        const auto remaining = static_cast<DWORD>(heartbeat_time - now);
        if (WaitForMultipleObjects(static_cast<DWORD>(std::size(events)), events, FALSE, remaining) == WAIT_FAILED) {
            break;
        }
    }
    if (subscription_pending) {
        CancelIoEx(reader.pipe.get(), &subscription);
        DWORD size = 0;
        GetOverlappedResult(reader.pipe.get(), &subscription, &size, TRUE);
    }
}

void PipeServer::Impl::Run(PipeReader& reader) {
    while (WaitForSingleObject(stop_.get(), 0) == WAIT_TIMEOUT) {
        OVERLAPPED request{};
        request.hEvent = reader.io_complete.get();
        ResetEvent(request.hEvent);
        if (!ConnectNamedPipe(reader.pipe.get(), &request)) {
            DWORD error = GetLastError();
            DWORD size = 0;
            if (error == ERROR_IO_PENDING) {
                error = AwaitIo(reader, request, size) ? ERROR_SUCCESS : GetLastError();
            }
            if (error == ERROR_NO_DATA || error == ERROR_BROKEN_PIPE || error == ERROR_PIPE_NOT_CONNECTED) {
                DisconnectNamedPipe(reader.pipe.get());
                continue;
            }
            if (error != ERROR_SUCCESS && error != ERROR_PIPE_CONNECTED) {
                break;
            }
        }
        {
            std::lock_guard guard(mutex_);
            reader.connected = true;
        }
        ServeClient(reader);
        {
            std::lock_guard guard(mutex_);
            reader.connected = false;
            reader.all_packets = false;
            reader.routes.clear();
            reader.records.clear();
            reader.retained_bytes = 0;
            reader.sequence = 0;
            reader.input_loss = false;
        }
        DisconnectNamedPipe(reader.pipe.get());
    }
}

PipeServer::~PipeServer() { Stop(); }

DWORD PipeServer::Start() {
    if (impl_ != nullptr) {
        return ERROR_ALREADY_EXISTS;
    }
    auto* impl = new (std::nothrow) Impl();
    if (impl == nullptr) {
        return ERROR_NOT_ENOUGH_MEMORY;
    }
    const DWORD status = impl->Start();
    if (status != ERROR_SUCCESS) {
        delete impl;
        return status;
    }
    impl_ = impl;
    return ERROR_SUCCESS;
}

void PipeServer::Stop() {
    if (impl_ == nullptr) {
        return;
    }
    impl_->Stop();
    delete impl_;
    impl_ = nullptr;
}

DWORD PipeServer::Publish(uint32_t direction, uint32_t message_id, uint64_t timestamp_ns,
                          const void* body, uint32_t body_size) {
    if (impl_ == nullptr) {
        return ERROR_NOT_READY;
    }
    if (!ValidRoute({direction, message_id}) ||
        body_size > 8u * 1024u * 1024u || (body == nullptr && body_size != 0)) {
        return ERROR_INVALID_PARAMETER;
    }
    return impl_->Publish(direction, message_id, timestamp_ns, body, body_size);
}

DWORD PipeServer::ReportInputLoss() {
    return impl_ != nullptr ? impl_->ReportInputLoss() : ERROR_NOT_READY;
}

}  // namespace azur
