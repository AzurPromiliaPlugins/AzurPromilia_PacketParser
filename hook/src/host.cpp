// Offline test of the capture publisher, the raw pipe clients, and the manual
// mapper running the provider image in this process.
#include <windows.h>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <iterator>
#include <memory>
#include <string>
#include <vector>

#include "hook_api.h"
#include "capture_stream.h"
#include "common.h"
#include "manual_map.h"
#include "pipe_server.h"

namespace {

constexpr uint8_t kRecord = 1;
constexpr uint8_t kHeartbeat = 2;
constexpr uint8_t kInputLoss = 3;
constexpr uint32_t kPing = 503;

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

struct Frame {
    FrameHeader header{};
    std::vector<uint8_t> body;
};

struct Close {
    void operator()(HANDLE handle) const { CloseHandle(handle); }
};

using Handle = std::unique_ptr<void, Close>;

class Reader {
public:
    explicit Reader(const wchar_t* path) {
        HANDLE pipe = CreateFileW(path, GENERIC_READ | FILE_WRITE_DATA, 0, nullptr, OPEN_EXISTING,
                                  FILE_FLAG_OVERLAPPED, nullptr);
        if (pipe != INVALID_HANDLE_VALUE) {
            pipe_.reset(pipe);
            ready_.reset(CreateEventW(nullptr, TRUE, FALSE, nullptr));
        }
    }

    bool Subscribe(const std::initializer_list<AzurPacketRoute>& routes) const {
        azur::Subscription command{};
        command.magic = azur::kSubscriptionMagic;
        command.count = static_cast<uint32_t>(routes.size());
        std::copy(routes.begin(), routes.end(), command.routes);
        return Send(command, static_cast<DWORD>(azur::SubscriptionSize(routes.size())));
    }

    bool Send(const azur::Subscription& command, DWORD size) const {
        if (!pipe_ || !ready_) {
            return false;
        }
        OVERLAPPED request{};
        request.hEvent = ready_.get();
        ResetEvent(request.hEvent);
        DWORD written = 0;
        if (!WriteFile(pipe_.get(), &command, size, &written, &request)) {
            if (GetLastError() != ERROR_IO_PENDING) {
                return false;
            }
            if (WaitForSingleObject(request.hEvent, 5000) != WAIT_OBJECT_0) {
                CancelIoEx(pipe_.get(), &request);
                GetOverlappedResult(pipe_.get(), &request, &written, TRUE);
                return false;
            }
            if (!GetOverlappedResult(pipe_.get(), &request, &written, FALSE)) {
                return false;
            }
        }
        return written == size;
    }

    bool Read(uint8_t kind, Frame& frame) const {
        const auto deadline = GetTickCount64() + 5000;
        do {
            if (!ReadExact(&frame.header, sizeof(frame.header), deadline) || frame.header.version != 1 ||
                frame.header.size < sizeof(frame.header) || frame.header.size > 8 * 1024 * 1024 + sizeof(frame.header)) {
                return false;
            }
            frame.body.resize(frame.header.size - sizeof(frame.header));
            if (!ReadExact(frame.body.data(), static_cast<DWORD>(frame.body.size()), deadline)) {
                return false;
            }
            if (frame.header.kind == kind) {
                return true;
            }
        } while (frame.header.kind == kHeartbeat && GetTickCount64() < deadline);
        return false;
    }

private:
    bool ReadExact(void* output, DWORD size, uint64_t deadline) const {
        auto* position = static_cast<std::byte*>(output);
        while (size != 0) {
            const auto now = GetTickCount64();
            if (!pipe_ || !ready_ || now >= deadline) {
                return false;
            }
            OVERLAPPED request{};
            request.hEvent = ready_.get();
            ResetEvent(request.hEvent);
            DWORD count = 0;
            if (!ReadFile(pipe_.get(), position, size, &count, &request)) {
                if (GetLastError() != ERROR_IO_PENDING) {
                    return false;
                }
                if (WaitForSingleObject(request.hEvent, static_cast<DWORD>(deadline - now)) != WAIT_OBJECT_0) {
                    CancelIoEx(pipe_.get(), &request);
                    GetOverlappedResult(pipe_.get(), &request, &count, TRUE);
                    return false;
                }
                if (!GetOverlappedResult(pipe_.get(), &request, &count, FALSE)) {
                    return false;
                }
            }
            if (count == 0) {
                return false;
            }
            position += count;
            size -= count;
        }
        return true;
    }

    Handle pipe_;
    Handle ready_;
};

#define CHECK(condition)                                               \
    do {                                                               \
        if (!(condition)) {                                            \
            std::printf("Publisher test line %d: %s\n", __LINE__, #condition); \
            return 1;                                                  \
        }                                                              \
    } while (false)

}  // namespace

int wmain(int argc, wchar_t** argv) {
    wchar_t executable[MAX_PATH * 2] = {};
    CHECK(GetModuleFileNameW(nullptr, executable, static_cast<DWORD>(std::size(executable))) != 0);
    const auto build = std::filesystem::path(executable).parent_path();
    const auto dll = argc > 1 ? std::filesystem::path(argv[1]) : build / L"../../dist/AzurCapture.dll";
    const DWORD pid = GetCurrentProcessId();
    const std::wstring pipe = L"\\\\.\\pipe\\azur-capture-v2-" + std::to_wstring(pid);

    azur::PipeServer publisher;
    CHECK(publisher.Start() == ERROR_SUCCESS);
    azur::PipeServer duplicate;
    const auto duplicate_status = duplicate.Start();
    CHECK(duplicate_status == ERROR_ACCESS_DENIED || duplicate_status == ERROR_PIPE_BUSY);
    CHECK(publisher.Publish(1, kPing, 0, nullptr, 0) == ERROR_PIPE_NOT_CONNECTED);

    Reader fast(pipe.c_str());
    Reader slow(pipe.c_str());
    Frame first;
    Frame second;
    CHECK(fast.Read(kHeartbeat, first) && first.header.sequence == 0);
    CHECK(slow.Read(kHeartbeat, second) && second.header.sequence == 0);
    CHECK(publisher.Publish(1, kPing, 0, nullptr, 0) == ERROR_ACCESS_DENIED);
    CHECK(fast.Subscribe({{1, kPing}, {2, kPing}}) && fast.Read(azur::kSubscriptionApplied, first));
    CHECK(slow.Subscribe({{1, kPing}}) && slow.Read(azur::kSubscriptionApplied, second));
    CHECK(publisher.Publish(2, kPing, 1, nullptr, 0) == ERROR_SUCCESS);
    CHECK(fast.Read(kRecord, first) && first.header.direction == 2 && first.header.sequence == 1);
    CHECK(slow.Read(kHeartbeat, second) && second.header.sequence == 0);
    CHECK(fast.Subscribe({{1, kPing}}) && fast.Read(azur::kSubscriptionApplied, first));
    CHECK(publisher.Publish(2, kPing, 2, nullptr, 0) == ERROR_ACCESS_DENIED);

    const std::vector<uint8_t> ping{0x20, 0x07, 0x38, 0x92, 0x21};
    CHECK(publisher.Publish(1, kPing, 12345, ping.data(), static_cast<uint32_t>(ping.size())) == ERROR_SUCCESS);
    CHECK(fast.Read(kRecord, first) && slow.Read(kRecord, second));
    CHECK(first.header.sequence == 2 && second.header.sequence == 1);
    CHECK(first.body == ping && second.body == ping);

    constexpr uint32_t other_id = 65000;
    CHECK(publisher.Publish(2, other_id, 12346, ping.data(), static_cast<uint32_t>(ping.size())) == ERROR_ACCESS_DENIED);
    CHECK(publisher.Publish(1, other_id, 12347, nullptr, 0) == ERROR_ACCESS_DENIED);
    CHECK(fast.Read(kHeartbeat, first) && first.header.sequence == 2);
    CHECK(slow.Read(kHeartbeat, second) && second.header.sequence == 1);
    CHECK(publisher.ReportInputLoss() == ERROR_SUCCESS);
    CHECK(fast.Read(kInputLoss, first) && slow.Read(kInputLoss, second));

    // A later subscriber gets the next packet as sequence one and has no backlog.
    {
        Reader late(pipe.c_str());
        Frame third;
        CHECK(late.Read(kHeartbeat, third) && third.header.sequence == 0);
        CHECK(late.Subscribe({{1, kPing}}) && late.Read(azur::kSubscriptionApplied, third));
        CHECK(publisher.Publish(1, kPing, 54321, nullptr, 0) == ERROR_SUCCESS);
        CHECK(late.Read(kRecord, third) && third.header.sequence == 1 && third.body.empty());
        CHECK(fast.Read(kRecord, first) && first.header.sequence == 3);
        CHECK(slow.Read(kRecord, second) && second.header.sequence == 2);
    }

    CHECK(publisher.ReportInputLoss() == ERROR_SUCCESS);
    CHECK(fast.Read(kInputLoss, first) && slow.Read(kInputLoss, second));

    // Fill the shared history while one reader leaves a large pipe write pending.
    std::vector<uint8_t> payload(512 * 1024, 0xa5);
    for (uint64_t sequence = 3; sequence <= 42; ++sequence) {
        payload.front() = static_cast<uint8_t>(sequence);
        CHECK(publisher.Publish(1, kPing, sequence, payload.data(), static_cast<uint32_t>(payload.size())) == ERROR_SUCCESS);
        CHECK(fast.Read(kRecord, first) && first.header.sequence == sequence + 1 && first.body == payload);
    }
    uint64_t previous = 2;
    bool gap = false;
    for (size_t attempt = 0; attempt < 4 && !gap; ++attempt) {
        CHECK(slow.Read(kRecord, second) && second.header.sequence > previous && second.body.size() == payload.size());
        CHECK(second.body.front() == second.header.sequence && second.body.back() == 0xa5);
        gap = second.header.sequence > previous + 1;
        previous = second.header.sequence;
    }
    CHECK(gap);

    publisher.Stop();

    // Manual mapping: the provider image must run without a loader module. The
    // mapper rejects static TLS, resolves imports in this process, registers the
    // exception table, runs the entry point, and then the start export.
    azur::LogInit(dll.c_str(), azur::LogRole::Publisher);
    void* image = nullptr;
    const DWORD mapped = azur::ManualMapModule(GetCurrentProcess(), dll.wstring(), &image);
    if (mapped != ERROR_SUCCESS) {
        std::printf("Manual map failed with status %lu.\n", mapped);
    }
    CHECK(mapped == ERROR_SUCCESS);
    CHECK(image != nullptr);
    CHECK(*reinterpret_cast<const uint16_t*>(image) == IMAGE_DOS_SIGNATURE);
    const auto start = reinterpret_cast<uint32_t (*)(const wchar_t*)>(
        azur::ImageProcAddress(GetCurrentProcess(), reinterpret_cast<uint64_t>(image),
                               "AzurPromiliaHookStart"));
    const auto query = reinterpret_cast<uint32_t (*)(AzurHookStatus*)>(
        azur::ImageProcAddress(GetCurrentProcess(), reinterpret_cast<uint64_t>(image),
                               "AzurPromiliaHookStatusQuery"));
    CHECK(start != nullptr && query != nullptr);
    const std::wstring provider = dll.wstring();
    CHECK(start(provider.c_str()) == ERROR_SUCCESS);
    AzurHookStatus status{};
    CHECK(query(&status) == ERROR_SUCCESS);
    CHECK(status.version == 1);
    CHECK(status.flags == 0);  // This process is not the game.

    std::printf("Publisher test passed for PID %lu: dynamic subscriptions, late join, isolated gaps, and manual mapping.\n", pid);
    return 0;
}
