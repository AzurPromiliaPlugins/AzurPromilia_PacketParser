// AzurCaptureInjector: waits for a new AzurPromilia.exe or AzurPromiliaJP.exe,
// maps AzurCapture.dll into it without the Windows loader, and reports the
// attached process ID. It is the only component that touches the target
// process; the parser then opens the publisher pipe itself.
#include <windows.h>
#include <winternl.h>

#include <atomic>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <cwchar>
#include <filesystem>
#include <iterator>
#include <set>
#include <string>
#include <vector>

#include "common.h"
#include "manual_map.h"
#include "targets.h"

namespace {

constexpr DWORD kDefaultTimeoutMs = 10 * 60 * 1000;
constexpr DWORD kMaximumTimeoutMs = 24 * 60 * 60 * 1000;
constexpr DWORD kPublisherPipeWaitMs = 60 * 1000;
constexpr DWORD kAttachAccess =
    PROCESS_CREATE_THREAD | PROCESS_QUERY_INFORMATION | PROCESS_VM_OPERATION |
    PROCESS_VM_READ | PROCESS_VM_WRITE | SYNCHRONIZE;

std::atomic<bool> g_cancel{false};

struct Options {
    std::filesystem::path dll;
    DWORD timeout_ms = kDefaultTimeoutMs;
};

std::filesystem::path ExecutableDirectory() {
    wchar_t path[MAX_PATH * 2] = {};
    const DWORD length = GetModuleFileNameW(nullptr, path, static_cast<DWORD>(std::size(path)));
    return length == 0 ? std::filesystem::path() : std::filesystem::path(path).parent_path();
}

bool ParseOptions(int argc, wchar_t** argv, Options& options) {
    for (int index = 1; index < argc; ++index) {
        const std::wstring argument = argv[index];
        if (argument == L"--dll" && index + 1 < argc) {
            options.dll = argv[++index];
        } else if (argument == L"--timeout-ms" && index + 1 < argc) {
            wchar_t* end = nullptr;
            const unsigned long long value = std::wcstoull(argv[++index], &end, 10);
            if (end == nullptr || *end != L'\0' || value == 0 || value > kMaximumTimeoutMs) {
                return false;
            }
            options.timeout_ms = static_cast<DWORD>(value);
        } else {
            return false;
        }
    }
    if (options.dll.empty()) {
        options.dll = ExecutableDirectory() / L"AzurCapture.dll";
    }
    return !options.dll.empty();
}

void Report(unsigned long status) {
    std::printf("status=%lu\n", status);
    std::fflush(stdout);
}

// EOF or an explicit 'q' cancels discovery. The parser closes stdin to stop a
// pending watch without terminating the process mid-mapping.
DWORD WINAPI CancelOnInput(LPVOID) {
    const HANDLE input = GetStdHandle(STD_INPUT_HANDLE);
    if (input == nullptr || input == INVALID_HANDLE_VALUE) {
        return 0;
    }
    char character = 0;
    DWORD read = 0;
    for (;;) {
        if (!ReadFile(input, &character, 1, &read, nullptr) || read == 0) {
            break;
        }
        if (character == 'q' || character == 'Q') {
            break;
        }
    }
    g_cancel.store(true, std::memory_order_release);
    return 0;
}

bool EnableDebugPrivilege() {
    HANDLE token = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &token)) {
        return false;
    }
    LUID luid{};
    bool enabled = false;
    if (LookupPrivilegeValueW(nullptr, SE_DEBUG_NAME, &luid)) {
        TOKEN_PRIVILEGES privileges{};
        privileges.PrivilegeCount = 1;
        privileges.Privileges[0].Luid = luid;
        privileges.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
        if (AdjustTokenPrivileges(token, FALSE, &privileges, 0, nullptr, nullptr)) {
            enabled = GetLastError() == ERROR_SUCCESS;
        }
    }
    CloseHandle(token);
    return enabled;
}

bool QueryGameProcessIds(std::vector<uint32_t>& ids, DWORD& error) {
    using NtQuerySystemInformationFn =
        NTSTATUS(NTAPI*)(SYSTEM_INFORMATION_CLASS, PVOID, ULONG, PULONG);
    static const auto query = reinterpret_cast<NtQuerySystemInformationFn>(
        GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtQuerySystemInformation"));
    if (query == nullptr) {
        error = ERROR_PROC_NOT_FOUND;
        return false;
    }

    ids.clear();
    thread_local std::vector<uint8_t> buffer(256 * 1024);
    ULONG returned = 0;
    NTSTATUS status = 0;
    for (;;) {
        status = query(SystemProcessInformation, buffer.data(),
                       static_cast<ULONG>(buffer.size()), &returned);
        if (status != static_cast<NTSTATUS>(0xC0000004L)) {
            break;
        }
        const size_t next = returned > buffer.size()
                                ? static_cast<size_t>(returned) + 64 * 1024
                                : buffer.size() * 2;
        if (next > 32 * 1024 * 1024) {
            error = ERROR_NOT_ENOUGH_MEMORY;
            return false;
        }
        buffer.resize(next);
    }
    if (status < 0) {
        using RtlNtStatusToDosErrorFn = ULONG(WINAPI*)(NTSTATUS);
        const auto convert = reinterpret_cast<RtlNtStatusToDosErrorFn>(
            GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "RtlNtStatusToDosError"));
        error = convert != nullptr ? convert(status) : ERROR_GEN_FAILURE;
        return false;
    }

    const size_t available = returned == 0 ? buffer.size() : returned;
    size_t offset = 0;
    while (offset + sizeof(SYSTEM_PROCESS_INFORMATION) <= available) {
        const auto* process =
            reinterpret_cast<const SYSTEM_PROCESS_INFORMATION*>(buffer.data() + offset);
        const size_t name_length =
            static_cast<size_t>(process->ImageName.Length) / sizeof(wchar_t);
        if (process->ImageName.Buffer != nullptr && name_length != 0 &&
            process->ImageName.Length % sizeof(wchar_t) == 0 && name_length < 64) {
            wchar_t name[64] = {};
            std::memcpy(name, process->ImageName.Buffer, name_length * sizeof(wchar_t));
            if (azur::targets::IsGameExecutable(name)) {
                const auto pid = static_cast<uint32_t>(
                    reinterpret_cast<uintptr_t>(process->UniqueProcessId));
                if (pid != 0) {
                    ids.push_back(pid);
                }
            }
        }
        if (process->NextEntryOffset == 0) {
            break;
        }
        if (process->NextEntryOffset < sizeof(*process) ||
            process->NextEntryOffset > available - offset) {
            error = ERROR_BAD_LENGTH;
            return false;
        }
        offset += process->NextEntryOffset;
    }
    error = ERROR_SUCCESS;
    return true;
}

DWORD OpenCapturedProcess(uint32_t pid, HANDLE& process) {
    DWORD error = ERROR_ACCESS_DENIED;
    for (int attempt = 0; attempt < 12; ++attempt) {
        process = OpenProcess(kAttachAccess, FALSE, pid);
        if (process != nullptr) {
            return ERROR_SUCCESS;
        }
        error = GetLastError();
        if (error != ERROR_ACCESS_DENIED) {
            return error;
        }
        Sleep(1);
    }
    return error;
}

class WatchPriority final {
public:
    WatchPriority() : previous_(GetThreadPriority(GetCurrentThread())) {
        applied_ = SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_HIGHEST) != FALSE;
    }
    ~WatchPriority() {
        if (applied_ && previous_ != THREAD_PRIORITY_ERROR_RETURN) {
            SetThreadPriority(GetCurrentThread(), previous_);
        }
    }
    WatchPriority(const WatchPriority&) = delete;
    WatchPriority& operator=(const WatchPriority&) = delete;

private:
    int previous_;
    bool applied_ = false;
};

bool WaitForPublisher(uint32_t pid, DWORD timeout_ms) {
    wchar_t path[64];
    swprintf_s(path, L"\\\\.\\pipe\\azur-capture-v2-%lu", pid);
    const ULONGLONG deadline = GetTickCount64() + timeout_ms;
    do {
        const HANDLE pipe = CreateFileW(path, GENERIC_READ | FILE_WRITE_DATA, 0, nullptr,
                                        OPEN_EXISTING, 0, nullptr);
        if (pipe != INVALID_HANDLE_VALUE) {
            CloseHandle(pipe);
            return true;
        }
        const DWORD error = GetLastError();
        if (error != ERROR_FILE_NOT_FOUND && error != ERROR_PIPE_BUSY) {
            azur::Log("publisher pipe for pid=%lu status=%lu", pid, error);
            return false;
        }
        Sleep(50);
    } while (GetTickCount64() < deadline);
    azur::Log("publisher pipe for pid=%lu did not appear", pid);
    return false;
}

DWORD MapNewGame(const Options& options, uint32_t& attached_pid) {
    std::vector<uint32_t> baseline;
    DWORD error = ERROR_SUCCESS;
    if (!QueryGameProcessIds(baseline, error)) {
        return error;
    }
    azur::Log("watch baseline game processes=%zu", baseline.size());
    std::set<uint32_t> rejected(baseline.begin(), baseline.end());
    EnableDebugPrivilege();
    const ULONGLONG deadline = GetTickCount64() + options.timeout_ms;
    WatchPriority priority;

    while (!g_cancel.load(std::memory_order_acquire) && GetTickCount64() < deadline) {
        std::vector<uint32_t> ids;
        if (!QueryGameProcessIds(ids, error)) {
            Sleep(1);
            continue;
        }
        for (const uint32_t pid : ids) {
            if (rejected.find(pid) != rejected.end()) {
                continue;
            }
            HANDLE process = nullptr;
            const DWORD opened = OpenCapturedProcess(pid, process);
            if (opened != ERROR_SUCCESS) {
                if (opened == ERROR_INVALID_PARAMETER) {
                    continue;
                }
                azur::Log("watch could not open pid=%lu status=%lu", pid, opened);
                if (opened == ERROR_ACCESS_DENIED) {
                    return opened;
                }
                rejected.insert(pid);
                continue;
            }

            wchar_t image[MAX_PATH * 2] = {};
            DWORD image_size = static_cast<DWORD>(std::size(image));
            const bool named = QueryFullProcessImageNameW(process, 0, image, &image_size) != FALSE;
            const std::wstring image_path = named ? std::wstring(image, image_size) : std::wstring();
            if (!named || !azur::targets::IsGameExecutablePath(image_path.c_str())) {
                CloseHandle(process);
                rejected.insert(pid);
                continue;
            }

            DWORD mapped = ERROR_NOT_READY;
            // Map immediately: every millisecond after OpenProcess is another
            // chance for ACE to filter the retained handle.
            for (int attempt = 0; attempt < 100; ++attempt) {
                mapped = azur::ManualMapModule(process, options.dll.wstring(), nullptr);
                if (mapped == ERROR_SUCCESS || mapped == ERROR_ACCESS_DENIED) {
                    break;
                }
                if (mapped == ERROR_INVALID_HANDLE || mapped == ERROR_TIMEOUT ||
                    mapped == ERROR_FILE_NOT_FOUND || mapped == ERROR_NOT_SUPPORTED ||
                    mapped == ERROR_BAD_EXE_FORMAT || mapped == ERROR_MOD_NOT_FOUND ||
                    mapped == ERROR_PROC_NOT_FOUND || mapped == ERROR_INVALID_DATA) {
                    break;
                }
                Sleep(2);
            }
            CloseHandle(process);
            if (mapped == ERROR_ACCESS_DENIED) {
                // A handle opened while the process is still initializing can be
                // denied memory access for its whole lifetime. Reopen until the
                // process settles; ACE may also filter the retained handle.
                const ULONGLONG retry_deadline = GetTickCount64() + 2000;
                while (mapped == ERROR_ACCESS_DENIED && GetTickCount64() < retry_deadline) {
                    Sleep(20);
                    HANDLE retry_process = nullptr;
                    if (OpenCapturedProcess(pid, retry_process) != ERROR_SUCCESS) {
                        continue;
                    }
                    mapped = azur::ManualMapModule(retry_process, options.dll.wstring(), nullptr);
                    CloseHandle(retry_process);
                }
            }
            if (mapped != ERROR_SUCCESS) {
                azur::Log("watch pid=%lu mapping status=%lu", pid, mapped);
                return mapped;
            }
            if (!WaitForPublisher(pid, kPublisherPipeWaitMs)) {
                return ERROR_FILE_NOT_FOUND;
            }
            azur::Log("watch attached pid=%lu", pid);
            attached_pid = pid;
            return ERROR_SUCCESS;
        }
        SwitchToThread();
    }
    return g_cancel.load(std::memory_order_acquire) ? ERROR_CANCELLED : ERROR_TIMEOUT;
}

}  // namespace

int wmain(int argc, wchar_t** argv) {
    Options options;
    if (!ParseOptions(argc, argv, options)) {
        std::fprintf(stderr, "usage: AzurCaptureInjector.exe [--dll PATH] [--timeout-ms N]\n");
        return 2;
    }
    azur::LogInit(options.dll.c_str(), azur::LogRole::Injector);
    if (!std::filesystem::is_regular_file(options.dll)) {
        azur::Log("provider file not found: %s", azur::ToUtf8(options.dll.wstring()).c_str());
        Report(ERROR_FILE_NOT_FOUND);
        return 1;
    }

    HANDLE cancel_thread = CreateThread(nullptr, 0, CancelOnInput, nullptr, 0, nullptr);
    if (cancel_thread != nullptr) {
        CloseHandle(cancel_thread);
    }

    uint32_t pid = 0;
    const DWORD status = MapNewGame(options, pid);
    if (status != ERROR_SUCCESS) {
        Report(status);
        return 1;
    }
    std::printf("pid=%lu\n", pid);
    std::fflush(stdout);
    return 0;
}
