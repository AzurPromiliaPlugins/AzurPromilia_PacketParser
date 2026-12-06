#include "common.h"

#include <share.h>

#include <cstdio>
#include <cstring>
#include <mutex>
#include <vector>

namespace azur {
namespace {

std::mutex g_log_mutex;
FILE* g_log_file = nullptr;

std::wstring BuildLogPath(const wchar_t* module_path, LogRole role) {
    std::wstring filename = role == LogRole::Injector ? L"AzurCapture.injector." : L"AzurCapture.publisher.";
    filename += std::to_wstring(GetCurrentProcessId());
    filename += L".log";
    if (module_path == nullptr || *module_path == L'\0') {
        return filename;
    }
    const std::wstring full(module_path);
    const size_t separator = full.find_last_of(L"\\/");
    if (separator == std::wstring::npos) {
        return filename;
    }
    return full.substr(0, separator) + L"\\" + filename;
}

}  // namespace

std::string ToUtf8(const std::wstring& text) {
    if (text.empty()) {
        return std::string();
    }
    const int size = WideCharToMultiByte(CP_UTF8, 0, text.c_str(), static_cast<int>(text.size()),
                                         nullptr, 0, nullptr, nullptr);
    if (size <= 0) {
        return std::string();
    }
    std::string result(static_cast<size_t>(size), '\0');
    WideCharToMultiByte(CP_UTF8, 0, text.c_str(), static_cast<int>(text.size()), result.data(), size,
                        nullptr, nullptr);
    return result;
}

void LogInit(const wchar_t* module_path, LogRole role) {
    std::lock_guard guard(g_log_mutex);
    if (g_log_file != nullptr) {
        return;
    }
    const std::wstring path = BuildLogPath(module_path, role);
    // Each process owns one UTF-8 log and permits readers while it writes.
    g_log_file = _wfsopen(path.c_str(), L"a", _SH_DENYWR);
}

void Log(const char* format, ...) {
    char message[2048];
    va_list arguments;
    va_start(arguments, format);
    _vsnprintf_s(message, sizeof(message), _TRUNCATE, format, arguments);
    va_end(arguments);

    SYSTEMTIME time;
    GetLocalTime(&time);

    std::lock_guard guard(g_log_mutex);
    if (g_log_file != nullptr) {
        std::fprintf(g_log_file, "%04u-%02u-%02u %02u:%02u:%02u.%03u  %s\n",
                     time.wYear, time.wMonth, time.wDay, time.wHour, time.wMinute,
                     time.wSecond, time.wMilliseconds, message);
        std::fflush(g_log_file);
    }
    OutputDebugStringA(message);
    OutputDebugStringA("\n");
}

uint64_t UnixTimeNs() {    FILETIME file_time;
    GetSystemTimePreciseAsFileTime(&file_time);
    ULARGE_INTEGER value;
    value.LowPart = file_time.dwLowDateTime;
    value.HighPart = file_time.dwHighDateTime;
    constexpr uint64_t windows_to_unix_epoch_100ns = 116444736000000000ull;
    if (value.QuadPart <= windows_to_unix_epoch_100ns) {
        return 0;
    }
    return (value.QuadPart - windows_to_unix_epoch_100ns) * 100ull;
}

bool ReadFileBytes(const wchar_t* path, std::string& data) {
    HANDLE file = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING,
                              FILE_ATTRIBUTE_NORMAL | FILE_FLAG_SEQUENTIAL_SCAN, nullptr);
    if (file == INVALID_HANDLE_VALUE) {
        return false;
    }
    LARGE_INTEGER size{};
    if (!GetFileSizeEx(file, &size) || size.QuadPart < 0 || size.QuadPart > (1ll << 31)) {
        CloseHandle(file);
        return false;
    }
    data.resize(static_cast<size_t>(size.QuadPart));
    size_t offset = 0;
    while (offset < data.size()) {
        DWORD read = 0;
        const DWORD request = static_cast<DWORD>((data.size() - offset) > 0x100000
                                                     ? 0x100000
                                                     : (data.size() - offset));
        if (!ReadFile(file, data.data() + offset, request, &read, nullptr) || read == 0) {
            CloseHandle(file);
            return false;
        }
        offset += read;
    }
    CloseHandle(file);
    return true;
}

}  // namespace azur

