#pragma once

#include <windows.h>

#include <cstdarg>
#include <cstddef>
#include <cstdint>
#include <string>

namespace azur {

enum class LogRole { Publisher, Injector };

// Initializes this process's log beside the given module path. The path is the
// on-disk file the code was mapped from, not a loader module. Safe to call more
// than once.
void LogInit(const wchar_t* module_path, LogRole role);

// Writes one timestamped line to the log and the debugger. Never throws.
void Log(const char* format, ...);

// UTF-8 encoding used for log messages that contain wide paths.
std::string ToUtf8(const std::wstring& text);

// UTC Unix time in nanoseconds.
uint64_t UnixTimeNs();

// Reads a whole file into memory without loading it as an image.
bool ReadFileBytes(const wchar_t* path, std::string& data);

}  // namespace azur
