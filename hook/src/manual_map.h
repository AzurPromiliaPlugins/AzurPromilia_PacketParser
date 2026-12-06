#pragma once

#include <windows.h>

#include <cstdint>
#include <string>

namespace azur {

// Maps module_path into process without involving the Windows loader: the image
// is allocated and relocated here, imports are resolved inside the target, the
// exception table is registered, and a small bootstrap thread runs the image
// entry point and its AzurPromiliaHookStart export. The target never gets a
// loader module for the provider.
//
// Returns ERROR_SUCCESS or a Win32 status. The image must be a TLS-free x64 DLL;
// ERROR_NOT_SUPPORTED reports a static TLS directory.
DWORD ManualMapModule(HANDLE process, const std::wstring& module_path, void** image_base);

// Resolves an export from a module mapped at image_base in process.
uint64_t ImageProcAddress(HANDLE process, uint64_t image_base, const char* name);

}  // namespace azur
