#include "manual_map.h"

#include "common.h"

#include <winternl.h>

#include <algorithm>
#include <cstddef>
#include <cstring>
#include <vector>

extern "C" const uint8_t AzurMapBootstrapBegin[];
extern "C" const uint8_t AzurMapBootstrapEnd[];

namespace azur {
namespace {

// Mirrors map_stub.asm. Keep the offsets in sync with the assembly.
struct ImportFixup {
    uint64_t slot;
    uint64_t library;
    uint64_t name;
    uint32_t ordinal;
    uint32_t reserved;
};
static_assert(sizeof(ImportFixup) == 32, "map_stub.asm steps 32 bytes per fixup");

struct MapContext {
    uint64_t image;
    uint64_t entry;
    uint32_t fixup_count;
    uint32_t status;
    uint64_t fixups;
    uint64_t load_library;
    uint64_t get_proc;
    uint64_t add_function_table;
    uint64_t exception_table;
    uint32_t exception_count;
    uint32_t failed_fixup;  // import index that failed to resolve
    uint64_t delete_function_table;
    uint64_t start;
    uint64_t start_context;
};
static_assert(offsetof(MapContext, image) == 0, "map_stub.asm image offset");
static_assert(offsetof(MapContext, entry) == 8, "map_stub.asm entry offset");
static_assert(offsetof(MapContext, fixup_count) == 16, "map_stub.asm fixup count offset");
static_assert(offsetof(MapContext, status) == 20, "map_stub.asm status offset");
static_assert(offsetof(MapContext, fixups) == 24, "map_stub.asm fixups offset");
static_assert(offsetof(MapContext, load_library) == 32, "map_stub.asm LoadLibrary offset");
static_assert(offsetof(MapContext, get_proc) == 40, "map_stub.asm GetProcAddress offset");
static_assert(offsetof(MapContext, add_function_table) == 48, "map_stub.asm unwind offset");
static_assert(offsetof(MapContext, exception_table) == 56, "map_stub.asm exception table offset");
static_assert(offsetof(MapContext, exception_count) == 64, "map_stub.asm exception count offset");
static_assert(offsetof(MapContext, failed_fixup) == 68, "map_stub.asm failure index offset");
static_assert(offsetof(MapContext, delete_function_table) == 72, "map_stub.asm unwind delete offset");
static_assert(offsetof(MapContext, start) == 80, "map_stub.asm start offset");
static_assert(offsetof(MapContext, start_context) == 88, "map_stub.asm start argument offset");

constexpr size_t kMaximumFixups = 100000;
constexpr size_t kMaximumSections = 96;
constexpr size_t kMaximumExportCount = 65536;
constexpr DWORD kThreadWaitMilliseconds = 30000;

// x64 PEB_LDR_DATA.InMemoryOrderModuleList walk. The list links point at
// LDR_DATA_TABLE_ENTRY.InMemoryOrderLinks, which is 0x10 bytes into the entry.
constexpr uint64_t kPebLdrOffset = 0x18;
constexpr uint64_t kLdrInMemoryOrderOffset = 0x20;
constexpr uint64_t kEntryInMemoryLinksOffset = 0x10;
constexpr uint64_t kEntryDllBaseOffset = 0x30;
constexpr uint64_t kEntryBaseNameOffset = 0x58;
constexpr uint64_t kEntryBaseNameBufferOffset = 0x60;

struct PeHeaders {
    IMAGE_DOS_HEADER dos{};
    IMAGE_NT_HEADERS64 nt{};
    size_t nt_offset = 0;
    std::vector<IMAGE_SECTION_HEADER> sections;
};

bool ReadRemote(HANDLE process, uint64_t address, void* buffer, size_t size) {
    if (size == 0) {
        return true;
    }
    SIZE_T read = 0;
    return ReadProcessMemory(process, reinterpret_cast<LPCVOID>(address), buffer, size, &read) != FALSE &&
           read == size;
}

bool WriteRemote(HANDLE process, uint64_t address, const void* buffer, size_t size) {
    if (size == 0) {
        return true;
    }
    SIZE_T written = 0;
    return WriteProcessMemory(process, reinterpret_cast<LPVOID>(address), buffer, size, &written) != FALSE &&
           written == size;
}

uint64_t AllocateRemote(HANDLE process, size_t size, DWORD protection) {
    return reinterpret_cast<uint64_t>(
        VirtualAllocEx(process, nullptr, size, MEM_COMMIT | MEM_RESERVE, protection));
}

void FreeRemote(HANDLE process, uint64_t address) {
    if (address != 0) {
        VirtualFreeEx(process, reinterpret_cast<LPVOID>(address), 0, MEM_RELEASE);
    }
}

struct RemoteAllocations {
    HANDLE process = nullptr;
    uint64_t image = 0;
    uint64_t stub = 0;
    uint64_t context = 0;
    uint64_t start_context = 0;
    bool keep_image = false;
    bool abandon = false;

    ~RemoteAllocations() {
        if (abandon) {
            return;
        }
        FreeRemote(process, stub);
        FreeRemote(process, context);
        FreeRemote(process, start_context);
        if (!keep_image) {
            FreeRemote(process, image);
        }
    }
};

DWORD ParseHeaders(const std::string& data, PeHeaders& pe) {
    if (data.size() < sizeof(IMAGE_DOS_HEADER)) {
        return ERROR_BAD_EXE_FORMAT;
    }
    std::memcpy(&pe.dos, data.data(), sizeof(pe.dos));
    if (pe.dos.e_magic != IMAGE_DOS_SIGNATURE || pe.dos.e_lfanew < 0) {
        return ERROR_BAD_EXE_FORMAT;
    }
    pe.nt_offset = static_cast<size_t>(pe.dos.e_lfanew);
    if (pe.nt_offset > data.size() || data.size() - pe.nt_offset < sizeof(IMAGE_NT_HEADERS64)) {
        return ERROR_BAD_EXE_FORMAT;
    }
    std::memcpy(&pe.nt, data.data() + pe.nt_offset, sizeof(pe.nt));
    if (pe.nt.Signature != IMAGE_NT_SIGNATURE ||
        pe.nt.FileHeader.Machine != IMAGE_FILE_MACHINE_AMD64 ||
        pe.nt.OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC ||
        (pe.nt.FileHeader.Characteristics & IMAGE_FILE_DLL) == 0) {
        return ERROR_BAD_EXE_FORMAT;
    }
    if (pe.nt.FileHeader.NumberOfSections == 0 ||
        pe.nt.FileHeader.NumberOfSections > kMaximumSections ||
        pe.nt.FileHeader.SizeOfOptionalHeader < sizeof(IMAGE_OPTIONAL_HEADER64)) {
        return ERROR_BAD_EXE_FORMAT;
    }
    const size_t sections_offset = pe.nt_offset + sizeof(DWORD) + sizeof(IMAGE_FILE_HEADER) +
                                   pe.nt.FileHeader.SizeOfOptionalHeader;
    const size_t sections_size = pe.nt.FileHeader.NumberOfSections * sizeof(IMAGE_SECTION_HEADER);
    if (sections_offset > data.size() || data.size() - sections_offset < sections_size) {
        return ERROR_BAD_EXE_FORMAT;
    }
    pe.sections.resize(pe.nt.FileHeader.NumberOfSections);
    std::memcpy(pe.sections.data(), data.data() + sections_offset, sections_size);

    const auto& optional = pe.nt.OptionalHeader;
    if (optional.SizeOfImage == 0 || optional.SizeOfHeaders == 0 ||
        optional.SizeOfHeaders > optional.SizeOfImage ||
        optional.AddressOfEntryPoint >= optional.SizeOfImage) {
        return ERROR_BAD_EXE_FORMAT;
    }
    for (const auto& section : pe.sections) {
        if (section.SizeOfRawData != 0 &&
            (section.PointerToRawData > data.size() ||
             data.size() - section.PointerToRawData < section.SizeOfRawData)) {
            return ERROR_BAD_EXE_FORMAT;
        }
        if (section.VirtualAddress > optional.SizeOfImage ||
            optional.SizeOfImage - section.VirtualAddress <
                std::max<uint32_t>(section.Misc.VirtualSize, 1)) {
            return ERROR_BAD_EXE_FORMAT;
        }
    }
    return ERROR_SUCCESS;
}

const IMAGE_DATA_DIRECTORY& Directory(const PeHeaders& pe, size_t index) {
    return pe.nt.OptionalHeader.DataDirectory[index];
}

DWORD BuildImage(const std::string& data, const PeHeaders& pe, std::vector<uint8_t>& image) {
    image.assign(pe.nt.OptionalHeader.SizeOfImage, 0);
    const size_t headers = std::min<size_t>(pe.nt.OptionalHeader.SizeOfHeaders, image.size());
    std::memcpy(image.data(), data.data(), std::min(headers, data.size()));
    for (const auto& section : pe.sections) {
        const size_t size = std::min<uint32_t>(
            section.SizeOfRawData,
            section.Misc.VirtualSize != 0 ? section.Misc.VirtualSize : section.SizeOfRawData);
        if (size == 0) {
            continue;
        }
        if (section.VirtualAddress > image.size() || image.size() - section.VirtualAddress < size) {
            return ERROR_BAD_EXE_FORMAT;
        }
        std::memcpy(image.data() + section.VirtualAddress,
                    data.data() + section.PointerToRawData, size);
    }
    return ERROR_SUCCESS;
}

DWORD ApplyRelocations(std::vector<uint8_t>& image, const IMAGE_DATA_DIRECTORY& directory,
                       uint64_t delta) {
    if (delta == 0) {
        return ERROR_SUCCESS;
    }
    if (directory.Size < sizeof(IMAGE_BASE_RELOCATION)) {
        return ERROR_BAD_EXE_FORMAT;
    }
    const size_t end = static_cast<size_t>(directory.VirtualAddress) + directory.Size;
    if (end > image.size() || directory.VirtualAddress > end) {
        return ERROR_BAD_EXE_FORMAT;
    }
    size_t offset = directory.VirtualAddress;
    while (offset + sizeof(IMAGE_BASE_RELOCATION) <= end) {
        IMAGE_BASE_RELOCATION block{};
        std::memcpy(&block, image.data() + offset, sizeof(block));
        if (block.SizeOfBlock < sizeof(block) || offset + block.SizeOfBlock > end) {
            return ERROR_BAD_EXE_FORMAT;
        }
        const size_t count = (block.SizeOfBlock - sizeof(block)) / sizeof(uint16_t);
        for (size_t index = 0; index < count; ++index) {
            uint16_t entry = 0;
            std::memcpy(&entry, image.data() + offset + sizeof(block) + index * sizeof(entry),
                        sizeof(entry));
            const uint16_t type = static_cast<uint16_t>(entry >> 12);
            if (type == IMAGE_REL_BASED_ABSOLUTE) {
                continue;
            }
            if (type != IMAGE_REL_BASED_DIR64) {
                return ERROR_BAD_EXE_FORMAT;
            }
            const size_t target = static_cast<size_t>(block.VirtualAddress) + (entry & 0x0FFF);
            if (target > image.size() || image.size() - target < sizeof(uint64_t)) {
                return ERROR_BAD_EXE_FORMAT;
            }
            uint64_t value = 0;
            std::memcpy(&value, image.data() + target, sizeof(value));
            value += delta;
            std::memcpy(image.data() + target, &value, sizeof(value));
        }
        offset += block.SizeOfBlock;
    }
    return ERROR_SUCCESS;
}

DWORD CollectFixups(const std::vector<uint8_t>& image, const IMAGE_DATA_DIRECTORY& directory,
                    uint64_t remote_image, std::vector<ImportFixup>& fixups) {
    if (directory.VirtualAddress == 0 || directory.Size < sizeof(IMAGE_IMPORT_DESCRIPTOR)) {
        return ERROR_SUCCESS;
    }
    const size_t end = static_cast<size_t>(directory.VirtualAddress) + directory.Size;
    if (end > image.size()) {
        return ERROR_BAD_EXE_FORMAT;
    }
    size_t offset = directory.VirtualAddress;
    while (offset + sizeof(IMAGE_IMPORT_DESCRIPTOR) <= end) {
        IMAGE_IMPORT_DESCRIPTOR descriptor{};
        std::memcpy(&descriptor, image.data() + offset, sizeof(descriptor));
        if (descriptor.Name == 0 && descriptor.FirstThunk == 0) {
            break;
        }
        if (descriptor.Name == 0 || descriptor.FirstThunk == 0) {
            return ERROR_BAD_EXE_FORMAT;
        }
        const uint32_t thunks =
            descriptor.OriginalFirstThunk != 0 ? descriptor.OriginalFirstThunk : descriptor.FirstThunk;
        for (uint32_t index = 0;; ++index) {
            const size_t thunk = static_cast<size_t>(thunks) + index * sizeof(uint64_t);
            if (thunk > image.size() || image.size() - thunk < sizeof(uint64_t)) {
                return ERROR_BAD_EXE_FORMAT;
            }
            uint64_t value = 0;
            std::memcpy(&value, image.data() + thunk, sizeof(value));
            if (value == 0) {
                break;
            }
            const size_t slot = static_cast<size_t>(descriptor.FirstThunk) + index * sizeof(uint64_t);
            if (slot > image.size() || image.size() - slot < sizeof(uint64_t) ||
                fixups.size() >= kMaximumFixups) {
                return ERROR_BAD_EXE_FORMAT;
            }
            ImportFixup fixup{};
            fixup.slot = remote_image + slot;
            fixup.library = remote_image + descriptor.Name;
            if ((value & IMAGE_ORDINAL_FLAG64) != 0) {
                fixup.ordinal = static_cast<uint32_t>(value & 0xFFFF);
            } else {
                const size_t name = static_cast<size_t>(value & 0x7FFFFFFF) + 2;
                if (name >= image.size()) {
                    return ERROR_BAD_EXE_FORMAT;
                }
                fixup.name = remote_image + name;
            }
            fixups.push_back(fixup);
        }
        offset += sizeof(IMAGE_IMPORT_DESCRIPTOR);
    }
    return ERROR_SUCCESS;
}

uint64_t FindModuleOnce(HANDLE process, const wchar_t* name, DWORD& reason) {
    using NtQueryInformationProcessFn =
        NTSTATUS(NTAPI*)(HANDLE, PROCESSINFOCLASS, PVOID, ULONG, PULONG);
    static const auto query = reinterpret_cast<NtQueryInformationProcessFn>(
        GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtQueryInformationProcess"));
    if (query == nullptr) {
        reason = ERROR_PROC_NOT_FOUND;
        return 0;
    }
    PROCESS_BASIC_INFORMATION information{};
    if (query(process, ProcessBasicInformation, &information, sizeof(information), nullptr) < 0 ||
        information.PebBaseAddress == nullptr) {
        reason = ERROR_NOT_READY;
        return 0;
    }
    const uint64_t peb = reinterpret_cast<uint64_t>(information.PebBaseAddress);
    uint64_t ldr = 0;
    if (!ReadRemote(process, peb + kPebLdrOffset, &ldr, sizeof(ldr))) {
        reason = GetLastError();
        return 0;
    }
    if (ldr == 0) {
        reason = ERROR_NOT_READY;
        return 0;
    }
    const uint64_t head = ldr + kLdrInMemoryOrderOffset;
    uint64_t link = 0;
    if (!ReadRemote(process, head, &link, sizeof(link))) {
        reason = GetLastError();
        return 0;
    }
    for (size_t guard = 0; guard < 4096 && link != 0 && link != head; ++guard) {
        uint64_t module = 0;
        uint16_t length = 0;
        uint64_t buffer = 0;
        if (!ReadRemote(process, link + kEntryDllBaseOffset - kEntryInMemoryLinksOffset, &module,
                        sizeof(module)) ||
            !ReadRemote(process, link + kEntryBaseNameOffset - kEntryInMemoryLinksOffset, &length,
                        sizeof(length)) ||
            !ReadRemote(process, link + kEntryBaseNameBufferOffset - kEntryInMemoryLinksOffset,
                        &buffer, sizeof(buffer))) {
            reason = GetLastError();
            return 0;
        }
        if (module != 0 && length != 0 && length <= 260 * sizeof(wchar_t) && buffer != 0) {
            wchar_t text[261] = {};
            const size_t bytes = std::min<size_t>(length, 260 * sizeof(wchar_t));
            if (ReadRemote(process, buffer, text, bytes) && _wcsicmp(text, name) == 0) {
                return module;
            }
        }
        if (!ReadRemote(process, link, &link, sizeof(link))) {
            reason = GetLastError();
            return 0;
        }
    }
    reason = ERROR_MOD_NOT_FOUND;
    return 0;
}

// A just-created target has an empty PEB loader list until its loader runs, so
// wait for the list on the already-open handle. An access denial is different:
// that handle cannot read the process at all, and a fresh one usually can, so
// report it and let the caller reopen instead of waiting here.
uint64_t ModuleBase(HANDLE process, const wchar_t* name, DWORD& reason) {
    constexpr DWORD kReadyWaitMilliseconds = 3000;
    const ULONGLONG deadline = GetTickCount64() + kReadyWaitMilliseconds;
    reason = ERROR_NOT_READY;
    bool logged = false;
    for (;;) {
        const uint64_t module = FindModuleOnce(process, name, reason);
        if (module != 0) {
            return module;
        }
        if (!logged) {
            logged = true;
            Log("module: waiting for %s pid=%lu handle=%p status=%lu", ToUtf8(name).c_str(),
                GetProcessId(process), process, reason);
        }
        if (reason == ERROR_ACCESS_DENIED || GetTickCount64() >= deadline) {
            Log("module: %s unavailable after %lu ms status=%lu", ToUtf8(name).c_str(),
                kReadyWaitMilliseconds, reason);
            return 0;
        }
        Sleep(2);
    }
}

uint64_t ExportAddress(HANDLE process, uint64_t module, const char* name) {
    IMAGE_DOS_HEADER dos{};
    if (!ReadRemote(process, module, &dos, sizeof(dos)) || dos.e_magic != IMAGE_DOS_SIGNATURE) {
        return 0;
    }
    IMAGE_NT_HEADERS64 nt{};
    if (!ReadRemote(process, module + static_cast<uint64_t>(dos.e_lfanew), &nt, sizeof(nt)) ||
        nt.Signature != IMAGE_NT_SIGNATURE) {
        return 0;
    }
    const auto& directory = nt.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
    if (directory.VirtualAddress == 0 || directory.Size < sizeof(IMAGE_EXPORT_DIRECTORY)) {
        return 0;
    }
    IMAGE_EXPORT_DIRECTORY exports{};
    if (!ReadRemote(process, module + directory.VirtualAddress, &exports, sizeof(exports)) ||
        exports.NumberOfFunctions > kMaximumExportCount ||
        exports.NumberOfNames > kMaximumExportCount) {
        return 0;
    }
    std::vector<uint32_t> functions(exports.NumberOfFunctions);
    std::vector<uint32_t> names(exports.NumberOfNames);
    std::vector<uint16_t> ordinals(exports.NumberOfNames);
    if (!functions.empty() &&
        !ReadRemote(process, module + exports.AddressOfFunctions, functions.data(),
                    functions.size() * sizeof(uint32_t))) {
        return 0;
    }
    if (!names.empty() &&
        (!ReadRemote(process, module + exports.AddressOfNames, names.data(),
                     names.size() * sizeof(uint32_t)) ||
         !ReadRemote(process, module + exports.AddressOfNameOrdinals, ordinals.data(),
                     ordinals.size() * sizeof(uint16_t)))) {
        return 0;
    }
    for (uint32_t index = 0; index < exports.NumberOfNames; ++index) {
        char text[260] = {};
        if (!ReadRemote(process, module + names[index], text, sizeof(text) - 1)) {
            continue;
        }
        text[sizeof(text) - 1] = '\0';
        if (std::strcmp(text, name) != 0) {
            continue;
        }
        if (ordinals[index] >= functions.size()) {
            return 0;
        }
        const uint32_t rva = functions[ordinals[index]];
        if (rva == 0) {
            return 0;
        }
        if (rva >= directory.VirtualAddress &&
            rva < directory.VirtualAddress + directory.Size) {
            return 0;  // Forwarded exports are not used by this image.
        }
        return module + rva;
    }
    return 0;
}

DWORD SectionProtection(const IMAGE_SECTION_HEADER& section) {
    const bool execute = (section.Characteristics & IMAGE_SCN_MEM_EXECUTE) != 0;
    const bool write = (section.Characteristics & IMAGE_SCN_MEM_WRITE) != 0;
    if (execute) {
        return write ? PAGE_EXECUTE_READWRITE : PAGE_EXECUTE_READ;
    }
    return write ? PAGE_READWRITE : PAGE_READONLY;
}

void ProtectSections(HANDLE process, uint64_t image, const PeHeaders& pe) {
    DWORD previous = 0;
    VirtualProtectEx(process, reinterpret_cast<LPVOID>(image), pe.nt.OptionalHeader.SizeOfHeaders,
                     PAGE_READONLY, &previous);
    for (const auto& section : pe.sections) {
        const size_t size = std::max<uint32_t>(section.Misc.VirtualSize, 1);
        VirtualProtectEx(process, reinterpret_cast<LPVOID>(image + section.VirtualAddress), size,
                         SectionProtection(section), &previous);
    }
}

}  // namespace

uint64_t ImageProcAddress(HANDLE process, uint64_t image_base, const char* name) {
    return ExportAddress(process, image_base, name);
}

DWORD ManualMapModule(HANDLE process, const std::wstring& module_path, void** image_base) {
    if (image_base != nullptr) {
        *image_base = nullptr;
    }
    if (process == nullptr) {
        return ERROR_INVALID_HANDLE;
    }

    std::string data;
    if (!ReadFileBytes(module_path.c_str(), data) || data.empty()) {
        const DWORD error = GetLastError();
        Log("map: could not read %s status=%lu", ToUtf8(module_path).c_str(), error);
        return error != ERROR_SUCCESS ? error : ERROR_FILE_NOT_FOUND;
    }
    PeHeaders pe;
    DWORD status = ParseHeaders(data, pe);
    if (status != ERROR_SUCCESS) {
        Log("map: %s is not a supported x64 DLL status=%lu", ToUtf8(module_path).c_str(), status);
        return status;
    }
    if (Directory(pe, IMAGE_DIRECTORY_ENTRY_TLS).VirtualAddress != 0) {
        Log("map: %s has a static TLS directory, which manual mapping does not support",
            ToUtf8(module_path).c_str());
        return ERROR_NOT_SUPPORTED;
    }

    DWORD module_reason = ERROR_SUCCESS;
    const uint64_t kernel = ModuleBase(process, L"kernel32.dll", module_reason);
    if (kernel == 0) {
        Log("map: could not locate kernel32.dll in the target status=%lu", module_reason);
        return module_reason == ERROR_ACCESS_DENIED ? ERROR_ACCESS_DENIED : ERROR_MOD_NOT_FOUND;
    }
    const uint64_t ntdll = ModuleBase(process, L"ntdll.dll", module_reason);
    if (ntdll == 0) {
        Log("map: could not locate ntdll.dll in the target status=%lu", module_reason);
        return module_reason == ERROR_ACCESS_DENIED ? ERROR_ACCESS_DENIED : ERROR_MOD_NOT_FOUND;
    }
    const uint64_t load_library = ExportAddress(process, kernel, "LoadLibraryA");
    const uint64_t get_proc = ExportAddress(process, kernel, "GetProcAddress");
    const uint64_t add_table = ExportAddress(process, ntdll, "RtlAddFunctionTable");
    const uint64_t delete_table = ExportAddress(process, ntdll, "RtlDeleteFunctionTable");
    if (load_library == 0 || get_proc == 0 || add_table == 0) {
        Log("map: could not resolve target loader entry points");
        return ERROR_PROC_NOT_FOUND;
    }

    RemoteAllocations allocations;
    allocations.process = process;
    const size_t image_size = pe.nt.OptionalHeader.SizeOfImage;
    allocations.image = AllocateRemote(process, image_size, PAGE_EXECUTE_READWRITE);
    if (allocations.image == 0) {
        status = GetLastError();
        Log("map: image allocation failed status=%lu", status);
        return status;
    }

    std::vector<uint8_t> image;
    status = BuildImage(data, pe, image);
    if (status == ERROR_SUCCESS) {
        status = ApplyRelocations(image, Directory(pe, IMAGE_DIRECTORY_ENTRY_BASERELOC),
                                  allocations.image - pe.nt.OptionalHeader.ImageBase);
    }
    std::vector<ImportFixup> fixups;
    if (status == ERROR_SUCCESS) {
        status = CollectFixups(image, Directory(pe, IMAGE_DIRECTORY_ENTRY_IMPORT),
                               allocations.image, fixups);
    }
    if (status != ERROR_SUCCESS) {
        Log("map: image preparation failed status=%lu", status);
        return status;
    }
    if (!WriteRemote(process, allocations.image, image.data(), image.size())) {
        status = GetLastError();
        Log("map: image write failed status=%lu", status);
        return status;
    }

    const uint64_t start = ExportAddress(process, allocations.image, "AzurPromiliaHookStart");
    if (start == 0) {
        Log("map: provider does not export AzurPromiliaHookStart");
        return ERROR_PROC_NOT_FOUND;
    }

    const size_t path_bytes = (module_path.size() + 1) * sizeof(wchar_t);
    allocations.start_context = AllocateRemote(process, path_bytes, PAGE_READWRITE);
    if (allocations.start_context == 0 ||
        !WriteRemote(process, allocations.start_context, module_path.c_str(), path_bytes)) {
        status = GetLastError();
        Log("map: start path copy failed status=%lu", status);
        return status;
    }

    const size_t stub_size =
        static_cast<size_t>(AzurMapBootstrapEnd - AzurMapBootstrapBegin);
    if (stub_size == 0) {
        return ERROR_INVALID_DATA;
    }
    allocations.stub = AllocateRemote(process, stub_size, PAGE_EXECUTE_READWRITE);
    if (allocations.stub == 0 ||
        !WriteRemote(process, allocations.stub, AzurMapBootstrapBegin, stub_size)) {
        status = GetLastError();
        Log("map: bootstrap copy failed status=%lu", status);
        return status;
    }
    FlushInstructionCache(process, reinterpret_cast<LPCVOID>(allocations.stub), stub_size);

    const size_t context_size = sizeof(MapContext) + fixups.size() * sizeof(ImportFixup);
    allocations.context = AllocateRemote(process, context_size, PAGE_READWRITE);
    if (allocations.context == 0) {
        status = GetLastError();
        Log("map: context allocation failed status=%lu", status);
        return status;
    }
    MapContext context{};
    context.image = allocations.image;
    context.entry = allocations.image + pe.nt.OptionalHeader.AddressOfEntryPoint;
    context.fixup_count = static_cast<uint32_t>(fixups.size());
    context.fixups = allocations.context + sizeof(MapContext);
    context.load_library = load_library;
    context.get_proc = get_proc;
    context.add_function_table = add_table;
    context.delete_function_table = delete_table;
    const auto& exception = Directory(pe, IMAGE_DIRECTORY_ENTRY_EXCEPTION);
    if (exception.Size >= sizeof(RUNTIME_FUNCTION)) {
        context.exception_table = allocations.image + exception.VirtualAddress;
        context.exception_count = exception.Size / sizeof(RUNTIME_FUNCTION);
    }
    context.start = start;
    context.start_context = allocations.start_context;
    if (!WriteRemote(process, allocations.context, &context, sizeof(context)) ||
        (!fixups.empty() &&
         !WriteRemote(process, context.fixups, fixups.data(),
                      fixups.size() * sizeof(ImportFixup)))) {
        status = GetLastError();
        Log("map: context write failed status=%lu", status);
        return status;
    }

    HANDLE thread = CreateRemoteThread(
        process, nullptr, 0, reinterpret_cast<LPTHREAD_START_ROUTINE>(allocations.stub),
        reinterpret_cast<LPVOID>(allocations.context), 0, nullptr);
    if (thread == nullptr) {
        status = GetLastError();
        Log("map: bootstrap thread failed status=%lu", status);
        return status;
    }
    const DWORD wait = WaitForSingleObject(thread, kThreadWaitMilliseconds);
    DWORD exit_code = 0;
    if (wait == WAIT_OBJECT_0) {
        GetExitCodeThread(thread, &exit_code);
    }
    CloseHandle(thread);

    MapContext result{};
    const bool read = ReadRemote(process, allocations.context, &result, sizeof(result));
    if (wait != WAIT_OBJECT_0) {
        // The bootstrap may still be running; its image must stay alive.
        allocations.abandon = true;
        Log("map: bootstrap timed out");
        return ERROR_TIMEOUT;
    }
    if (!read || result.status != ERROR_SUCCESS || exit_code != ERROR_SUCCESS) {
        status = !read ? ERROR_INVALID_DATA
                       : (result.status != ERROR_SUCCESS ? result.status : exit_code);
        if (read && result.failed_fixup < fixups.size() &&
            (status == ERROR_MOD_NOT_FOUND || status == ERROR_PROC_NOT_FOUND)) {
            char library[260] = {};
            ReadRemote(process, fixups[result.failed_fixup].library, library, sizeof(library) - 1);
            Log("map: import %u from %s failed status=%lu", result.failed_fixup, library, status);
        }
        Log("map: bootstrap failed status=%lu exit=%lu", status, exit_code);
        return status;
    }

    allocations.keep_image = true;
    ProtectSections(process, allocations.image, pe);
    if (image_base != nullptr) {
        *image_base = reinterpret_cast<void*>(allocations.image);
    }
    Log("map: %s mapped at %p (%zu imports, %u exception entries)",
        ToUtf8(module_path).c_str(), reinterpret_cast<void*>(allocations.image), fixups.size(),
        context.exception_count);
    return ERROR_SUCCESS;
}

}  // namespace azur
