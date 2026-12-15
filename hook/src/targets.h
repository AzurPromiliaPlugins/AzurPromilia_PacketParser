#pragma once

#include <cstddef>
#include <cstdint>
#include <cstring>

namespace azur::targets {

// Supported regional PC builds. Each profile is selected by the SHA-256 of the
// installed GameAssembly.dll; the RVAs are only used after the prologue bytes
// have been verified. The values for every profile are generated and checked by
// Diagnostics/RegionalInventory/provider_profile.py.
constexpr char kGameAssemblyName[] = "GameAssembly.dll";
constexpr wchar_t kGameAssemblyNameWide[] = L"GameAssembly.dll";

// Protocol and IL2CPP layout values that are identical in the supported builds.
constexpr uint32_t kIl2CppArrayLength = 0x18;
constexpr uint32_t kIl2CppArrayData = 0x20;
constexpr size_t kHeaderSize = 25;
constexpr size_t kMaximumRecord = 1024 * 1024;

// The repeating XOR table used by the flag-zero path. SHA-256:
// d157ad944a4da33f83a965c6e6f999fe886299bc3de9c614af453f3bd6a6daf7
// The same m_weakKey literal is present in all four regional metadata files.
constexpr uint8_t kXorTable[127] = {
    0x52, 0x54, 0x45, 0x57, 0x67, 0x64, 0x73, 0x74, 0x25, 0x5E, 0x26, 0x32, 0x33, 0x66, 0x62, 0x38,
    0x37, 0x2A, 0x23, 0x57, 0x33, 0x72, 0x64, 0x66, 0x64, 0x36, 0x37, 0x57, 0x24, 0x23, 0x26, 0x5E,
    0x2A, 0x26, 0x2A, 0x40, 0x23, 0x21, 0x24, 0x44, 0x46, 0x65, 0x64, 0x66, 0x74, 0x79, 0x24, 0x5E,
    0x25, 0x54, 0x57, 0x23, 0x23, 0x45, 0x23, 0x40, 0x25, 0x24, 0x64, 0x73, 0x54, 0x48, 0x5E, 0x2A,
    0x26, 0x2A, 0x26, 0x66, 0x61, 0x73, 0x64, 0x66, 0x61, 0x3C, 0x3E, 0x3C, 0x3F, 0x3E, 0x3E, 0x4C,
    0x66, 0x64, 0x66, 0x64, 0x66, 0x46, 0x24, 0x54, 0x24, 0x67, 0x67, 0x61, 0x64, 0x73, 0x66, 0x34,
    0x5E, 0x26, 0x6B, 0x25, 0x40, 0x23, 0x24, 0x2A, 0x29, 0x23, 0x21, 0x46, 0x47, 0x46, 0x44, 0x47,
    0x73, 0x24, 0x23, 0x25, 0x25, 0x26, 0x25, 0x44, 0x47, 0x46, 0x65, 0x61, 0x77, 0x65, 0x66};

struct Profile {
    const char* name;
    const char* sha256;

    // Translator.UnPackPacket(INetMsg, MessageFlag): entry hook. The inbound
    // record has already been authenticated, decrypted and expanded by
    // Translator.UnPackHeader, and the decoded bytes sit in the receive stream.
    //   rcx = Translator*, rdx = NetMsgData*, r8 = flag, r9 = fourth argument
    uint32_t unpack_packet_rva;
    // Translator.SerializeMessage(NetMsgData, bool, ...): post hook. The
    // function returns the final record length in EAX; the outbound record is in
    // the send stream and is still unsealed.
    uint32_t serialize_message_rva;

    // StreamBuffer helpers used by the game. GetBuffer() returns the backing
    // byte array; its array length is the buffer capacity and the logical record
    // length comes from SerializeMessage or the Length getter. The adjacent
    // getter after Length returns Position, not Length.
    uint32_t stream_buffer_rva;
    uint32_t stream_length_rva;

    // Offsets inside the native Translator.
    uint32_t send_stream_offset;
    uint32_t receive_stream_offset;

    // Displaced entry bytes. They cover whole instructions and at least five
    // bytes; the detour replaces exactly prologue_size bytes.
    uint8_t unpack_packet_prologue[16];
    uint8_t unpack_packet_prologue_size;
    uint8_t serialize_message_prologue[16];
    uint8_t serialize_message_prologue_size;
};

inline constexpr Profile kProfiles[] = {
    {"mainland", "a7ac36323cb2507028bab1bca56919dc474f1befeaa2a80ed5647a4cd63c2435",
     0x0501A1C0, 0x05018E30, 0x05943840, 0x05944380, 0x60, 0x68,
     {0x48, 0x89, 0x5C, 0x24, 0x08}, 5, {0x4C, 0x89, 0x4C, 0x24, 0x20}, 5},
    {"taiwan", "30eba66df7a4771f7daf4f432bda487901c26f461ed25e516486d5416b798b30",
     0x050B9EF0, 0x050B8BB0, 0x0593E1B0, 0x0593ECF0, 0x60, 0x68,
     {0x48, 0x89, 0x5C, 0x24, 0x08}, 5, {0x4C, 0x89, 0x4C, 0x24, 0x20}, 5},
    {"japan", "b5af96a0df164e246c9c5c89dd8b83ce7359f32d2a390e61681629a0f0eb244f",
     0x050CB910, 0x050CA5D0, 0x0594FC60, 0x059507A0, 0x60, 0x68,
     {0x48, 0x89, 0x5C, 0x24, 0x08}, 5, {0x4C, 0x89, 0x4C, 0x24, 0x20}, 5},
    {"korea", "d278bd40b035e0638ad7497ea771459ff3048d188e69202aa04ea23e7cc78cd5",
     0x0567AA70, 0x05679660, 0x060591E0, 0x06058D60, 0x60, 0x68,
     {0x55, 0x41, 0x57, 0x41, 0x56}, 5, {0x41, 0x57, 0x41, 0x56, 0x41, 0x55}, 6},
};

inline constexpr size_t kProfileCount = sizeof(kProfiles) / sizeof(kProfiles[0]);

constexpr const wchar_t* kGameExecutables[] = {L"AzurPromilia.exe", L"AzurPromiliaJP.exe"};

inline bool EqualsIgnoreCase(const wchar_t* left, const wchar_t* right) {
    if (left == nullptr || right == nullptr) {
        return false;
    }
    while (*left != L'\0' && *right != L'\0') {
        wchar_t a = *left++;
        wchar_t b = *right++;
        if (a >= L'A' && a <= L'Z') {
            a = static_cast<wchar_t>(a + (L'a' - L'A'));
        }
        if (b >= L'A' && b <= L'Z') {
            b = static_cast<wchar_t>(b + (L'a' - L'A'));
        }
        if (a != b) {
            return false;
        }
    }
    return *left == L'\0' && *right == L'\0';
}

inline bool IsGameExecutable(const wchar_t* name) {
    if (name == nullptr) {
        return false;
    }
    for (const wchar_t* candidate : kGameExecutables) {
        if (EqualsIgnoreCase(name, candidate)) {
            return true;
        }
    }
    return false;
}

inline bool IsGameExecutablePath(const wchar_t* path) {
    if (path == nullptr) {
        return false;
    }
    const wchar_t* name = path;
    for (const wchar_t* cursor = path; *cursor != L'\0'; ++cursor) {
        if (*cursor == L'\\' || *cursor == L'/') {
            name = cursor + 1;
        }
    }
    return IsGameExecutable(name);
}

inline const Profile* FindProfile(const char* sha256) {
    if (sha256 == nullptr) {
        return nullptr;
    }
    for (const Profile& profile : kProfiles) {
        if (std::strcmp(profile.sha256, sha256) == 0) {
            return &profile;
        }
    }
    return nullptr;
}

}  // namespace azur::targets
