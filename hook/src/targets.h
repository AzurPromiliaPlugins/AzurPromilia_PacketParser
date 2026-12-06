#pragma once

#include <cstddef>
#include <cstdint>

namespace azur::targets {

// The audited mainland PC build. All RVAs below are relative to the image base
// of GameAssembly.dll and are only used after their prologue bytes are verified.
constexpr char kGameAssemblyName[] = "GameAssembly.dll";
constexpr wchar_t kGameAssemblyNameWide[] = L"GameAssembly.dll";
constexpr char kGameAssemblySha256[] =
    "a7ac36323cb2507028bab1bca56919dc474f1befeaa2a80ed5647a4cd63c2435";

// Azur.Gameplay.Core.Net.Translator.UnPackPacket(INetMsg, MessageFlag)
// Entry hook. The inbound record has already been authenticated, decrypted and
// expanded by Translator.UnPackHeader, and the decoded bytes sit in the
// translator's receive StreamBuffer.
//   rcx = Translator*, rdx = NetMsgData*, r8 = flag, r9 = fourth argument
constexpr uint32_t kUnpackPacketRva = 0x0501A1C0;
constexpr uint8_t kUnpackPacketPrologue[5] = {0x48, 0x89, 0x5C, 0x24, 0x08};

// Azur.Gameplay.Core.Net.Translator.SerializeMessage(NetMsgData, bool, ...)
// Post hook. The function returns the final application-record length in EAX;
// the outbound record is in the translator's send StreamBuffer, still unsealed.
// Flag-zero records have had the repeating XOR applied inside the serializer;
// GCM records are plaintext and are sealed later by Pack.
constexpr uint32_t kSerializeMessageRva = 0x05018E30;
constexpr uint8_t kSerializeMessagePrologue[5] = {0x4C, 0x89, 0x4C, 0x24, 0x20};

// StreamBuffer helpers used by the game itself.
//   StreamBuffer.ToArray()  -> byte[] with the logical record bytes.
//   StreamBuffer.Length     -> the logical record length. The adjacent getter
//                             at 0x059443F0 returns Position, which is 25 at
//                             UnPackPacket entry even when a body follows.
constexpr uint32_t kStreamToArrayRva = 0x05943840;
constexpr uint32_t kStreamLengthRva = 0x05944380;

// Offsets inside the audited native Translator and IL2CPP array.
constexpr uint32_t kSendStreamOffset = 0x60;
constexpr uint32_t kReceiveStreamOffset = 0x68;
constexpr uint32_t kIl2CppArrayLength = 0x18;
constexpr uint32_t kIl2CppArrayData = 0x20;

constexpr size_t kHeaderSize = 25;
constexpr size_t kMaximumRecord = 1024 * 1024;

// The repeating XOR table used by the flag-zero path. SHA-256:
// d157ad944a4da33f83a965c6e6f999fe886299bc3de9c614af453f3bd6a6daf7
constexpr uint8_t kXorTable[127] = {
    0x52, 0x54, 0x45, 0x57, 0x67, 0x64, 0x73, 0x74, 0x25, 0x5E, 0x26, 0x32, 0x33, 0x66, 0x62, 0x38,
    0x37, 0x2A, 0x23, 0x57, 0x33, 0x72, 0x64, 0x66, 0x64, 0x36, 0x37, 0x57, 0x24, 0x23, 0x26, 0x5E,
    0x2A, 0x26, 0x2A, 0x40, 0x23, 0x21, 0x24, 0x44, 0x46, 0x65, 0x64, 0x66, 0x74, 0x79, 0x24, 0x5E,
    0x25, 0x54, 0x57, 0x23, 0x23, 0x45, 0x23, 0x40, 0x25, 0x24, 0x64, 0x73, 0x54, 0x48, 0x5E, 0x2A,
    0x26, 0x2A, 0x26, 0x66, 0x61, 0x73, 0x64, 0x66, 0x61, 0x3C, 0x3E, 0x3C, 0x3F, 0x3E, 0x3E, 0x4C,
    0x66, 0x64, 0x66, 0x64, 0x66, 0x46, 0x24, 0x54, 0x24, 0x67, 0x67, 0x61, 0x64, 0x73, 0x66, 0x34,
    0x5E, 0x26, 0x6B, 0x25, 0x40, 0x23, 0x24, 0x2A, 0x29, 0x23, 0x21, 0x46, 0x47, 0x46, 0x44, 0x47,
    0x73, 0x24, 0x23, 0x25, 0x25, 0x26, 0x25, 0x44, 0x47, 0x46, 0x65, 0x61, 0x77, 0x65, 0x66};

}  // namespace azur::targets
