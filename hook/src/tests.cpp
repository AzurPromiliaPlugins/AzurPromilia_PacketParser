// Offline verification of the decode-point record pipeline using the retained
// synthetic fixtures from KiboGateDiagnostic/protocol/check_gate_fixtures.py.
#include <windows.h>

#include <cstdio>
#include <cstring>
#include <vector>

#include "crypto.h"
#include "hook_engine.h"
#include "protocol.h"
#include "targets.h"
#include "test_fixtures.h"

extern "C" int TestTarget(int, int);
extern "C" int TestPushTarget(int, int);
extern "C" void TestStub();
extern "C" void* g_test_continue = nullptr;
extern "C" unsigned long long g_test_calls = 0;
extern "C" unsigned long long g_test_last_self = 0;
extern "C" unsigned long long g_test_last_second = 0;

extern "C" void TestObserver(unsigned long long self, unsigned long long second) {
    ++g_test_calls;
    g_test_last_self = self;
    g_test_last_second = second;
}

namespace {

int g_failures = 0;

#define CHECK(condition)                                                     \
    do {                                                                     \
        if (!(condition)) {                                                  \
            std::printf("FAIL %s:%d  %s\n", __FILE__, __LINE__, #condition); \
            ++g_failures;                                                    \
        }                                                                    \
    } while (false)

struct Collected {
    azur::Direction direction;
    uint16_t message_id;
    uint64_t timestamp_ns;
    std::vector<uint8_t> body;
};

struct Collector {
    std::vector<Collected> items;

    static void Publish(void* context, azur::Direction direction, uint16_t message_id,
                        uint64_t timestamp_ns, const uint8_t* body, size_t size) {
        auto* collector = static_cast<Collector*>(context);
        Collected item{direction, message_id, timestamp_ns, {}};
        if (body != nullptr && size != 0) {
            item.body.assign(body, body + size);
        }
        collector->items.push_back(std::move(item));
    }
};

azur::XorTable FixtureTable() {
    return azur::XorTable{azur::fixtures::kXorTable15, sizeof(azur::fixtures::kXorTable15)};
}

azur::Options Options() {
    azur::Options options;
    options.xor_table = FixtureTable();
    return options;
}

uint32_t ReadBig32(const uint8_t* data) {
    return (static_cast<uint32_t>(data[0]) << 24) | (static_cast<uint32_t>(data[1]) << 16) |
           (static_cast<uint32_t>(data[2]) << 8) | static_cast<uint32_t>(data[3]);
}

void WriteBig32(uint8_t* data, uint32_t value) {
    data[0] = static_cast<uint8_t>(value >> 24);
    data[1] = static_cast<uint8_t>(value >> 16);
    data[2] = static_cast<uint8_t>(value >> 8);
    data[3] = static_cast<uint8_t>(value);
}

uint32_t ReadLittle32(const uint8_t* data) {
    return static_cast<uint32_t>(data[0]) | (static_cast<uint32_t>(data[1]) << 8) |
           (static_cast<uint32_t>(data[2]) << 16) | (static_cast<uint32_t>(data[3]) << 24);
}

std::vector<uint8_t> MakeRecord(uint16_t message_id, uint8_t flags,
                                const std::vector<uint8_t>& body) {
    std::vector<uint8_t> record(25 + body.size(), 0);
    WriteBig32(record.data(), static_cast<uint32_t>(record.size()));
    record[4] = flags;
    record[5] = static_cast<uint8_t>(message_id >> 8);
    record[6] = static_cast<uint8_t>(message_id);
    if (!body.empty()) {
        std::memcpy(record.data() + 25, body.data(), body.size());
    }
    return record;
}

std::vector<uint8_t> Lz4LiteralBlock(const std::vector<uint8_t>& data) {
    std::vector<uint8_t> block;
    const size_t size = data.size();
    block.push_back(static_cast<uint8_t>((size < 15 ? size : 15) << 4));
    if (size >= 15) {
        size_t remaining = size - 15;
        while (remaining >= 255) {
            block.push_back(255);
            remaining -= 255;
        }
        block.push_back(static_cast<uint8_t>(remaining));
    }
    block.insert(block.end(), data.begin(), data.end());
    return block;
}

bool ExtractFirstRecord(const uint8_t* datagram, size_t size, bool client_prefix,
                        std::vector<uint8_t>& record) {
    const size_t offset = client_prefix ? 8 : 0;
    if (size < offset + 24) {
        return false;
    }
    const uint32_t message_length = ReadLittle32(datagram + offset + 20);
    if (message_length < 4 || offset + 24 + message_length > size) {
        return false;
    }
    const uint8_t* message = datagram + offset + 24;
    const uint32_t record_length = ReadBig32(message);
    if (record_length < 25 || record_length > message_length) {
        return false;
    }
    record.assign(message, message + record_length);
    return true;
}

void TestInboundAlreadyDecoded() {
    Collector collector;
    azur::Decoder decoder(&Collector::Publish, &collector, Options());

    std::vector<uint8_t> body(64);
    for (size_t index = 0; index < body.size(); ++index) {
        body[index] = static_cast<uint8_t>(index);
    }
    const std::vector<uint8_t> record = MakeRecord(10009, 0x05, body);
    CHECK(decoder.PublishInbound(record.data(), record.size(), 11));
    CHECK(collector.items.size() == 1);
    if (!collector.items.empty()) {
        CHECK(collector.items[0].direction == azur::Direction::ServerToClient);
        CHECK(collector.items[0].message_id == 10009);
        CHECK(collector.items[0].body == body);
    }
}

void TestOutboundGcmPlaintext() {
    Collector collector;
    azur::Decoder decoder(&Collector::Publish, &collector, Options());

    const std::vector<uint8_t> body = {0x08, 0x2A, 0x10, 0x2B};
    const std::vector<uint8_t> record = MakeRecord(10705, 0x04, body);
    CHECK(decoder.PublishOutbound(record.data(), record.size(), 12));
    CHECK(collector.items.size() == 1);
    if (!collector.items.empty()) {
        CHECK(collector.items[0].direction == azur::Direction::ClientToServer);
        CHECK(collector.items[0].message_id == 10705);
        CHECK(collector.items[0].body == body);
    }
}

void TestOutboundXorStartup() {
    Collector collector;
    azur::Decoder decoder(&Collector::Publish, &collector, Options());

    std::vector<uint8_t> record;
    CHECK(ExtractFirstRecord(azur::fixtures::kStartupClient,
                             sizeof(azur::fixtures::kStartupClient), true, record));
    if (record.empty())
        return;
    CHECK(record.size() == 411);
    CHECK(record[4] == 0x00);
    CHECK(decoder.PublishOutbound(record.data(), record.size(), 13));
    CHECK(collector.items.empty());
    CHECK(decoder.stats().published == 0);
    CHECK(decoder.stats().invalid == 0);
}

void TestOutboundCompressedGcm() {
    Collector collector;
    azur::Decoder decoder(&Collector::Publish, &collector, Options());

    std::vector<uint8_t> source;
    CHECK(ExtractFirstRecord(azur::fixtures::kLz4Xor, sizeof(azur::fixtures::kLz4Xor), true,
                             source));
    azur::XorRecord(source.data(), source.size(), FixtureTable());
    const std::vector<uint8_t> block(source.begin() + 25, source.end());
    CHECK(block.size() == 15);
    const std::vector<uint8_t> record = MakeRecord(9137, 0x05, block);
    CHECK(decoder.PublishOutbound(record.data(), record.size(), 14));
    CHECK(collector.items.size() == 1);
    if (!collector.items.empty()) {
        CHECK(collector.items[0].message_id == 9137);
        CHECK(collector.items[0].body.size() == 1024);
    }
}

void TestOutboundCompressedXor() {
    Collector collector;
    azur::Decoder decoder(&Collector::Publish, &collector, Options());

    std::vector<uint8_t> source;
    CHECK(ExtractFirstRecord(azur::fixtures::kLz4Xor, sizeof(azur::fixtures::kLz4Xor), true,
                             source));
    CHECK(source.size() == 40);
    CHECK(decoder.PublishOutbound(source.data(), source.size(), 15));
    CHECK(collector.items.size() == 1);
    if (!collector.items.empty()) {
        CHECK(collector.items[0].message_id == 9137);
        CHECK(collector.items[0].body.size() == 1024);
    }
}

void TestOutboundRc4Skipped() {
    Collector collector;
    azur::Decoder decoder(&Collector::Publish, &collector, Options());
    const std::vector<uint8_t> record = MakeRecord(11115, 0x02, {0x08, 0x01});
    CHECK(!decoder.PublishOutbound(record.data(), record.size(), 16));
    CHECK(collector.items.empty());
    CHECK(decoder.stats().rc4_skipped == 1);
}

void TestInvalidRecords() {
    Collector collector;
    azur::Decoder decoder(&Collector::Publish, &collector, Options());

    const std::vector<uint8_t> reserved = MakeRecord(1234, 0x10, {0x08, 0x01});
    CHECK(!decoder.PublishInbound(reserved.data(), reserved.size(), 17));
    CHECK(!decoder.PublishOutbound(reserved.data(), reserved.size(), 17));

    const std::vector<uint8_t> no_id = MakeRecord(0, 0x04, {});
    CHECK(!decoder.PublishInbound(no_id.data(), no_id.size(), 18));

    const std::vector<uint8_t> short_record(24, 0);
    CHECK(!decoder.PublishInbound(short_record.data(), short_record.size(), 19));
    CHECK(collector.items.empty());
}

void TestEmptyBody() {
    Collector collector;
    azur::Decoder decoder(&Collector::Publish, &collector, Options());
    const std::vector<uint8_t> record = MakeRecord(9193, 0x04, {});
    CHECK(decoder.PublishOutbound(record.data(), record.size(), 20));
    CHECK(collector.items.size() == 1);
    if (!collector.items.empty()) {
        CHECK(collector.items[0].message_id == 9193);
        CHECK(collector.items[0].body.empty());
    }

    const std::vector<uint8_t> inbound = MakeRecord(10785, 0x00, {});
    CHECK(decoder.PublishInbound(inbound.data(), inbound.size(), 21));
    if (collector.items.size() == 2) {
        CHECK(collector.items[1].message_id == 10785);
        CHECK(collector.items[1].body.empty());
    }
}

void TestInboundStartupToken() {
    Collector collector;
    azur::Decoder decoder(&Collector::Publish, &collector, Options());

    std::vector<uint8_t> record;
    CHECK(ExtractFirstRecord(azur::fixtures::kStartupServer,
                             sizeof(azur::fixtures::kStartupServer), false, record));
    if (record.empty())
        return;
    CHECK(record.size() == 63);
    CHECK(record[4] == 0x00);
    // UnPackHeader already removed the repeating XOR; simulate that result.
    azur::XorRecord(record.data(), record.size(), FixtureTable());
    CHECK(decoder.PublishInbound(record.data(), record.size(), 22));
    CHECK(collector.items.empty());
    CHECK(decoder.stats().published == 0);
    CHECK(decoder.stats().invalid == 0);
}

void TestAccountPrivacy() {
    Collector collector;
    azur::Decoder decoder(&Collector::Publish, &collector, Options());
    constexpr uint16_t ids[] = {1001, 5001, 5013, 5014, 5025, 10911, 10912, 10913, 10914};
    for (const auto id : ids) {
        const auto record = MakeRecord(id, 0x04, {1, 2});
        CHECK(decoder.PublishInbound(record.data(), record.size(), 1));
        CHECK(decoder.PublishOutbound(record.data(), record.size(), 2));
    }
    CHECK(collector.items.empty());
    CHECK(decoder.stats().published == 0);
    const auto notification = MakeRecord(17000, 0x04, {8, 7});
    CHECK(decoder.PublishInbound(notification.data(), notification.size(), 3));
    CHECK(collector.items.size() == 1);
}

void TestCompressedRecordFailure() {
    Collector collector;
    azur::Decoder decoder(&Collector::Publish, &collector, Options());
    const std::vector<uint8_t> record = MakeRecord(9137, 0x05, {0xFF, 0x00});
    CHECK(!decoder.PublishOutbound(record.data(), record.size(), 23));
    CHECK(collector.items.empty());
    CHECK(decoder.stats().lz4_failed == 1);
}

void TestXorTableMatchesDocumentedHash() {
    CHECK(sizeof(azur::targets::kXorTable) == 127);
    CHECK(azur::targets::kXorTable[0] == 0x52);
    CHECK(azur::targets::kXorTable[126] == 0x66);
}

void TestDecodePointStub() {
    CHECK(TestTarget(7, 9) == 16);
    const uint8_t expected[5] = {0x48, 0x89, 0x5C, 0x24, 0x08};
    azur::InlineHook hook;
    CHECK(azur::InstallInlineHook(hook, reinterpret_cast<void*>(&TestTarget), expected,
                                  sizeof(expected), reinterpret_cast<void*>(&TestStub),
                                  reinterpret_cast<void**>(&g_test_continue)));
    CHECK(hook.installed);
    CHECK(g_test_continue != nullptr);
    CHECK(TestTarget(7, 9) == 16);
    CHECK(g_test_calls == 1);
    CHECK(g_test_last_self == 7);
    CHECK(g_test_last_second == 9);
    CHECK(TestTarget(10, 20) == 30);
    CHECK(g_test_calls == 2);
    CHECK(azur::RemoveInlineHook(hook));
    CHECK(TestTarget(1, 2) == 3);
    CHECK(g_test_calls == 2);
}

void TestLongPrologueStub() {
    const uint8_t expected[6] = {0x41, 0x57, 0x41, 0x56, 0x41, 0x55};
    CHECK(TestPushTarget(7, 9) == 16);
    azur::InlineHook hook;
    CHECK(azur::InstallInlineHook(hook, reinterpret_cast<void*>(&TestPushTarget), expected,
                                  sizeof(expected), reinterpret_cast<void*>(&TestStub),
                                  reinterpret_cast<void**>(&g_test_continue)));
    CHECK(hook.installed);
    CHECK(hook.copied == sizeof(expected));
    const unsigned long long before = g_test_calls;
    CHECK(TestPushTarget(7, 9) == 16);
    CHECK(g_test_calls == before + 1);
    CHECK(g_test_last_self == 7);
    CHECK(g_test_last_second == 9);
    CHECK(azur::RemoveInlineHook(hook));
    CHECK(TestPushTarget(1, 2) == 3);
    CHECK(g_test_calls == before + 1);
}

void TestRegionalProfiles() {
    CHECK(azur::targets::kProfileCount == 4);
    const auto* mainland = azur::targets::FindProfile(
        "a7ac36323cb2507028bab1bca56919dc474f1befeaa2a80ed5647a4cd63c2435");
    CHECK(mainland != nullptr);
    CHECK(mainland->send_stream_offset == 0x60);
    CHECK(mainland->receive_stream_offset == 0x68);
    CHECK(mainland->unpack_packet_prologue_size == 5);
    CHECK(mainland->serialize_message_prologue_size == 5);
    const auto* korea = azur::targets::FindProfile(
        "d278bd40b035e0638ad7497ea771459ff3048d188e69202aa04ea23e7cc78cd5");
    CHECK(korea != nullptr);
    CHECK(korea->unpack_packet_prologue_size == 5);
    CHECK(korea->serialize_message_prologue_size == 6);
    CHECK(korea->serialize_message_prologue[5] == 0x55);
    CHECK(azur::targets::FindProfile("00") == nullptr);
    CHECK(azur::targets::IsGameExecutable(L"AzurPromilia.exe"));
    CHECK(azur::targets::IsGameExecutable(L"azurpromiliajp.exe"));
    CHECK(!azur::targets::IsGameExecutable(L"AzurPromilia.exe.bak"));
    CHECK(azur::targets::IsGameExecutablePath(L"C:\\Games\\AZUPRO_JP\\AzurPromiliaJP.exe"));
    CHECK(!azur::targets::IsGameExecutablePath(L"C:\\Games\\AZUPRO_JP\\other.exe"));
}

}  // namespace

int main() {
    TestInboundAlreadyDecoded();
    TestOutboundGcmPlaintext();
    TestOutboundXorStartup();
    TestOutboundCompressedGcm();
    TestOutboundCompressedXor();
    TestOutboundRc4Skipped();
    TestInvalidRecords();
    TestEmptyBody();
    TestInboundStartupToken();
    TestAccountPrivacy();
    TestCompressedRecordFailure();
    TestXorTableMatchesDocumentedHash();
    TestDecodePointStub();
    TestLongPrologueStub();
    TestRegionalProfiles();

    if (g_failures == 0) {
        std::printf("All decoded-record checks passed.\n");
        return 0;
    }
    std::printf("%d check(s) failed.\n", g_failures);
    return 1;
}


