// Native plugin for the synthetic publisher release check.
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#define AZUR_PACKET_PLUGIN_BUILD
#include "../packet_plugin.h"

static AzurPluginEmit report;

#ifndef FIXTURE_FAIL_EVENT
static int elevated() {
    HANDLE token;
    TOKEN_ELEVATION info{};
    DWORD size;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) return -1;
    BOOL ok = GetTokenInformation(token, TokenElevation, &info, sizeof(info), &size);
    CloseHandle(token);
    return ok ? static_cast<int>(info.TokenIsElevated) : -1;
}
#endif

uint32_t AzurPacketPluginAbiVersion() { return AzurPacketPluginVersion; }
const AzurPacketRoute* AzurPacketPluginRoutes(uint32_t* count) {
    static const AzurPacketRoute route{2, 503};
    *count = 1;
    return &route;
}
void* AzurPacketPluginStart(uint32_t, AzurPluginEmit emit) { report = emit; return &report; }
int32_t AzurPacketPluginOnEvent(void*, const AzurPacketEvent* e) {
    if (e->kind != AzurPluginPacket) return 0;
#ifdef FIXTURE_FAIL_EVENT
    return 37;
#else
    char text[192];
    sprintf_s(text, "{\"kind\":\"native_token\",\"elevated\":%d,\"pid\":%lu,\"publisher_pid\":%llu}",
              elevated(), GetCurrentProcessId(), static_cast<unsigned long long>(e->timestamp_ns));
    return report(text);
#endif
}
int32_t AzurPacketPluginFinish(void*) { return 0; }
void AzurPacketPluginStop(void*) { report("{\"kind\":\"native_stop\"}"); }
