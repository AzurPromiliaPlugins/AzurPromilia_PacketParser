#pragma once

#include <stdint.h>
#include "packet_route.h"

#ifdef __cplusplus
extern "C" {
#endif

#ifdef AZUR_PACKET_PLUGIN_BUILD
#define AZUR_PLUGIN_API __declspec(dllexport)
#else
#define AZUR_PLUGIN_API
#endif

enum { AzurPacketPluginVersion = 1 };

enum AzurPacketEventKind {
    AzurPluginPacket = 1,
    AzurPluginUntypedPacket = 2,
    AzurPluginPacketError = 3,
    AzurPluginCaptureGap = 4,
    AzurPluginCaptureError = 5
};

// Emit returns zero on success. GetUnsigned returns one for a present value.
typedef int32_t (*AzurPluginEmit)(const char* json);
typedef int32_t (*AzurPluginGetUnsigned)(const char* field_name, uint64_t* value);

typedef struct AzurPacketEvent {
    uint32_t kind;
    uint32_t direction;
    uint32_t message_id;
    uint32_t reserved;
    uint64_t sequence;
    uint64_t timestamp_ns;
    uint64_t dropped;
    const char* type_name;
    const char* json;
    const char* error_json;
    AzurPluginGetUnsigned get_unsigned;
} AzurPacketEvent;

// The parser calls the plugin on one thread. Event data and its field callback
// are valid only during OnEvent. Emit is valid until Stop returns.
AZUR_PLUGIN_API uint32_t AzurPacketPluginAbiVersion(void);
AZUR_PLUGIN_API void* AzurPacketPluginStart(uint32_t live, AzurPluginEmit emit);
AZUR_PLUGIN_API int32_t AzurPacketPluginOnEvent(void* state, const AzurPacketEvent* event);
AZUR_PLUGIN_API int32_t AzurPacketPluginFinish(void* state);
AZUR_PLUGIN_API void AzurPacketPluginStop(void* state);

// Required for live capture. The returned array is owned by the DLL and remains
// valid while the DLL is loaded. A zero count subscribes to no packets.
AZUR_PLUGIN_API const AzurPacketRoute* AzurPacketPluginRoutes(uint32_t* count);

#undef AZUR_PLUGIN_API

#ifdef __cplusplus
}
#endif
