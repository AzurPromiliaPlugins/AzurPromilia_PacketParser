#pragma once

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#ifdef AZUR_HOOK_BUILD
#define AZUR_HOOK_API __declspec(dllexport)
#else
#define AZUR_HOOK_API __declspec(dllimport)
#endif

enum AzurHookStatusFlags {
    AzurHookPipeStarted = 1u << 0,
    AzurHookGameAssemblyFound = 1u << 1,
    AzurHookHooksInstalled = 1u << 2,
    AzurHookHashVerified = 1u << 3
};

typedef struct AzurHookStatus {
    uint32_t version;
    uint32_t flags;
    uint64_t queued;
    uint64_t captured;
    uint64_t published;
    uint64_t dropped;
    uint64_t records;
    uint64_t pending;
    uint64_t auth_failed;
    uint64_t invalid;
    uint32_t last_error;
    uint32_t reserved;
} AzurHookStatus;

// The image runs inside the game executable without a loader module. The manual
// mapper calls the image entry point, then AzurPromiliaHookStart, then reports
// the producer's named pipe to the parser. DllMain itself does not start work.
AZUR_HOOK_API uint32_t AzurPromiliaHookVersion(void);
// module_path selects the diagnostic log directory; it may be null.
AZUR_HOOK_API uint32_t AzurPromiliaHookStart(const wchar_t* module_path);
AZUR_HOOK_API uint32_t AzurPromiliaHookStatusQuery(AzurHookStatus* status);
// Restores both decode detours before stopping the workers.
AZUR_HOOK_API void AzurPromiliaHookStop(void);

#ifdef __cplusplus
}
#endif
