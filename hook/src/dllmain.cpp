#include <windows.h>

#include "hook_api.h"
#include "producer.h"

namespace {

void FillPublicStatus(AzurHookStatus& status) {
    azur::HookStatus internal{};
    azur::Producer::Instance().FillStatus(internal);
    status.version = internal.version;
    status.flags = internal.flags;
    status.queued = internal.queued;
    status.captured = internal.captured;
    status.published = internal.published;
    status.dropped = internal.dropped;
    status.records = internal.records;
    status.pending = internal.pending;
    status.auth_failed = internal.auth_failed;
    status.invalid = internal.invalid;
    status.last_error = internal.last_error;
    status.reserved = 0;
}

}  // namespace

extern "C" AZUR_HOOK_API uint32_t AzurPromiliaHookVersion(void) { return 1; }

// The manual mapper runs the image entry point first (CRT initialization) and
// this export second, outside the loader lock. DllMain stays inert so the same
// image also works if it is ever loaded normally.
extern "C" AZUR_HOOK_API uint32_t AzurPromiliaHookStart(const wchar_t* module_path) {
    azur::Producer::Instance().Start(module_path);
    return ERROR_SUCCESS;
}

extern "C" AZUR_HOOK_API uint32_t AzurPromiliaHookStatusQuery(AzurHookStatus* status) {
    if (status == nullptr) {
        return ERROR_INVALID_PARAMETER;
    }
    FillPublicStatus(*status);
    return ERROR_SUCCESS;
}

extern "C" AZUR_HOOK_API void AzurPromiliaHookStop(void) {
    azur::Producer::Instance().Stop();
}

BOOL APIENTRY DllMain(HMODULE module, DWORD reason, LPVOID reserved) {
    switch (reason) {
        case DLL_PROCESS_ATTACH:
            DisableThreadLibraryCalls(module);
            break;
        case DLL_PROCESS_DETACH:
            if (reserved == nullptr) {
                // Explicit unload: let the producer wind down without joining.
                azur::Producer::Instance().RequestStop();
            }
            break;
        default:
            break;
    }
    return TRUE;
}
