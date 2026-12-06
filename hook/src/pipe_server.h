#pragma once

#include <windows.h>

#include <cstdint>

namespace azur {

// Publishes AzurCapture frames to independent local readers of
// \\.\pipe\azur-capture-v2-<pid>. Sequences count only that reader's subscribed packets.
class PipeServer {
public:
    PipeServer() = default;
    ~PipeServer();
    PipeServer(const PipeServer&) = delete;
    PipeServer& operator=(const PipeServer&) = delete;

    DWORD Start();
    void Stop();
    DWORD ReportInputLoss();
    DWORD Publish(uint32_t direction, uint32_t message_id, uint64_t timestamp_ns,
                  const void* body, uint32_t body_size);

private:
    struct Impl;
    Impl* impl_ = nullptr;
};

}  // namespace azur
