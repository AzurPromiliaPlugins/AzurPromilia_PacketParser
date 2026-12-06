#pragma once

#include <stdint.h>

typedef struct AzurPacketRoute {
    uint32_t direction;
    uint32_t message_id;
} AzurPacketRoute;
