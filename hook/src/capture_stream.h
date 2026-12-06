#pragma once

#include "../../packet_route.h"

#include <cstddef>
#include <cstdint>

namespace azur {

constexpr uint32_t kSubscriptionMagic = 0x31534241;  // ABS1
constexpr size_t kMaximumRoutes = 4096;
constexpr uint8_t kSubscriptionApplied = 4;  // Live transport only.
constexpr AzurPacketRoute kAllPacketsRoute{0, 0};

struct Subscription {
    uint32_t magic;
    uint32_t count;
    AzurPacketRoute routes[kMaximumRoutes];
};

constexpr size_t SubscriptionSize(size_t count) {
    return offsetof(Subscription, routes) + count * sizeof(AzurPacketRoute);
}

constexpr bool ValidRoute(const AzurPacketRoute& route) {
    return (route.direction == 1 || route.direction == 2) &&
           route.message_id > 0 && route.message_id <= UINT16_MAX;
}

constexpr bool IsAllPacketsSubscription(const AzurPacketRoute* routes, uint32_t count) {
    return count == 1 && routes[0].direction == kAllPacketsRoute.direction &&
           routes[0].message_id == kAllPacketsRoute.message_id;
}

}  // namespace azur
