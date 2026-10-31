#pragma once

#include <plainroot/net/net.h>

#include <cstdint>

namespace plainroot::net::detail {

inline plainroot_net_outcome_v1 classify_curl_timeout(
    int64_t elapsed_ms, uint32_t connect_timeout_ms,
    uint32_t total_timeout_ms, int64_t connect_time_us) noexcept {
  if (elapsed_ms >= static_cast<int64_t>(total_timeout_ms))
    return PLAINROOT_NET_OUTCOME_TOTAL_TIMEOUT;
  if (connect_time_us == 0 &&
      elapsed_ms >= static_cast<int64_t>(connect_timeout_ms))
    return PLAINROOT_NET_OUTCOME_CONNECT_TIMEOUT;
  return PLAINROOT_NET_OUTCOME_TOTAL_TIMEOUT;
}

}  // namespace plainroot::net::detail
