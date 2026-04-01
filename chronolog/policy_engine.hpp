#pragma once

#include "Decision.h"
#include "log_parser.hpp"

#include <chrono>
#include <map>
#include <optional>
#include <queue>
#include <string>
#include <utility>

namespace chronolog {

// Stateful IPS / rate-limit hook: call once per merged event in time order.
class PolicyEngine {
 public:
  PolicyEngine(std::chrono::seconds input_rate_limit_window, std::size_t input_rate_limit_count) {
    rate_limit_window=input_rate_limit_window;
    rate_limit_count=input_rate_limit_count;
  }

  // Updates internal state from `event` and optionally returns a new decision.
  std::optional<Decision> process(const UnifiedEvent& event);

  // Fixed-window per-IP limiter: returns true if allowed and records the hit.
  bool rate_limit_allow(const std::string& ip_addr, std::chrono::system_clock::time_point t);

 private:
  void clean_queue(std::chrono::system_clock::time_point now);
  void add_ip_to_window(const std::string& ip_addr, std::chrono::system_clock::time_point t);

  std::chrono::seconds rate_limit_window;
  std::size_t rate_limit_count;

  std::queue<std::pair<std::string, std::chrono::system_clock::time_point> > ip_window;
  std::map<std::string, std::queue<std::chrono::system_clock::time_point> > ip_window_count;
};

// One NDJSON object suitable for logging or piping to other tools.
std::string decision_to_ndjson(const Decision& d);

}  // namespace chronolog

