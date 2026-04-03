#pragma once

#include "Decision.h"
#include "log_parser.hpp"

#include <chrono>
#include <map>
#include <unordered_set>
#include <optional>
#include <queue>
#include <string>
#include <unordered_map>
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
  bool brute_force_allow(const UnifiedEvent& e);
  bool sensitive_file_allow(const UnifiedEvent& e);
  bool privilege_escalation_allow(const UnifiedEvent& e);
 private:
  void clean_queue(std::chrono::system_clock::time_point now);
  void add_ip_to_window(const std::string& ip_addr, std::chrono::system_clock::time_point t);
  void add_to_brute_force_queue(const std::string& ip_addr, std::chrono::system_clock::time_point t);
  void clean_brute_force_queue(std::chrono::system_clock::time_point now);
  std::chrono::seconds rate_limit_window;
  std::size_t rate_limit_count;
  const std::chrono::seconds brute_force_time_window = std::chrono::seconds{5*60};
  const std::chrono::seconds priv_escalation_time_window = std::chrono::seconds{10*60};
  const std::size_t brute_force_failure_threshold = 5;

  std::queue<std::pair<std::string, std::chrono::system_clock::time_point> > ip_window;
  std::map<std::string, std::queue<std::chrono::system_clock::time_point> > ip_window_count;
  std::queue<std::pair<std::string, std::chrono::system_clock::time_point> > brute_force_window;
  std::map<std::string, std::queue<std::chrono::system_clock::time_point> > brute_force_window_count;
  std::unordered_map<std::string, std::chrono::system_clock::time_point> last_login;
  const std::unordered_set<std::string> privileged_resources = {"sudo_access", "admin_role", "root_access", "elevated_privileges", "administrator"};
};

// One NDJSON object suitable for logging or piping to other tools.
std::string decision_to_ndjson(const Decision& d);

}  // namespace chronolog

