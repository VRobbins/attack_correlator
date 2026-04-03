#include "policy_engine.hpp"
#include "Decision.h"

#include <cstddef>
#include <optional>
#include <sstream>
#include <utility>

namespace chronolog {

namespace {

const char* severity_string(Severity s) {
  switch (s) {
    case Severity::LOW:
      return "LOW";
    case Severity::MEDIUM:
      return "MEDIUM";
    case Severity::HIGH:
      return "HIGH";
    case Severity::CRITICAL:
      return "CRITICAL";
  }
  return "LOW";
}

const char* action_string(Action a) {
  switch (a) {
    case Action::ALLOW:
      return "ALLOW";
    case Action::BLOCK:
      return "BLOCK";
    case Action::WARN:
      return "WARN";
    case Action::NOTIFY:
      return "NOTIFY";
  }
  return "ALLOW";
}

// Minimal JSON string escape for decision.reason.
void append_escaped_json_string(std::ostringstream& os, std::string_view s) {
  for (unsigned char c : s) {
    switch (c) {
      case '\\':
        os << "\\\\";
        break;
      case '"':
        os << "\\\"";
        break;
      case '\n':
        os << "\\n";
        break;
      case '\r':
        os << "\\r";
        break;
      case '\t':
        os << "\\t";
        break;
      default:
        os << static_cast<char>(c);
        break;
    }
  }
}

}  // namespace

std::optional<Decision> PolicyEngine::process(const UnifiedEvent& event) {
  (void)event;
  bool rl_allow = rate_limit_allow(event.ip_address, event.time);
  bool bf_allow = brute_force_allow(event);
  bool pe_allow = privilege_escalation_allow(event);
  if(!rl_allow) {
    Decision ret{
      .severity=Severity::LOW,
      .action=Action::BLOCK,
      .reason="Rate Limit Reached!"
    };
    return ret;
  }
  if(!bf_allow) {
    Decision ret{
      .severity=Severity::HIGH,
      .action=Action::BLOCK,
      .reason="BRUTE FORCE DETECTED!"
    };
    return ret;
  }
  if(!pe_allow) {
    Decision ret{
      .severity=Severity::HIGH,
      .action=Action::BLOCK,
      .reason="Privilege Escalation detected!"
    };
    return ret;
  }
  return std::nullopt;
}

std::string decision_to_ndjson(const Decision& d) {
  std::ostringstream os;
  os << "{\"kind\":\"decision\",\"severity\":\"" << severity_string(d.severity)
     << "\",\"action\":\"" << action_string(d.action) << "\",\"reason\":\"";
  append_escaped_json_string(os, d.reason);
  os << "\"}";
  return os.str();
}

void PolicyEngine::clean_queue(std::chrono::system_clock::time_point now) {
  while (!ip_window.empty()) {
    const auto& front = ip_window.front();
    const std::string& ip_addr = front.first;
    auto t = front.second;
    if (t + rate_limit_window > now) break;
    ip_window.pop();
    auto it = ip_window_count.find(ip_addr);
    if (it != ip_window_count.end()) {
      it->second.pop();
      if (it->second.empty()) ip_window_count.erase(it);
    }
  }
}

void PolicyEngine::add_ip_to_window(const std::string& ip_addr,
                                    std::chrono::system_clock::time_point t) {
  ip_window.push(std::make_pair(ip_addr, t));
  ip_window_count[ip_addr].push(t);
}

bool PolicyEngine::rate_limit_allow(const std::string& ip_addr,
                                    std::chrono::system_clock::time_point time) {
  clean_queue(time);
  const auto it = ip_window_count.find(ip_addr);
  const std::size_t current = (it == ip_window_count.end()) ? 0u : it->second.size();
  if (current >= rate_limit_count) return false;
  add_ip_to_window(ip_addr, time);
  return true;
}

void PolicyEngine::add_to_brute_force_queue(const std::string& ip_addr,
  std::chrono::system_clock::time_point t) {
    brute_force_window.push(std::make_pair(ip_addr, t));
    brute_force_window_count[ip_addr].push(t);
}

void PolicyEngine::clean_brute_force_queue(std::chrono::system_clock::time_point now) {
  while (!brute_force_window.empty()) {
    const auto& front = brute_force_window.front();
    const std::string& ip_addr = front.first;
    auto t = front.second;
    if (t + brute_force_time_window > now) break;
    brute_force_window.pop();
    auto it = brute_force_window_count.find(ip_addr);
    if (it != brute_force_window_count.end()) {
      it->second.pop();
      if (it->second.empty()) brute_force_window_count.erase(it);
    }
  }
}

bool PolicyEngine::brute_force_allow(const UnifiedEvent& e) {
  if(e.action!="login") return true;
  if(e.status=="failure") {
    add_to_brute_force_queue(e.ip_address, e.time);
    return true;
  }
  clean_brute_force_queue(e.time);
  const auto it = brute_force_window_count.find(e.ip_address);
  const std::size_t current = (it == brute_force_window_count.end()) ? 0u : it->second.size();
  if (current >= brute_force_failure_threshold) return false;
  return true;
}
bool PolicyEngine::sensitive_file_allow(const UnifiedEvent& e) {
  return true;
}
bool PolicyEngine::privilege_escalation_allow(const UnifiedEvent& e) {
  if(e.action == "login" && e.status=="success")
    last_login[e.ip_address] = e.time;
  if(last_login.find(e.ip_address)!=last_login.end() &&
    last_login[e.ip_address] + priv_escalation_time_window> e.time && 
    e.event_type=="privilege_change" && 
    privileged_resources.find(e.resource)!=privileged_resources.end()
  ) 
    return false;
  return true;
}

}  // namespace chronolog

