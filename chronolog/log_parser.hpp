#pragma once

#include <chrono>
#include <string>
#include <vector>

// Parsing and merging auth (CSV) and security (NDJSON) logs into one time-ordered stream.
namespace chronolog {

// Which original log file produced the event.
enum class LogSource { kAuth, kSecurity };

// One normalized event for the merged timeline (not collapsed: one struct per input row).
struct UnifiedEvent {
  std::string timestamp;  // ISO-8601 from the source log (e.g. ...Z)
  std::chrono::system_clock::time_point time;  // parsed UTC; merge_chronological sorts by this
  LogSource source{};
  int sequence{};  // line index within that file; breaks ties with source (auth before security)

  // Populated from auth CSV: user_id, action, ip_address, status, session_id
  std::string user_id;
  std::string action;
  std::string ip_address;
  std::string status;
  std::string session_id;

  // Populated from security JSON: event_type, resource (action/status unused)
  std::string event_type;
  std::string resource;
};

// Reads auth.log (CSV) with rapidcsv; header row defines column names.
std::vector<UnifiedEvent> parse_auth_log(const std::string& path);

// Reads security.log (NDJSON) with RapidJSON, one object per line.
std::vector<UnifiedEvent> parse_security_log(const std::string& path);

// Concatenates both vectors and sorts by timestamp, then source, then sequence (stable ordering).
std::vector<UnifiedEvent> merge_chronological(std::vector<UnifiedEvent> auth_events,
                                              std::vector<UnifiedEvent> security_events);

// Serializes one event as a single JSON object (newline not included; use for NDJSON output).
std::string to_ndjson_line(const UnifiedEvent& e);

// Parses ISO-8601 UTC timestamps like "2024-01-15T10:00:00Z" into a system_clock time_point.
std::chrono::system_clock::time_point parse_timestamp_iso_utc(const std::string& s);

}  // namespace chronolog
