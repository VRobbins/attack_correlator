#include "log_parser.hpp"

#include "third_party/rapidcsv.h"

#include "third_party/rapidjson/document.h"

#include <algorithm>
#include <cctype>
#include <cstdio>
#include <ctime>
#include <fstream>
#include <sstream>
#include <stdexcept>

namespace chronolog {
// Helpers: trim for line input; json_escape for NDJSON output.
namespace {

// Removes leading and trailing ASCII whitespace.
std::string trim(std::string_view s) {
  size_t i = 0;
  while (i < s.size() && std::isspace(static_cast<unsigned char>(s[i]))) ++i;
  size_t j = s.size();
  while (j > i && std::isspace(static_cast<unsigned char>(s[j - 1]))) --j;
  return std::string(s.substr(i, j - i));
}

// Reads a UTF-8 string member from a RapidJSON object; missing or non-string => empty.
std::string rj_str(const rapidjson::Value& o, const char* key) {
  auto it = o.FindMember(key);
  if (it == o.MemberEnd() || !it->value.IsString()) return {};
  const rapidjson::Value& v = it->value;
  return std::string(v.GetString(), v.GetStringLength());
}

// Escapes a string for inclusion inside JSON double quotes.
std::string json_escape(std::string_view s) {
  std::string o;
  o.reserve(s.size() + 8);
  for (unsigned char c : s) {
    switch (c) {
      case '\\':
        o += "\\\\";
        break;
      case '"':
        o += "\\\"";
        break;
      case '\n':
        o += "\\n";
        break;
      case '\r':
        o += "\\r";
        break;
      case '\t':
        o += "\\t";
        break;
      default:
        if (c < 0x20) {
          char buf[7];
          std::snprintf(buf, sizeof(buf), "\\u%04x", c);
          o += buf;
        } else {
          o += static_cast<char>(c);
        }
        break;
    }
  }
  return o;
}

}  // namespace

std::chrono::system_clock::time_point parse_timestamp_iso_utc(const std::string& s) {
  int y{}, mo{}, d{}, h{}, mi{}, se{};
  if (std::sscanf(s.c_str(), "%d-%d-%dT%d:%d:%dZ", &y, &mo, &d, &h, &mi, &se) != 6) {
    throw std::runtime_error("parse_timestamp_iso_utc: invalid format: " + s);
  }
  std::tm tm{};
  tm.tm_year = y - 1900;
  tm.tm_mon = mo - 1;
  tm.tm_mday = d;
  tm.tm_hour = h;
  tm.tm_min = mi;
  tm.tm_sec = se;
  std::time_t t = timegm(&tm);
  if (t == static_cast<std::time_t>(-1)) {
    throw std::runtime_error("parse_timestamp_iso_utc: invalid date: " + s);
  }
  return std::chrono::system_clock::from_time_t(t);
}

// Parses auth.log via rapidcsv: first row is the header; column names match UnifiedEvent fields.
std::vector<UnifiedEvent> parse_auth_log(const std::string& path) {
  try {
    rapidcsv::Document doc(path, rapidcsv::LabelParams(0, -1),
                           rapidcsv::SeparatorParams(',', true));
    std::vector<UnifiedEvent> events;
    const size_t n = doc.GetRowCount();
    events.reserve(n);
    for (size_t i = 0; i < n; ++i) {
      UnifiedEvent e;
      e.timestamp = doc.GetCell<std::string>("timestamp", i);
      e.user_id = doc.GetCell<std::string>("user_id", i);
      e.action = doc.GetCell<std::string>("action", i);
      e.ip_address = doc.GetCell<std::string>("ip_address", i);
      e.status = doc.GetCell<std::string>("status", i);
      e.session_id = doc.GetCell<std::string>("session_id", i);
      e.time = parse_timestamp_iso_utc(e.timestamp);
      e.source = LogSource::kAuth;
      e.sequence = static_cast<int>(i);
      events.push_back(std::move(e));
    }
    return events;
  } catch (const std::exception& ex) {
    throw std::runtime_error(std::string("auth log: ") + ex.what());
  }
}

// Parses each non-empty line as one JSON object (RapidJSON); bad lines or empty timestamp skipped.
std::vector<UnifiedEvent> parse_security_log(const std::string& path) {
  std::ifstream in(path);
  if (!in) throw std::runtime_error("cannot open security log: " + path);

  std::vector<UnifiedEvent> events;
  std::string line;
  int seq = 0;
  while (std::getline(in, line)) {
    line = trim(line);
    if (line.empty()) continue;

    rapidjson::Document doc;
    doc.Parse(line.data(), line.size());
    if (doc.HasParseError() || !doc.IsObject()) continue;

    UnifiedEvent e;
    e.timestamp = rj_str(doc, "timestamp");
    e.user_id = rj_str(doc, "user_id");
    e.event_type = rj_str(doc, "event_type");
    e.resource = rj_str(doc, "resource");
    e.session_id = rj_str(doc, "session_id");
    e.ip_address = rj_str(doc, "ip_address");
    e.source = LogSource::kSecurity;
    e.sequence = seq++;
    if (!e.timestamp.empty()) {
      try {
        e.time = parse_timestamp_iso_utc(e.timestamp);
      } catch (const std::exception&) {
        continue;
      }
      events.push_back(std::move(e));
    }
  }
  return events;
}

// Builds one vector and sorts in place; consumes both input vectors.
std::vector<UnifiedEvent> merge_chronological(std::vector<UnifiedEvent> auth_events,
                                              std::vector<UnifiedEvent> security_events) {
  std::vector<UnifiedEvent> all;
  all.reserve(auth_events.size() + security_events.size());
  all.insert(all.end(), std::make_move_iterator(auth_events.begin()),
             std::make_move_iterator(auth_events.end()));
  all.insert(all.end(), std::make_move_iterator(security_events.begin()),
             std::make_move_iterator(security_events.end()));

  std::sort(all.begin(), all.end(), [](const UnifiedEvent& a, const UnifiedEvent& b) {
    if (a.time != b.time) return a.time < b.time;
    if (a.source != b.source) return static_cast<int>(a.source) < static_cast<int>(b.source);
    return a.sequence < b.sequence;
  });
  return all;
}

// Emits source-specific fields: auth adds action/status; security adds event_type/resource.
std::string to_ndjson_line(const UnifiedEvent& e) {
  std::ostringstream os;
  os << "{\"timestamp\":\"" << json_escape(e.timestamp) << "\",\"source\":\"";
  if (e.source == LogSource::kAuth)
    os << "auth";
  else
    os << "security";
  os << "\",\"ip_address\":\"" << json_escape(e.ip_address) << "\",\"user_id\":\""
     << json_escape(e.user_id) << "\",\"session_id\":\"" << json_escape(e.session_id) << "\"";

  if (e.source == LogSource::kAuth) {
    os << ",\"action\":\"" << json_escape(e.action) << "\",\"status\":\"" << json_escape(e.status)
       << "\"";
  } else {
    os << ",\"event_type\":\"" << json_escape(e.event_type) << "\",\"resource\":\""
       << json_escape(e.resource) << "\"";
  }
  os << "}";
  return os.str();
}

}  // namespace chronolog
