#include "Decision.h"
#include "log_parser.hpp"
#include "policy_engine.hpp"

#include <chrono>
#include <filesystem>
#include <iostream>
#include <string>

namespace fs = std::filesystem;

// Prints argv[0] and accepted argument patterns to stderr.
static void print_usage(const char* argv0) {
  std::cerr << "Usage:\n  " << argv0 << " <auth.log> <security.log>\n  " << argv0
            << " <test_directory_containing_both_logs>\n";
}

// Merges auth + security logs and writes chronological NDJSON to stdout.
int main(int argc, char** argv) {
  if (argc != 2 && argc != 3) {
    print_usage(argv[0]);
    return 1;
  }

  try {
    std::string auth_path;
    std::string sec_path;

    if (argc == 3) {
      auth_path = argv[1];
      sec_path = argv[2];
    } else {
      fs::path dir(argv[1]);
      auth_path = (dir / "auth.log").string();
      sec_path = (dir / "security.log").string();
    }

    auto auth = chronolog::parse_auth_log(auth_path);
    auto sec = chronolog::parse_security_log(sec_path);
    auto merged = chronolog::merge_chronological(std::move(auth), std::move(sec));

    chronolog::PolicyEngine policy(std::chrono::seconds{10}, 4);

    // One JSON object per line (NDJSON) for downstream pipelines; optional policy decisions on stderr.
    for (const auto& e : merged) {
      std::cout << chronolog::to_ndjson_line(e) << '\n';
      if (auto decision = policy.process(e)) {
        std::cerr << chronolog::decision_to_ndjson(*decision) << '\n';
      }
    }
  } catch (const std::exception& ex) {
    std::cerr << "error: " << ex.what() << '\n';
    return 1;
  }
  return 0;
}
